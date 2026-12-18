"""API extraction for JavaScript and TypeScript: calls with the module path they go to.

As in Python (python.py), the owner of a call is the module path of its
receiver, from the imports of the file:
- `const cp = require('child_process')`, `import cp from 'child_process'`,
  `import * as cp from 'child_process'`: `cp.exec(...)` goes to `child_process`;
- `const { exec } = require('child_process')`, `import { exec } from
  'child_process'`: `exec(...)` is `child_process.exec`;
- calling a module itself (`const app = express()`) is the method `default`
  of the module;
- variables: `x = new mod.Client(...)` gives x the type `mod.Client`;
  `x = mod.f(...)` makes x the return value of `mod.f` (`returned_by`);
  TypeScript annotations (`req: Request`, `const pool: Pool = ...`) give the
  annotated type;
- globals of the browser and of Node.js (`document`, `window`, `process`,
  `JSON`, ...; `eval`, `setTimeout`, `fetch`, ...) are owners of their own.

Internal: relative module paths (`./db`). OpenGrep resolves imports the same
way when it matches `child_process.exec(...)`, so the rules can use the module
paths (`node:` prefixes are dropped).

Not done: parameters of callbacks without annotation (the `req` and `res` of
an Express handler stay without type), property accesses that are no calls
(`req.query`), types of return values.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from scheduler.taint.apis.core import (
    Call, SourceFile, chain, closing_bracket, count_arguments, matches_for, metavariable, read_files, relative,
    rule_kind,
)

KEY = "javascript"
LANGUAGES = ("JavaScript", "TypeScript")
EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
TYPESCRIPT = (".ts", ".tsx", ".mts", ".cts")
EXCLUDED_OWNERS = ("jest", "mocha", "chai", "sinon", "vitest", "@testing-library/", "supertest", "jasmine")

_CALLS = """\
  - id: javascript-call
    languages: [{languages}]
    severity: INFO
    message: x
    pattern: $O.$M($...ARGS)
  - id: javascript-no-receiver
    languages: [{languages}]
    severity: INFO
    message: x
    patterns:
      - pattern: $M($...ARGS)
      - metavariable-regex:
          metavariable: $M
          regex: ^[A-Za-z_$][A-Za-z0-9_$]*$
  - id: javascript-new
    languages: [{languages}]
    severity: INFO
    message: x
    pattern: new $T($...ARGS)
  - id: javascript-assign
    languages: [{languages}]
    severity: INFO
    message: x
    patterns:
      - pattern: $V = $E
      - metavariable-regex:
          metavariable: $V
          regex: ^[A-Za-z_$][A-Za-z0-9_$]*$
  - id: javascript-function
    languages: [{languages}]
    severity: INFO
    message: x
    pattern-either:
      - pattern: "function $F(...) { ... }"
      - pattern: "$F(...) { ... }"
      - pattern: "($...P) => { ... }"
      - pattern: "($...P) => $B"
"""
RULES = _CALLS.replace("{languages}", "javascript, typescript") + """\
  - id: javascript-parameter
    languages: [typescript]
    severity: INFO
    message: x
    patterns:
      - pattern-either:
          - pattern: "function $F(..., $V: $T, ...) { ... }"
          - pattern: "(..., $V: $T, ...) => $B"
          - pattern: "$F(..., $V: $T, ...) { ... }"
      - focus-metavariable: $V
  - id: javascript-typed
    languages: [typescript]
    severity: INFO
    message: x
    patterns:
      - pattern-either:
          - pattern: "const $V: $T = $E;"
          - pattern: "let $V: $T = $E;"
          - pattern: "var $V: $T = $E;"
      - focus-metavariable: $V
"""

GLOBAL_OBJECTS = {"document", "window", "console", "JSON", "Math", "process", "Buffer", "localStorage",
                  "sessionStorage", "location", "navigator", "history", "Object", "Array", "String", "Number",
                  "Promise", "Date", "RegExp", "Reflect", "URL", "crypto", "globalThis", "self", "URLSearchParams",
                  "FormData", "Headers", "XMLHttpRequest", "WebSocket", "EventSource", "Worker", "Blob", "FileReader",
                  "DOMParser", "TextDecoder", "TextEncoder"}
GLOBAL_FUNCTIONS = {"eval", "setTimeout", "setInterval", "setImmediate", "fetch", "Function", "parseInt", "parseFloat",
                    "alert", "confirm", "prompt", "atob", "btoa", "encodeURIComponent", "decodeURIComponent",
                    "encodeURI", "decodeURI", "escape", "unescape", "structuredClone", "postMessage",
                    "importScripts", "isNaN", "isFinite", "queueMicrotask"}
NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
DOTTED_NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+$")
MODULE = r"""['"]([^'"]+)['"]"""
REQUIRE = re.compile(rb"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*" + MODULE.encode()
                     + rb"\s*\)((?:\.[A-Za-z_$][\w$]*)*)")
REQUIRE_DESTRUCTURE = re.compile(rb"(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\(\s*" + MODULE.encode() + rb"\s*\)")
IMPORT = re.compile(rb"\bimport\s+(?:type\s+)?([^'\";]*?)\s*from\s*" + MODULE.encode())
IMPORT_EQUALS = re.compile(rb"\bimport\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*" + MODULE.encode() + rb"\s*\)")
LITERAL = re.compile(r"""^("[^"]*"|'[^']*'|`[^`]*`)$""")
NEW = re.compile(r"^new\s+([A-Za-z_$][\w$.]*)\s*(?:<[^()]*>)?\s*\(")
CALL = re.compile(r"^(?:await\s+)?([A-Za-z_$][\w$.]*)\s*\(")
KINDS = {"method": "method", "no_receiver": "function", "constructor": "constructor"}


@dataclass
class ScriptFile(SourceFile):
    bindings: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> (module, member; "" for the module)
    functions: list[tuple[int, int]] = field(default_factory=list)
    function_names: set[str] = field(default_factory=set)
    classes: set[str] = field(default_factory=set)
    declarations: dict[str, list[tuple[int, str, str]]] = field(default_factory=lambda: defaultdict(list))

    def __post_init__(self) -> None:
        text = self.text
        self.classes = {match.decode() for match in re.findall(rb"\bclass\s+([A-Za-z_$][\w$]*)", text)}
        for match in REQUIRE.finditer(text):
            self.bindings[match.group(1).decode()] = (module_path(match.group(2).decode()),
                                                      match.group(3).decode().lstrip("."))
        for match in REQUIRE_DESTRUCTURE.finditer(text):
            self._named(match.group(1).decode(), module_path(match.group(2).decode()), ":")
        for match in IMPORT_EQUALS.finditer(text):
            self.bindings[match.group(1).decode()] = (module_path(match.group(2).decode()), "")
        for match in IMPORT.finditer(text):
            clause, module = match.group(1).decode(), module_path(match.group(2).decode())
            named = re.search(r"\{([^}]*)\}", clause)
            if named:
                self._named(named.group(1), module, " as ")
                clause = clause[:named.start()] + clause[named.end():]
            star = re.search(r"\*\s*as\s+([A-Za-z_$][\w$]*)", clause)
            if star:
                self.bindings[star.group(1)] = (module, "")
                clause = clause[:star.start()] + clause[star.end():]
            default = clause.strip().strip(",").strip()
            if NAME.match(default):
                self.bindings[default] = (module, "")

    def _named(self, names: str, module: str, separator: str) -> None:
        for part in names.split(","):
            name, _, alias = part.strip().removeprefix("type ").partition(separator)
            name, alias = name.strip(), alias.strip().split("=")[0].strip()
            if NAME.match(name):
                self.bindings[alias if NAME.match(alias) else name] = (module, name)


def module_path(name: str) -> str:
    return name.removeprefix("node:")


def language_of(path: str) -> str:
    return "TypeScript" if path.endswith(TYPESCRIPT) else "JavaScript"


def read(project: Path, data: Mapping) -> dict[str, ScriptFile]:
    files = {path: ScriptFile(path, source.text) for path, source in read_files(project, data, EXTENSIONS).items()}
    for match in matches_for(data, KEY):
        file = files.get(relative(match.get("path", "")))
        if file is None:
            continue
        kind = rule_kind(match)
        start, end = match["start"]["offset"], match["end"]["offset"]
        if kind == "function":
            file.functions.append((start, end))
            name = metavariable(file, match, "$F")
            if name:
                file.function_names.add(name[0])
        elif kind in ("assign", "parameter", "typed"):
            name = metavariable(file, match, "$V")
            value = metavariable(file, match, "$E" if kind == "assign" else "$T")
            if name and value and not (kind == "assign" and re.match(r"(?:await\s+)?(?:require|import)\s*\(",
                                                                     value[0].strip())):
                file.declarations[name[0]].append((name[1], "assign" if kind == "assign" else "type",
                                                   value[0].strip()))
        elif kind in ("call", "no-receiver", "new"):
            read_call(file, match, kind, start, end)
    return files


def read_call(file: ScriptFile, match: Mapping, kind: str, start: int, end: int) -> None:
    arguments = metavariable(file, match, "$...ARGS")
    entry = {"line": match["start"]["line"], "offset": start, "end": end,
             "arguments": count_arguments(arguments[0] if arguments else "")}
    if kind == "call":
        receiver, method = metavariable(file, match, "$O"), metavariable(file, match, "$M")
        if receiver is None or method is None or receiver[1] == method[1]:
            return
        entry.update(kind="method", receiver=" ".join(receiver[0].split()).removesuffix("?"), method=method[0],
                     receiver_end=receiver[2])
    elif kind == "no-receiver":
        method = metavariable(file, match, "$M")
        if method is None or method[0] in ("require", "super", "import"):
            return
        entry.update(kind="no_receiver", receiver="", method=method[0])
    else:
        type_text = metavariable(file, match, "$T")
        if type_text is None:
            return
        entry.update(kind="constructor", receiver="", method="<init>", type_text=type_text[0])
    file.calls.append(entry)


def internal(path: str) -> bool:
    return path.startswith((".", "/", "~/", "@/"))


def resolve(file: ScriptFile, text: str) -> tuple[str | None, str]:
    """A name or dotted name of the code -> module path, if its first part is imported or a global."""
    first, _, rest = text.partition(".")
    if first in file.bindings:
        module, member = file.bindings[first]
        return ".".join(part for part in (module, member, rest) if part), "import"
    if first in file.classes:
        return f"./{Path(file.path).with_suffix('').as_posix()}.{text}", "class in the file"
    if first in GLOBAL_OBJECTS:
        return text, "global"
    return None, "not imported"


def functions_around(file: ScriptFile, offset: int) -> list[tuple[int, int]]:
    return sorted((span for span in file.functions if span[0] <= offset < span[1]), key=lambda span: span[1] - span[0])


def declaration(file: ScriptFile, name: str, offset: int) -> tuple[str, str, int] | None:
    """The declaration of a variable that applies at the offset (a type annotation first): (text, kind, offset)."""
    candidates = [item for item in file.declarations.get(name, []) if item[0] < offset]
    typed = [item for item in candidates if item[1] == "type"]
    for start, end in functions_around(file, offset):
        inside = [item for item in typed or candidates if start <= item[0] < end]
        if inside:
            return max(inside)[2], max(inside)[1], max(inside)[0]
    top = [item for item in typed or candidates if not functions_around(file, item[0])]
    return (max(top)[2], max(top)[1], max(top)[0]) if top else None


def value_type(file: ScriptFile, text: str, kind: str, offset: int, depth: int = 0) -> tuple[str | None, str, str]:
    """(type, returned_by, resolution) of a variable from its declaration at `offset`."""
    if kind == "type":
        annotation = re.sub(r"<.*", "", text).split("|")[0].strip()
        resolved, _ = resolve(file, annotation) if NAME.match(annotation) or DOTTED_NAME.match(annotation) \
            else (None, "")
        return resolved, "", "annotation" if resolved else "annotation not resolved"
    new = NEW.match(text)
    if new:
        resolved, _ = resolve(file, new.group(1))
        return resolved, "", "assignment (new)" if resolved else "assignment (new, not imported)"
    call = CALL.match(text)
    if call and closing_bracket(text, text.index("(", call.start(1))) == len(text):
        resolved, _ = resolve(file, call.group(1))
        variable, _, method = call.group(1).rpartition(".")
        declared = declaration(file, variable, offset) if NAME.match(variable) and depth < 3 else None
        if resolved is None and declared is not None:  # x = y.m(...): the method of y's type or value
            owner, returned, _ = value_type(file, *declared, depth + 1)
            receiver = owner or (f"({returned}())" if returned else "")
            if receiver:
                return None, f"{receiver}.{method}", "return value of a call"
        if resolved is None:
            return None, "", "value of a call not imported"
        owner, method = split_call(file, call.group(1))
        return None, f"{owner}.{method}", "return value of a call"
    if NAME.match(text) or DOTTED_NAME.match(text):
        resolved, _ = resolve(file, text)
        return resolved, "", "assignment (module)" if resolved else "assignment"
    return None, "", "assignment (expression)"


def split_call(file: ScriptFile, text: str) -> tuple[str | None, str]:
    """The callee `text` (a name or dotted name) as (owner, method); calling a module itself is its method
    `default`."""
    first, _, rest = text.partition(".")
    if first in file.bindings:
        module, member = file.bindings[first]
        path = [part for part in (member, rest) if part]
        if not path:
            return module, "default"
        dotted = ".".join(path)
        owner, _, method = dotted.rpartition(".")
        return (f"{module}.{owner}" if owner else module), method
    resolved, _ = resolve(file, text)
    if resolved is None:
        return None, text.rpartition(".")[2]
    owner, _, method = resolved.rpartition(".")
    return owner or resolved, method


def receiver_type(file: ScriptFile, call: dict) -> tuple[str | None, str, str, str]:
    """(owner, method, returned_by, resolution) of a call."""
    method = call["method"]
    if call["kind"] == "constructor":
        resolved, how = resolve(file, call["type_text"])
        if resolved is None and call["type_text"] in GLOBAL_OBJECTS | {"Function"}:
            return call["type_text"], method, "", "global"
        return resolved, method, "", how
    if call["kind"] == "no_receiver":
        if method in file.function_names and declaration(file, method, call["offset"]) is None:
            return f"./{Path(file.path).with_suffix('').as_posix()}", method, "", "own function"
        if method in file.bindings:
            owner, name = split_call(file, method)
            return owner, name, "", "import"
        if method in GLOBAL_FUNCTIONS:
            return "global", method, "", "global"
        return None, method, "", "not imported"
    receiver = call["receiver"]
    if LITERAL.match(receiver):
        return "String", method, "", "literal"
    if receiver == "this":
        return f"./{Path(file.path).with_suffix('').as_posix()}", method, "", "own method"
    first = receiver.split(".")[0]
    if NAME.match(first) and (NAME.match(receiver) or DOTTED_NAME.match(receiver)):
        declared = declaration(file, first, call["offset"])
        if declared is not None:
            if first != receiver:
                return None, method, "", "property of a variable"
            resolved, returned, how = value_type(file, *declared)
            return resolved, method, returned, how
        if first == "this":
            return None, method, "", "property of this"
        resolved, how = resolve(file, receiver)
        return resolved, method, "", how
    return None, method, "", "expression (chained, index)"


def extract(project: Path, data: Mapping) -> list[Call]:
    files = read(project, data)
    calls: list[Call] = []
    for file in sorted(files.values(), key=lambda item: item.path):
        ordered = sorted(file.calls, key=lambda item: (item["offset"], item["end"]))
        rows = []
        for entry in ordered:
            owner, method, returned, how = receiver_type(file, entry)
            origin = "unknown" if owner is None else "internal" if internal(owner) else "external"
            if returned:
                origin = "internal" if internal(returned) else "unknown"
            rows.append(Call(file.path, entry["line"], KINDS[entry["kind"]], entry["receiver"], method,
                             entry["arguments"], owner or "", returned, how, origin))
        chain(rows, [(entry["offset"], entry["end"], entry.get("receiver_end")) for entry in ordered])
        calls += rows
    return calls
