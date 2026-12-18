"""API extraction for Python: calls with the module path they go to.

Python has no declared types, so the owner of a call is the module path of
its receiver, as the imports of the file give it:
- `import os`, `import os.path as osp`: `os.system(...)`, `osp.join(...)` go to
  `os` and `os.path`;
- `from flask import request`: `request.args.get(...)` goes to
  `flask.request.args`; `from subprocess import Popen`: `Popen(...)` is
  `subprocess.Popen`;
- variables: `x = mod.Class(...)` gives x the type `mod.Class` (a name with
  a capital letter is taken for a class); `x = mod.f(...)` and
  `with mod.f(...) as x` make x the return value of `mod.f` (`returned_by`);
  a parameter annotation (`def f(req: Request)`) gives the annotated type;
- built-in functions (`open`, `eval`, `exec`, ...) and string literals belong
  to `builtins`.

Internal: relative imports and modules whose first part is a folder or file
of the project. OpenGrep resolves the imports the same way when it matches
`os.path.join(...)` or `flask.request.args.get(...)`, so the rules can use the
module paths.

Not done: types of attributes (`self.db`), return types of functions of the
project, star imports, imports inside functions are read like the others.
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

KEY = "python"
LANGUAGES = ("Python",)
EXTENSIONS = (".py", ".pyi")
EXCLUDED_OWNERS = ("pytest", "unittest", "mock", "hypothesis")

RULES = """\
  - id: python-call
    languages: [python]
    severity: INFO
    message: x
    pattern: $O.$M($...ARGS)
  - id: python-no-receiver
    languages: [python]
    severity: INFO
    message: x
    patterns:
      - pattern: $M($...ARGS)
      - metavariable-regex:
          metavariable: $M
          regex: ^[A-Za-z_][A-Za-z0-9_]*$
  - id: python-assign
    languages: [python]
    severity: INFO
    message: x
    patterns:
      - pattern: $V = $E
      - metavariable-regex:
          metavariable: $V
          regex: ^[A-Za-z_][A-Za-z0-9_]*$
  - id: python-with
    languages: [python]
    severity: INFO
    message: x
    patterns:
      - pattern: "with $E as $V: ..."
      - focus-metavariable: $V
  - id: python-parameter
    languages: [python]
    severity: INFO
    message: x
    patterns:
      - pattern-either:
          - pattern: "def $F(..., $V: $T, ...): ..."
          - pattern: "def $F(..., $V: $T = $D, ...): ..."
      - focus-metavariable: $V
  - id: python-function
    languages: [python]
    severity: INFO
    message: x
    pattern: "def $F(...): ..."
"""

BUILTINS = set("""
abs aiter all anext any ascii bin bool breakpoint bytearray bytes callable chr classmethod compile complex delattr
dict dir divmod enumerate eval exec filter float format frozenset getattr globals hasattr hash help hex id input int
isinstance issubclass iter len list locals map max memoryview min next object oct open ord pow print property range
repr reversed round set setattr slice sorted staticmethod str sum super tuple type vars zip __import__
""".split())
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
DOTTED_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")
IMPORT = re.compile(rb"^[ \t]*import[ \t]+([^\n#;]+)", re.M)
FROM_IMPORT = re.compile(rb"^[ \t]*from[ \t]+(\.*[\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n#;]+)", re.M)
CLASS = re.compile(rb"^[ \t]*class[ \t]+([A-Za-z_]\w*)", re.M)
LITERAL = re.compile(r"""^[rbuf]*("[^"]*"|'[^']*')$""", re.I)
CALL = re.compile(r"^([A-Za-z_][\w.]*)\s*\(")
KINDS = {"method": "method", "no_receiver": "function"}


@dataclass
class PythonFile(SourceFile):
    bindings: dict[str, str] = field(default_factory=dict)  # name in the file -> module path
    functions: list[tuple[int, int]] = field(default_factory=list)
    function_names: set[str] = field(default_factory=set)
    classes: set[str] = field(default_factory=set)
    # name -> (offset, kind, text): kind "assign" (text: the value), "with" (the context expression),
    # "parameter" (the annotation)
    declarations: dict[str, list[tuple[int, str, str]]] = field(default_factory=lambda: defaultdict(list))

    def __post_init__(self) -> None:
        self.classes = {match.group(1).decode() for match in CLASS.finditer(self.text)}
        for match in IMPORT.finditer(self.text):
            for part in match.group(1).decode(errors="replace").split(","):
                name, _, alias = part.strip().partition(" as ")
                name, alias = name.strip(), alias.strip()
                if name:
                    self.bindings[alias or name.split(".")[0]] = name if alias else name.split(".")[0]
        for match in FROM_IMPORT.finditer(self.text):
            module = match.group(1).decode()
            for part in match.group(2).decode(errors="replace").strip("()").split(","):
                name, _, alias = part.strip().partition(" as ")
                name, alias = name.strip(), alias.strip()
                if name and name != "*" and NAME.match(name):
                    separator = "" if module.endswith(".") else "."
                    self.bindings[alias or name] = f"{module}{separator}{name}"

    @property
    def module(self) -> str:
        """The file's own module path, for its own functions."""
        parts = list(Path(self.path).with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        return ".".join(parts) or Path(self.path).stem


def language_of(path: str) -> str:
    return "Python"


def read(project: Path, data: Mapping) -> dict[str, PythonFile]:
    files = {path: PythonFile(path, source.text) for path, source in read_files(project, data, EXTENSIONS).items()}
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
        elif kind in ("assign", "with", "parameter"):
            name = metavariable(file, match, "$V")
            value = metavariable(file, match, "$T" if kind == "parameter" else "$E")
            if name and value:
                file.declarations[name[0]].append((name[1], kind, value[0].strip()))
        elif kind in ("call", "no-receiver"):
            read_call(file, match, kind, start, end)
    return files


def read_call(file: PythonFile, match: Mapping, kind: str, start: int, end: int) -> None:
    if start > 0 and file.text[start - 1:start] == b"@":
        return  # a decorator, counted where it is called
    arguments = metavariable(file, match, "$...ARGS")
    entry = {"line": match["start"]["line"], "offset": start, "end": end,
             "arguments": count_arguments(arguments[0] if arguments else "")}
    if kind == "call":
        receiver, method = metavariable(file, match, "$O"), metavariable(file, match, "$M")
        if receiver is None or method is None or receiver[1] == method[1]:
            return
        entry.update(kind="method", receiver=" ".join(receiver[0].split()), method=method[0], receiver_end=receiver[2])
    else:
        method = metavariable(file, match, "$M")
        if method is None:
            return
        entry.update(kind="no_receiver", receiver="", method=method[0])
    file.calls.append(entry)


class Modules:
    def __init__(self, files: dict[str, PythonFile]):
        # Folders and files of the project: an import of one of them is internal.
        self.own = {part for file in files.values() for part in Path(file.path).with_suffix("").parts}

    def internal(self, path: str) -> bool:
        return path.startswith(".") or path.split(".")[0] in self.own

    def path(self, file: PythonFile, text: str) -> tuple[str | None, str]:
        """A name or dotted name of the code -> module path, if its first part is imported or built in."""
        first, _, rest = text.partition(".")
        if first in file.bindings:
            return file.bindings[first] + ("." + rest if rest else ""), "import"
        if first in file.classes:
            return f"{file.module}.{text}", "class in the file"
        if first in BUILTINS and not rest:
            return f"builtins.{first}", "built-in"
        return None, "not imported"


def functions_around(file: PythonFile, offset: int) -> list[tuple[int, int]]:
    return sorted((span for span in file.functions if span[0] <= offset < span[1]), key=lambda span: span[1] - span[0])


def declaration(file: PythonFile, name: str, offset: int) -> tuple[str, str, int] | None:
    """The last declaration of a variable before the offset, in the innermost function that has one, else at
    module level: (text, kind, offset)."""
    candidates = [item for item in file.declarations.get(name, []) if item[0] < offset]
    for start, end in functions_around(file, offset):
        inside = [item for item in candidates if start <= item[0] < end]
        if inside:
            return max(inside)[2], max(inside)[1], max(inside)[0]
    top = [item for item in candidates if not functions_around(file, item[0])]
    return (max(top)[2], max(top)[1], max(top)[0]) if top else None


def value_type(modules: Modules, file: PythonFile, text: str, kind: str, offset: int,
               depth: int = 0) -> tuple[str | None, str, str]:
    """(type, returned_by, resolution) of a variable from its declaration at `offset`."""
    if kind == "parameter":
        annotation = text.strip("\"'")
        annotation = re.sub(r"\[.*", "", annotation).split("|")[0].strip()
        if annotation.startswith("Optional"):
            return None, "", "annotation (Optional)"
        resolved, how = modules.path(file, annotation) if DOTTED_NAME.match(annotation) or NAME.match(annotation) \
            else (None, "")
        if resolved is None and annotation in BUILTINS:
            return f"builtins.{annotation}", "", "annotation"
        return resolved, "", "annotation" if resolved else "annotation not resolved"
    if LITERAL.match(text):
        return "builtins.str", "", "literal"
    call = CALL.match(text)
    if call and closing_bracket(text, call.end() - 1) == len(text):
        resolved, _ = modules.path(file, call.group(1))
        variable, _, method = call.group(1).rpartition(".")
        declared = declaration(file, variable, offset) if NAME.match(variable) and depth < 3 else None
        if resolved is None and declared is not None:  # x = y.m(...): the method of y's type or value
            owner, returned, _ = value_type(modules, file, declared[0], declared[1], declared[2], depth + 1)
            receiver = owner or (f"({returned}())" if returned else "")
            if receiver:
                return None, f"{receiver}.{method}", "return value of a call"
        if resolved is None:
            return None, "", "value of a call not imported"
        last = resolved.rsplit(".", 1)[-1]
        if last[:1].isupper():
            return resolved, "", "assignment (constructor)"
        owner, _, method = resolved.rpartition(".")
        return None, f"{owner}.{method}" if owner else resolved, "return value of a call"
    if NAME.match(text) or DOTTED_NAME.match(text):
        resolved, how = modules.path(file, text)
        return resolved, "", "assignment (module)" if resolved else "assignment"
    return None, "", "assignment (expression)"


def receiver_type(modules: Modules, file: PythonFile, call: dict) -> tuple[str | None, str, str]:
    """(owner, returned_by, resolution) of a call."""
    if call["kind"] == "no_receiver":
        name = call["method"]
        declared = declaration(file, name, call["offset"])
        if declared is None and name in file.function_names:
            return file.module, "", "own function"
        if declared is None and name in file.classes:
            return file.module, "", "class in the file"
        resolved, how = modules.path(file, name)
        if resolved is None:
            return None, "", "not imported"
        owner = resolved.rpartition(".")[0] or resolved
        return owner, "", how
    receiver = call["receiver"]
    if LITERAL.match(receiver):
        return "builtins.str", "", "literal"
    if receiver in ("self", "cls"):
        return file.module, "", "own method"
    first = receiver.split(".")[0]
    if NAME.match(first) and (NAME.match(receiver) or DOTTED_NAME.match(receiver)):
        declared = declaration(file, first, call["offset"])
        if declared is not None:
            if first != receiver:
                return None, "", "attribute of a variable"
            resolved, returned, how = value_type(modules, file, *declared)
            return resolved, returned, how
        if first in ("self", "cls"):
            return None, "", "attribute of self"
        resolved, how = modules.path(file, receiver)
        return resolved, "", how
    return None, "", "expression (chained, index)"


def extract(project: Path, data: Mapping) -> list[Call]:
    files = read(project, data)
    modules = Modules(files)
    calls: list[Call] = []
    for file in sorted(files.values(), key=lambda item: item.path):
        ordered = sorted(file.calls, key=lambda item: (item["offset"], item["end"]))
        rows = []
        for entry in ordered:
            owner, returned, how = receiver_type(modules, file, entry)
            method = entry["method"]
            if entry["kind"] == "no_receiver" and owner and owner != file.module and not owner.startswith("builtins"):
                method = (modules.path(file, method)[0] or method).rsplit(".", 1)[-1]  # the imported name
            origin = "unknown" if owner is None else "internal" if modules.internal(owner) else "external"
            if returned:
                origin = "internal" if modules.internal(returned) else "unknown"
            rows.append(Call(file.path, entry["line"], KINDS[entry["kind"]], entry["receiver"], method,
                             entry["arguments"], owner or "", returned, how, origin))
        chain(rows, [(entry["offset"], entry["end"], entry.get("receiver_end")) for entry in ordered])
        calls += rows
    return calls
