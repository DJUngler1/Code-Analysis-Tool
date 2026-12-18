"""API extraction for Rust: calls with the path of their type or module.

- Path calls (`Command::new(...)`, `fs::read_to_string(...)`): the path is
  completed through the `use` declarations of the file (`use std::process::
  Command;`, `use std::{fs, io::Read as R};`); the call's owner is that path.
- Method calls (`cmd.arg(...)`): the receiver's type comes from its
  declaration in the same function before the call: `let x: T = ...`, a
  parameter `x: &T`, or `let x = T::new(...)` (an associated function with a
  constructor-like name, assumed to return T). `let x = p::f(...)` makes x the
  return value of `p::f` (`returned_by`), as do chained calls.
- Free functions (`read_to_string(...)` after `use std::fs::read_to_string;`):
  the owner is the module of the import.
- Types and functions of the prelude (`String`, `Vec`, `Box`, ...) belong to
  `std`; `Some`, `Ok`, `Err` are no calls.

Internal: `crate::`, `self::` and `super::` paths and modules of the crate
(files and folders of the project, the package name of Cargo.toml).
OpenGrep resolves `use` declarations when it matches
`std::process::Command::new(...)`, so the rules can use the paths.

Not done: return types of methods (only the constructor-like names above),
trait methods, types inferred by the compiler, macros (`format!`, `println!`).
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

KEY = "rust"
LANGUAGES = ("Rust",)
EXTENSIONS = (".rs",)
EXCLUDED_OWNERS = ("mockall", "proptest", "quickcheck", "rstest")

RULES = """\
  - id: rust-call
    languages: [rust]
    severity: INFO
    message: x
    pattern: $O.$M($...ARGS)
  - id: rust-no-receiver
    languages: [rust]
    severity: INFO
    message: x
    patterns:
      - pattern: $M($...ARGS)
      - metavariable-regex:
          metavariable: $M
          regex: ^[A-Za-z_][A-Za-z0-9_]*$
  - id: rust-let
    languages: [rust]
    severity: INFO
    message: x
    patterns:
      - pattern-either:
          - pattern: "let $V: $T = $E;"
          - pattern: "let $V = $E;"
      - focus-metavariable: $V
  - id: rust-parameter
    languages: [rust]
    severity: INFO
    message: x
    patterns:
      - pattern: "fn $F(..., $V: $T, ...) { ... }"
      - focus-metavariable: $V
  - id: rust-function
    languages: [rust]
    severity: INFO
    message: x
    pattern: "fn $F(...) { ... }"
"""

PRELUDE = {"String": "std::string::String", "Vec": "std::vec::Vec", "Box": "std::boxed::Box",
           "Option": "std::option::Option", "Result": "std::result::Result", "ToString": "std::string::ToString",
           "drop": "std::mem::drop"}
PRIMITIVES = {"str", "bool", "char", "i8", "i16", "i32", "i64", "i128", "isize", "u8", "u16", "u32", "u64", "u128",
              "usize", "f32", "f64"}
NOT_CALLS = {"Some", "Ok", "Err", "None"}
CONSTRUCTOR = re.compile(r"^(?:new|default|open|connect|create|build|builder|from\w*|with\w*|try_new|try_from\w*)$")
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PATH = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*$")
USE = re.compile(rb"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?use[ \t]+([^;]+);", re.M)
MOD = re.compile(rb"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+([A-Za-z_]\w*)", re.M)
PACKAGE = re.compile(r'^\s*name\s*=\s*"([^"]+)"', re.M)
LITERAL = re.compile(r'^b?r?#*"')
PATH_CALL = re.compile(r"^((?:[A-Za-z_][A-Za-z0-9_]*::)+)([A-Za-z_][A-Za-z0-9_]*)\s*(?:::<[^()]*>)?\s*\(")
UNWRAP = re.compile(r"(?:\.(?:unwrap|expect|unwrap_or_default)\([^()]*\)|\?|\.await)+$")
KINDS = {"method": "method", "path": "function", "no_receiver": "function"}


@dataclass
class RustFile(SourceFile):
    uses: dict[str, str] = field(default_factory=dict)  # name in the file -> path
    globs: list[str] = field(default_factory=list)  # use a::b::*;
    modules: set[str] = field(default_factory=set)  # mod x;
    functions: list[tuple[int, int]] = field(default_factory=list)
    function_names: set[str] = field(default_factory=set)
    declarations: dict[str, list[tuple[int, str, str]]] = field(default_factory=lambda: defaultdict(list))

    def __post_init__(self) -> None:
        self.modules = {match.group(1).decode() for match in MOD.finditer(self.text)}
        for match in USE.finditer(self.text):
            tree = re.sub(r"\s+as\s+", "@", match.group(1).decode(errors="replace"))  # "@" marks an alias
            self._use("", re.sub(r"\s+", "", tree))

    def _use(self, prefix: str, tree: str) -> None:
        """One `use` tree without spaces, aliases marked with "@": `a::b::{c,d::e@f,self}`."""
        brace = tree.find("{")
        if brace >= 0 and tree.endswith("}"):
            base = prefix + tree[:brace]
            for part in _split_top(tree[brace + 1:-1]):
                if part == "self":
                    self.uses[base.rstrip(":").rsplit("::", 1)[-1]] = base.rstrip(":")
                elif part:
                    self._use(base, part)
            return
        path, _, alias = tree.partition("@")
        path = prefix + (path if alias else tree)
        if path.endswith("::*"):
            self.globs.append(path[:-3])
        elif alias and alias != "_":
            self.uses[alias] = path
        elif not alias:
            self.uses[path.rsplit("::", 1)[-1]] = path


def _split_top(text: str) -> list[str]:
    parts, depth, current = [], 0, ""
    for char in text:
        if char == "," and depth == 0:
            parts.append(current)
            current = ""
            continue
        depth += char == "{"
        depth -= char == "}"
        current += char
    return parts + [current]


def language_of(path: str) -> str:
    return "Rust"


def read(project: Path, data: Mapping) -> dict[str, RustFile]:
    files = {path: RustFile(path, source.text) for path, source in read_files(project, data, EXTENSIONS).items()}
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
        elif kind in ("let", "parameter"):
            name, type_text, value = (metavariable(file, match, key) for key in ("$V", "$T", "$E"))
            if name and type_text:
                file.declarations[name[0]].append((name[1], "type", type_text[0]))
            elif name and value:
                file.declarations[name[0]].append((name[1], "value", value[0].strip()))
        elif kind in ("call", "no-receiver"):
            read_call(file, match, kind, start, end)
    return files


def read_call(file: RustFile, match: Mapping, kind: str, start: int, end: int) -> None:
    arguments = metavariable(file, match, "$...ARGS")
    entry = {"line": match["start"]["line"], "offset": start, "end": end,
             "arguments": count_arguments(arguments[0] if arguments else "")}
    if kind == "call":
        receiver, method = metavariable(file, match, "$O"), metavariable(file, match, "$M")
        if receiver is None or method is None or receiver[1] == method[1]:
            return
        separator = file.snippet(receiver[2], method[1]).strip()
        if separator.startswith("::"):
            entry.update(kind="path", receiver=re.sub(r"::<.*?>", "", "".join(receiver[0].split())),
                         method=method[0])
        else:
            entry.update(kind="method", receiver=" ".join(receiver[0].split()), method=method[0],
                         receiver_end=receiver[2])
    else:
        method = metavariable(file, match, "$M")
        if method is None or method[0] in NOT_CALLS:
            return
        entry.update(kind="no_receiver", receiver="", method=method[0])
    file.calls.append(entry)


class Crate:
    def __init__(self, project: Path, files: dict[str, RustFile]):
        self.own = {"crate", "self", "super", "Self"}
        for file in files.values():
            self.own |= set(Path(file.path).with_suffix("").parts) | file.modules
        for manifest in project.glob("**/Cargo.toml"):
            if "target" in manifest.parts:
                continue
            try:
                package = PACKAGE.search(manifest.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            if package:
                self.own.add(package.group(1).replace("-", "_"))
        self.own -= {"std", "core", "alloc", "src", "lib", "main", "mod"}

    def internal(self, path: str) -> bool:
        return path.split("::")[0] in self.own

    def resolve(self, file: RustFile, text: str) -> tuple[str | None, str]:
        """A type or path of the code -> full path."""
        name = re.sub(r"^&\s*(?:'\w+\s+)?(?:mut\s+)?", "", text.strip())
        name = re.sub(r"^(?:dyn|impl)\s+", "", name)
        while "<" in name:
            stripped = re.sub(r"<[^<>]*>", "", name)
            if stripped == name:
                break
            name = stripped
        name = "".join(name.split())
        if name in PRIMITIVES:
            return name, "primitive"
        if not PATH.match(name):
            return None, "no type"
        first, _, rest = name.partition("::")
        if first in file.uses:
            return file.uses[first] + ("::" + rest if rest else ""), "use"
        if first in PRELUDE and not rest:
            return PRELUDE[first], "prelude"
        if first in ("std", "core", "alloc", "crate", "self", "super") or rest:
            return name, "path"
        if first in file.function_names or first in file.modules:
            return f"crate::{name}", "item of the file"
        if len(file.globs) == 1:
            return f"{file.globs[0]}::{name}", "glob import (assumed)"
        return None, "not resolved"


def functions_around(file: RustFile, offset: int) -> list[tuple[int, int]]:
    return sorted((span for span in file.functions if span[0] <= offset < span[1]), key=lambda span: span[1] - span[0])


def declaration(file: RustFile, name: str, offset: int) -> tuple[str, str] | None:
    candidates = [item for item in file.declarations.get(name, []) if item[0] < offset]
    for start, end in functions_around(file, offset):
        inside = [item for item in candidates if start <= item[0] < end]
        if inside:
            return max(inside)[2], max(inside)[1]
    return None


def value_type(crate: Crate, file: RustFile, text: str) -> tuple[str | None, str, str]:
    value = UNWRAP.sub("", text.strip())
    if LITERAL.match(value):
        return "str", "", "literal"
    call = PATH_CALL.match(value)
    if call and closing_bracket(value, value.index("(", call.end(2))) == len(value):
        owner, _ = crate.resolve(file, call.group(1)[:-2])
        if owner is None:
            return None, "", "value of a call not resolved"
        if CONSTRUCTOR.match(call.group(2)) and owner.rsplit("::", 1)[-1][:1].isupper():
            return owner, "", "constructor (assumed)"
        return None, f"{owner}.{call.group(2)}", "return value of a call"
    return None, "", "value (expression)"


def receiver_type(crate: Crate, file: RustFile, call: dict) -> tuple[str | None, str, str]:
    """(owner, returned_by, resolution) of a call."""
    if call["kind"] == "path":
        resolved, how = crate.resolve(file, call["receiver"])
        return resolved, "", how
    if call["kind"] == "no_receiver":
        name = call["method"]
        if name in file.function_names and name not in file.uses:
            return "crate", "", "own function"
        if name in file.uses:
            return file.uses[name].rpartition("::")[0] or file.uses[name], "", "use"
        if name in PRELUDE:
            return PRELUDE[name].rpartition("::")[0], "", "prelude"
        return None, "", "not resolved"
    receiver = call["receiver"]
    if LITERAL.match(receiver):
        return "str", "", "literal"
    if receiver == "self":
        return "crate", "", "own method"
    if NAME.match(receiver):
        declared = declaration(file, receiver, call["offset"])
        if declared is None:
            return None, "", "variable not in the function"
        if declared[1] == "type":
            resolved, how = crate.resolve(file, declared[0])
            return resolved, "", "declaration" if resolved else how
        return value_type(crate, file, declared[0])
    return None, "", "expression (chained, field, index)"


def extract(project: Path, data: Mapping) -> list[Call]:
    files = read(project, data)
    crate = Crate(project, files)
    calls: list[Call] = []
    for file in sorted(files.values(), key=lambda item: item.path):
        ordered = sorted(file.calls, key=lambda item: (item["offset"], item["end"]))
        rows = []
        for entry in ordered:
            owner, returned, how = receiver_type(crate, file, entry)
            if owner == "crate" and how == "own function":
                origin = "internal"
            else:
                origin = "unknown" if owner is None else "internal" if crate.internal(owner) else "external"
            if returned:
                origin = "internal" if crate.internal(returned) else "unknown"
            rows.append(Call(file.path, entry["line"], KINDS[entry["kind"]], entry["receiver"], entry["method"],
                             entry["arguments"], owner or "", returned, how, origin))
        chain(rows, [(entry["offset"], entry["end"], entry.get("receiver_end")) for entry in ordered])
        calls += rows
    return calls
