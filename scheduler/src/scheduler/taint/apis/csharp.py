"""API extraction for C#, after the Java extraction (java.py).

The receiver's type comes from the same file, as in Java: declarations in the
method before the call (also `var x = new T(...)`), parameters, foreach and
catch variables, fields of the file; `this.x`; a class name (static call) or a
qualified name; `new T(...).m()`, `((T) x).m()`, string literals. Chained calls
get `returned_by`.

Simple names are completed through the `using` directives, which work like
wildcard imports in Java: an alias (`using P = System.Diagnostics.Process;`),
a class in the file, a class of the project in the same namespace or in a
namespace of a `using`, else exactly one `using` of a namespace outside the
project (assumed). With several such namespaces the simple name is kept
("simple name"): C# files usually have several `using` directives, and
OpenGrep matches the simple name as the code writes it. Keyword types
(`string`, `int`, ...) are the types of `System`.

Not done: types of properties and of return values, extension methods,
`global using` from other files, partial classes across files.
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

KEY = "csharp"
LANGUAGES = ("C#",)
EXTENSIONS = (".cs",)
EXCLUDED_OWNERS = ("Xunit.", "NUnit.", "Microsoft.VisualStudio.TestTools.", "Moq.", "FluentAssertions.", "NSubstitute.")

RULES = """\
  - id: csharp-call
    languages: [csharp]
    severity: INFO
    message: x
    pattern: $O.$M($...ARGS)
  - id: csharp-no-receiver
    languages: [csharp]
    severity: INFO
    message: x
    patterns:
      - pattern: $M($...ARGS)
      - metavariable-regex:
          metavariable: $M
          regex: ^[A-Za-z_][A-Za-z0-9_]*$
  - id: csharp-new
    languages: [csharp]
    severity: INFO
    message: x
    pattern: new $T($...ARGS)
  - id: csharp-local
    languages: [csharp]
    severity: INFO
    message: x
    patterns:
      - pattern-either:
          - pattern: $T $V = $E;
          - pattern: $T $V;
          - pattern: var $V = $E;
      - focus-metavariable: $V
  - id: csharp-parameter
    languages: [csharp]
    severity: INFO
    message: x
    patterns:
      - pattern: $R $F(..., $T $V, ...) { ... }
      - focus-metavariable: $V
  - id: csharp-foreach
    languages: [csharp]
    severity: INFO
    message: x
    patterns:
      - pattern: "foreach ($T $V in $E) $S;"
      - focus-metavariable: $V
  - id: csharp-method
    languages: [csharp]
    severity: INFO
    message: x
    pattern: $R $F(...) { ... }
"""

KEYWORD_TYPES = {
    "string": "System.String", "object": "System.Object", "bool": "System.Boolean", "byte": "System.Byte",
    "sbyte": "System.SByte", "char": "System.Char", "decimal": "System.Decimal", "double": "System.Double",
    "float": "System.Single", "int": "System.Int32", "uint": "System.UInt32", "long": "System.Int64",
    "ulong": "System.UInt64", "short": "System.Int16", "ushort": "System.UInt16", "nint": "System.IntPtr",
    "nuint": "System.UIntPtr",
}
NO_TYPE = {"var", "dynamic", "void"}
NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
DOTTED_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")
DECLARATIONS = {"local", "parameter", "foreach", "catch"}
CLASS = re.compile(r"\b(?:class|interface|enum|struct|record)\s+([A-Z][A-Za-z0-9_]*)")
NAMESPACE = re.compile(rb"^\s*namespace\s+([\w.]+)", re.M)
USING = re.compile(rb"^\s*(?:global\s+)?using\s+(static\s+)?(?:(\w+)\s*=\s*)?([\w.]+(?:<[^;]*>)?)\s*;", re.M)
CATCH = re.compile(rb"\bcatch\s*\(\s*([\w.]+)\s+([A-Za-z_][\w]*)\s*\)")
CAST = re.compile(r"^\(\s*([\w.<>?,\[\]\s]+?)\s*\)")
LITERAL = re.compile(r'^@?\$?"(?:[^"\\]|\\.)*"$')
NEW = re.compile(r"^new\s+([\w.\s<>,?\[\]]+?)\s*\(")
NEW_TYPE = re.compile(r"^new\s+([\w.<>,?\s]+?)\s*[({]")
KINDS = {"method": "method", "no_receiver": "function", "constructor": "constructor"}


@dataclass
class CSharpFile(SourceFile):
    namespace: str = ""
    aliases: dict[str, str] = field(default_factory=dict)  # using P = X.Y;
    usings: list[str] = field(default_factory=list)  # using X.Y; (namespaces)
    static_usings: list[str] = field(default_factory=list)  # using static X.Y;
    methods: list[tuple[int, int]] = field(default_factory=list)
    method_names: set[str] = field(default_factory=set)
    declarations: dict[str, list[tuple[int, str, str]]] = field(default_factory=lambda: defaultdict(list))
    classes: set[str] = field(default_factory=set)
    base: str = ""  # base class of the first class of the file (type text)

    def __post_init__(self) -> None:
        text = self.text.decode("utf-8", errors="replace")
        self.classes = set(CLASS.findall(text))
        namespace = NAMESPACE.search(self.text)
        self.namespace = namespace.group(1).decode() if namespace else ""
        for match in USING.finditer(self.text):
            static, alias, name = match.group(1), match.group(2), match.group(3).decode()
            if alias:
                self.aliases[alias.decode()] = name
            elif static:
                self.static_usings.append(name)
            else:
                self.usings.append(name)
        head = re.search(r"\bclass\s+[A-Z]\w*\s*(?:<[^>]*>)?\s*:\s*([\w.<>, ]+?)\s*(?:where\b|\{)", text)
        if head:
            first = head.group(1).split(",")[0].strip()
            interface = len(first) > 1 and first[0] == "I" and first[1].isupper()
            self.base = "" if interface else re.sub(r"<.*", "", first)
        for match in CATCH.finditer(self.text):
            self.declarations[match.group(2).decode()].append((match.start(2), "catch", match.group(1).decode()))

    @property
    def own(self) -> str:
        """The first class of the file, qualified: the owner of its own methods."""
        name = next(iter(sorted(self.classes, key=lambda item: self.text.find(item.encode()))), Path(self.path).stem)
        return f"{self.namespace}.{name}" if self.namespace else name


def language_of(path: str) -> str:
    return "C#"


def read(project: Path, data: Mapping) -> dict[str, CSharpFile]:
    files = {path: CSharpFile(path, source.text) for path, source in read_files(project, data, EXTENSIONS).items()}
    for match in matches_for(data, KEY):
        file = files.get(relative(match.get("path", "")))
        if file is None:
            continue
        kind = rule_kind(match)
        start, end = match["start"]["offset"], match["end"]["offset"]
        if kind == "method":
            file.methods.append((start, end))
            name = metavariable(file, match, "$F")
            if name:
                file.method_names.add(name[0])
        elif kind in DECLARATIONS:
            name = metavariable(file, match, "$V")
            type_text = metavariable(file, match, "$T")
            if name is None:
                continue
            if type_text is None:  # var x = ...: the type of `new T(...)`, else none
                value = metavariable(file, match, "$E")
                new = NEW_TYPE.match(value[0].strip()) if value else None
                type_text = (new.group(1), 0, 0) if new else ("var", 0, 0)
            file.declarations[name[0]].append((name[1], kind, type_text[0]))
        elif kind in ("call", "no-receiver", "new"):
            read_call(file, match, kind, start, end)
    return files


def read_call(file: CSharpFile, match: Mapping, kind: str, start: int, end: int) -> None:
    arguments = metavariable(file, match, "$...ARGS")
    entry = {"line": match["start"]["line"], "offset": start, "end": end,
             "arguments": count_arguments(arguments[0] if arguments else "")}
    if kind == "call":
        receiver, method = metavariable(file, match, "$O"), metavariable(file, match, "$M")
        if receiver is None or method is None or receiver[1] == method[1]:
            return
        entry.update(kind="method", receiver=" ".join(receiver[0].split()), method=method[0], receiver_end=receiver[2])
    elif kind == "no-receiver":
        method = metavariable(file, match, "$M")
        if method is None or method[0] in ("this", "base", "nameof", "typeof", "sizeof", "default"):
            return
        entry.update(kind="no_receiver", receiver="", method=method[0])
    else:
        type_text = metavariable(file, match, "$T")
        if type_text is None or re.match(r"new\s+[^(\[{]*\[", file.snippet(start, end)):
            return  # array creation
        entry.update(kind="constructor", receiver="", method="<init>", type_text=type_text[0])
    file.calls.append(entry)


class Types:
    def __init__(self, files: dict[str, CSharpFile]):
        self.classes: set[str] = set()
        for file in files.values():
            self.classes |= {f"{file.namespace}.{name}" if file.namespace else name for name in file.classes}
        self.namespaces = {file.namespace for file in files.values() if file.namespace}

    def internal(self, full: str) -> bool:
        parts = full.split(".")
        return full in self.classes or any(".".join(parts[:index]) in self.namespaces for index in range(1, len(parts)))

    def resolve(self, file: CSharpFile, text: str) -> tuple[str | None, str]:
        name = re.sub(r"\[[^\]]*\]\s*", "", text) if text.lstrip().startswith("[") else text  # attributes
        name = re.sub(r"\b(?:ref|out|in|params|readonly|const|static)\s+", "", name)
        while "<" in name:
            stripped = re.sub(r"<[^<>]*>", "", name)
            if stripped == name:
                break
            name = stripped
        name = "".join(name.split()).rstrip("?")
        array = ""
        while name.endswith("[]"):
            array += "[]"
            name = name[:-2]
        if name in NO_TYPE:
            return None, name
        if name in KEYWORD_TYPES:
            return KEYWORD_TYPES[name] + array, "keyword type"
        if name.startswith("global::"):
            name = name[8:]
        if not (NAME.match(name) or DOTTED_NAME.match(name)):
            return None, "no type"
        first, _, rest = name.partition(".")
        full, how = self.simple(file, first)
        if rest:
            if full is not None and how != "simple name":
                return f"{full}.{rest}{array}", how  # nested class or alias
            return name + array, "qualified"
        return (full + array, how) if full else (None, how)

    def simple(self, file: CSharpFile, name: str) -> tuple[str | None, str]:
        if name in file.aliases:
            return file.aliases[name], "using alias"
        if name in file.classes:
            return (f"{file.namespace}.{name}" if file.namespace else name), "class in the file"
        namespace = file.namespace
        while namespace:  # the namespace and its parents
            if f"{namespace}.{name}" in self.classes:
                return f"{namespace}.{name}", "same namespace"
            namespace = namespace.rpartition(".")[0]
        if name in self.classes:
            return name, "class of the project"
        for using in file.usings:
            if f"{using}.{name}" in self.classes:
                return f"{using}.{name}", "using (project)"
        external = [using for using in file.usings if using not in self.namespaces]
        if len(name) == 1:
            return None, "type parameter"
        if len(external) == 1:
            return f"{external[0]}.{name}", "using (assumed)"
        return name, "simple name"


def methods_around(file: CSharpFile, offset: int) -> list[tuple[int, int]]:
    return sorted((span for span in file.methods if span[0] <= offset < span[1]), key=lambda span: span[1] - span[0])


def variable(file: CSharpFile, name: str, offset: int) -> tuple[str, str] | None:
    candidates = file.declarations.get(name, [])
    for start, end in methods_around(file, offset):
        before = [item for item in candidates if start <= item[0] <= offset and item[0] < end]
        if before:
            return max(before)[2], max(before)[1]
    fields = [item for item in candidates if item[1] == "local" and not methods_around(file, item[0])]
    if fields:
        return fields[0][2], "field"
    return None


def receiver_type(types: Types, file: CSharpFile, call: dict) -> tuple[str | None, str]:
    if call["kind"] == "constructor":
        return types.resolve(file, call["type_text"])
    receiver = call["receiver"]
    if call["kind"] == "no_receiver" or receiver in ("this", "base"):
        if receiver != "base" and call["method"] in file.method_names:
            return file.own, "own method"
        if len(file.static_usings) == 1 and receiver != "base":
            return types.resolve(file, file.static_usings[0])[0], "using static (assumed)"
        if file.base:
            resolved, _ = types.resolve(file, file.base)
            return resolved, "base class (assumed)" if resolved else "base class not resolved"
        return None, "local function, inherited or using static"
    while receiver.startswith("(") and closing_bracket(receiver, 0) == len(receiver):
        inner = receiver[1:-1].strip()
        cast = CAST.match(inner)
        if cast and inner[cast.end():].strip():
            resolved, how = types.resolve(file, cast.group(1))
            return resolved, how if resolved is None else "cast"
        receiver = inner
    if LITERAL.match(receiver):
        return "System.String", "literal"
    new = NEW.match(receiver)
    if new:
        end = closing_bracket(receiver, new.end() - 1)
        if end > 0 and not receiver[end:].strip():
            return types.resolve(file, new.group(1))
    if receiver.startswith("this.") and NAME.match(receiver[5:]):
        fields = [item for item in file.declarations.get(receiver[5:], [])
                  if item[1] == "local" and not methods_around(file, item[0])]
        if fields:
            resolved, how = types.resolve(file, fields[0][2])
            return resolved, how if resolved is None else "declaration (field)"
        return None, "field not in the file"
    if NAME.match(receiver):
        declaration = variable(file, receiver, call["offset"])
        if declaration:
            resolved, how = types.resolve(file, declaration[0])
            return resolved, how if resolved is None else f"declaration ({declaration[1]})"
        if receiver[:1].isupper():
            return types.resolve(file, receiver)  # static call through the class name (or a property)
        return None, "variable not in the file"
    if DOTTED_NAME.match(receiver):
        first = receiver.split(".")[0]
        if variable(file, first, call["offset"]) or first in file.declarations or first[:1].islower():
            return None, "member of an object"
        last = receiver.rsplit(".", 1)[1]
        head, _ = types.resolve(file, receiver.rsplit(".", 1)[0])
        if head and head in types.classes:
            return None, "static member"
        return types.resolve(file, receiver) if last[:1].isupper() else (None, "member of an object")
    return None, "expression (chained, cast, index)"


def extract(project: Path, data: Mapping) -> list[Call]:
    files = read(project, data)
    types = Types(files)
    calls: list[Call] = []
    for file in sorted(files.values(), key=lambda item: item.path):
        ordered = sorted(file.calls, key=lambda item: (item["offset"], item["end"]))
        rows = []
        for entry in ordered:
            resolved, how = receiver_type(types, file, entry)
            origin = "unknown" if resolved is None else "internal" if types.internal(resolved) else "external"
            rows.append(Call(file.path, entry["line"], KINDS[entry["kind"]], entry["receiver"], entry["method"],
                             entry["arguments"], resolved or "", "", how, origin))
        chain(rows, [(entry["offset"], entry["end"], entry.get("receiver_end")) for entry in ordered])
        calls += rows
    return calls
