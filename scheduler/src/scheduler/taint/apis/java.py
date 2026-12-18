"""API extraction for Java: the logic of Thesis/Auswertung/apis_extrahieren.py, unchanged.

The receiver's type comes from the same file only:
- Variable or parameter: its declaration in the same method before the call,
  else in enclosing methods (lambdas, anonymous classes), else a field of the
  file. `var` has no type.
- `this.x`: field x. A class name (static call) or a fully qualified name:
  directly.
- Static field of a class of the project (`DatabaseHelper.JDBCtemplate`): the
  type from its declaration in that class's file. Static fields of external
  classes stay without a type.
- `new T(...).m()`: T. `((T) x).m()`: T. String literal: java.lang.String.
  `System.out/err/in`: built in.
- Without receiver or through `this`/`super`: a method defined in the file,
  else a static import, else the superclass from `extends`. If the
  superclasses are in the project, the method is looked up there; else the
  last known superclass is assumed (the method may be defined further up).
- Variables not declared in the file: a field of a superclass in the project,
  else a class with a lower-case name (only through an import, the same file
  or the same package).
- Chained calls `a.b().c()`: the type of `a.b()` is unknown (that would need
  the return type of b). `returned_by` then names the call whose return value
  the receiver is, e.g. `javax.servlet.http.HttpServletResponse.getWriter`.
- Anything else (fields of objects, array accesses, expressions): no type.

Simple class names are completed to the full name: a single import, a class
in the same file (also inner classes), a class of the project in the same
package (file name = class name), java.lang, else a single wildcard import
(`import a.b.*;`, assumed). With several wildcard imports the type stays open.
Internal means the type is in a package of the project; external is every
other resolved type.

Not done: real type resolution as a compiler does it. Fields of superclasses
outside the project, return types of chained calls and types behind `var`
stay open. Blocks inside a method are no scopes of their own (the last
declaration before the call applies). Method references (`Foo::bar`) are not
extracted.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from scheduler.taint.apis.core import (
    Call, SourceFile, chain, closing_bracket, count_arguments, matches_for, metavariable, read_files, rule_kind,
)

KEY = "java"
LANGUAGES = ("Java",)
EXTENSIONS = (".java",)
# Test libraries: left out of the candidates (IRIS, A.1).
EXCLUDED_OWNERS = ("org.junit.", "junit.", "org.mockito.", "org.assertj.", "org.hamcrest.", "org.testng.",
                   "org.springframework.test.")

RULES = """\
  - id: java-call
    languages: [java]
    severity: INFO
    message: x
    pattern: $O.$M($...ARGS)
  - id: java-no-receiver
    languages: [java]
    severity: INFO
    message: x
    patterns:
      - pattern: $M($...ARGS)
      - metavariable-regex:
          metavariable: $M
          regex: ^[A-Za-z_$][A-Za-z0-9_$]*$
  - id: java-new
    languages: [java]
    severity: INFO
    message: x
    pattern: new $T($...ARGS)
  - id: java-local
    languages: [java]
    severity: INFO
    message: x
    patterns:
      - pattern-either:
          - pattern: $T $V = $E;
          - pattern: $T $V;
      - focus-metavariable: $V
  - id: java-parameter
    languages: [java]
    severity: INFO
    message: x
    patterns:
      - pattern-either:
          - pattern: $R $F(..., $T $V, ...) { ... }
          - pattern: $F(..., $T $V, ...) { ... }
      - focus-metavariable: $V
  - id: java-lambda
    languages: [java]
    severity: INFO
    message: x
    patterns:
      - pattern: "($T $V) -> $B"
      - focus-metavariable: $V
  - id: java-foreach
    languages: [java]
    severity: INFO
    message: x
    patterns:
      - pattern: "for ($T $V : $E) $S;"
      - focus-metavariable: $V
  - id: java-catch
    languages: [java]
    severity: INFO
    message: x
    patterns:
      - pattern: try { ... } catch ($T $V) { ... }
      - focus-metavariable: $V
  - id: java-method
    languages: [java]
    severity: INFO
    message: x
    pattern-either:
      - pattern: $R $F(...) { ... }
      - pattern: $F(...) { ... }
  - id: java-import
    languages: [java]
    severity: INFO
    message: x
    pattern: import $X;
  - id: java-package
    languages: [java]
    severity: INFO
    message: x
    pattern: package $P;
"""

# Classes in java.lang (visible without import), read from the JDK (jimage, java.base, top level only).
JAVA_LANG = set("""
AbstractMethodError Appendable ArithmeticException ArrayIndexOutOfBoundsException ArrayStoreException AssertionError
AutoCloseable Boolean BootstrapMethodError Byte CharSequence Character Class ClassCastException ClassCircularityError
ClassFormatError ClassLoader ClassNotFoundException ClassValue CloneNotSupportedException Cloneable Comparable
Deprecated Double Enum EnumConstantNotPresentException Error Exception ExceptionInInitializerError Float
FunctionalInterface IllegalAccessError IllegalAccessException IllegalArgumentException IllegalCallerException
IllegalMonitorStateException IllegalStateException IllegalThreadStateException IncompatibleClassChangeError
IndexOutOfBoundsException InheritableThreadLocal InstantiationError InstantiationException Integer InternalError
InterruptedException Iterable LayerInstantiationException LinkageError Long MatchException Math Module ModuleLayer
NegativeArraySizeException NoClassDefFoundError NoSuchFieldError NoSuchFieldException NoSuchMethodError
NoSuchMethodException NullPointerException Number NumberFormatException Object OutOfMemoryError Override Package
Process ProcessBuilder ProcessHandle Readable Record ReflectiveOperationException Runnable Runtime RuntimeException
RuntimePermission SafeVarargs ScopedValue SecurityException SecurityManager Short StackOverflowError StackTraceElement
StackWalker StrictMath String StringBuffer StringBuilder StringIndexOutOfBoundsException SuppressWarnings System
Thread ThreadDeath ThreadGroup ThreadLocal Throwable TypeNotPresentException UnknownError UnsatisfiedLinkError
UnsupportedClassVersionError UnsupportedOperationException VerifyError VirtualMachineError Void
""".split())
# Static fields of java.lang whose type is fixed and that are often receivers.
JAVA_LANG_FIELDS = {"System.out": "java.io.PrintStream", "System.err": "java.io.PrintStream",
                    "System.in": "java.io.InputStream"}
PRIMITIVES = {"boolean", "byte", "char", "short", "int", "long", "float", "double", "void"}
NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
DOTTED_NAME = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)+$")
DECLARATIONS = {"local", "parameter", "lambda", "foreach", "catch"}
CLASS = re.compile(r"\b(?:class|interface|enum|record)\s+([A-Z][A-Za-z0-9_$]*)")
CAST = re.compile(r"^\(\s*([\w.$<>?,\[\]\s]+?)\s*\)")
LITERAL = re.compile(r'^"(?:[^"\\]|\\.)*"$')
# OpenGrep's catch pattern does not match try/catch/finally, so catch clauses are also read from the text.
CATCH = re.compile(rb"\bcatch\s*\(\s*(?:final\s+)?([\w.$|\s]+?)\s+([A-Za-z_$][\w$]*)\s*\)")
NEW = re.compile(r"^new\s+([\w.$\s<>,?\[\]]+?)\s*\(")
KINDS = {"method": "method", "no_receiver": "function", "constructor": "constructor"}


@dataclass
class JavaFile(SourceFile):
    package: str = ""
    imports: dict[str, str] = field(default_factory=dict)  # simple name -> full name
    static_imports: dict[str, str] = field(default_factory=dict)  # statically imported method -> class
    wildcards: list[str] = field(default_factory=list)  # packages of import a.b.*;
    methods: list[tuple[int, int]] = field(default_factory=list)  # offset ranges
    declarations: dict[str, list[tuple[int, str, str]]] = field(default_factory=lambda: defaultdict(list))
    classes: set[str] = field(default_factory=set)  # classes declared in the file (also inner ones)
    method_names: set[str] = field(default_factory=set)  # methods defined in the file
    superclass: str = ""  # extends of the class named like the file (type text)

    def __post_init__(self) -> None:
        text = self.text.decode("utf-8", errors="replace")
        self.classes = set(CLASS.findall(text))
        head = re.search(rf"\bclass\s+{re.escape(Path(self.path).stem)}\b([^{{;]*)\{{", text)
        head_text = head.group(1) if head else ""
        while "<" in head_text and head_text != (stripped := re.sub(r"<[^<>]*>", "", head_text)):
            head_text = stripped  # remove type parameters such as <T extends X>
        match = re.search(r"\bextends\s+([\w.$]+)", head_text)
        self.superclass = match.group(1) if match else ""
        package = re.search(rb"^\s*package\s+([\w.]+)\s*;", self.text, re.M)  # in case OpenGrep gives up
        self.package = package.group(1).decode() if package else ""
        for catch in CATCH.finditer(self.text):
            self.declarations[catch.group(2).decode()].append((catch.start(2), "catch", catch.group(1).decode()))

    @property
    def own(self) -> str:
        return f"{self.package}.{Path(self.path).stem}" if self.package else Path(self.path).stem


def language_of(path: str) -> str:
    return "Java"


# --- Reading ---

def read(project: Path, data: Mapping) -> dict[str, JavaFile]:
    files = {path: JavaFile(path, source.text) for path, source in read_files(project, data, EXTENSIONS).items()}
    for match in matches_for(data, KEY):
        path = match["path"][2:] if match["path"].startswith("./") else match["path"]
        file = files.get(path)
        if file is None:
            continue
        kind = rule_kind(match)
        start, end = match["start"]["offset"], match["end"]["offset"]
        if kind == "package":
            package = metavariable(file, match, "$P")
            file.package = re.sub(r"\s+", "", package[0]) if package else ""
        elif kind == "import":
            read_import(file, file.snippet(start, end))
        elif kind == "method":
            file.methods.append((start, end))
            name = metavariable(file, match, "$F")
            if name:
                file.method_names.add(name[0])
        elif kind in DECLARATIONS:
            type_text, name = metavariable(file, match, "$T"), metavariable(file, match, "$V")
            if type_text and name:
                file.declarations[name[0]].append((name[1], kind, type_text[0]))
        elif kind in ("call", "no-receiver", "new"):
            read_call(file, match, kind, start)
    return files


def read_import(file: JavaFile, text: str) -> None:
    match = re.match(r"import\s+(static\s+)?([\w.$\s]+?)(\.\s*\*)?\s*;?\s*$", text)  # the match ends before ";"
    if not match:
        return
    name = re.sub(r"\s+", "", match.group(2))
    if match.group(1) and match.group(3):
        file.wildcards.append("static:" + name)
    elif match.group(1):
        owner, _, method = name.rpartition(".")
        file.static_imports[method] = owner
    elif match.group(3):
        file.wildcards.append(name)
    else:
        file.imports[name.rpartition(".")[2]] = name


def read_call(file: JavaFile, match: Mapping, kind: str, start: int) -> None:
    if start > 0 and file.text[start - 1:start] == b"@":
        return  # an annotation, not a call
    arguments = metavariable(file, match, "$...ARGS")
    end = match["end"]["offset"]
    entry = {"line": match["start"]["line"], "offset": start, "end": end,
             "arguments": count_arguments(arguments[0] if arguments else "")}
    if kind == "call":
        receiver, method = metavariable(file, match, "$O"), metavariable(file, match, "$M")
        if receiver is None or method is None or receiver[1] == method[1]:
            return  # no receiver (e.g. a static import): comes through the rule no-receiver
        entry.update(kind="method", receiver=" ".join(receiver[0].split()), method=method[0],
                     receiver_end=receiver[2])
    elif kind == "no-receiver":
        method = metavariable(file, match, "$M")
        if method is None or method[0] in ("this", "super"):
            return  # call of another constructor of the same class or of the superclass
        entry.update(kind="no_receiver", receiver="", method=method[0])
    else:
        type_text = metavariable(file, match, "$T")
        if type_text is None or re.match(r"new\s+[^(\[{]*\[", file.snippet(start, end)):
            return  # array creation (new byte[10]) is no constructor
        entry.update(kind="constructor", receiver="", method="<init>", type_text=type_text[0])
    file.calls.append(entry)


# --- Types ---

class Types:
    def __init__(self, files: dict[str, JavaFile]):
        self.classes = {file.own for file in files.values()}
        self.packages = {file.package for file in files.values() if file.package}
        self.file_of = {file.own: file for file in files.values()}

    def superclasses(self, file: JavaFile) -> Iterator[tuple[str | None, JavaFile | None]]:
        """The files of the superclasses in the project, from the bottom up."""
        current, seen = file, set()
        while current.superclass and current.path not in seen:
            seen.add(current.path)
            resolved, _ = self.resolve(current, current.superclass)
            yield resolved, self.file_of.get(resolved) if resolved else None
            current = self.file_of.get(resolved) if resolved else None
            if current is None:
                return

    def inherited_field(self, file: JavaFile, name: str) -> tuple[str | None, str] | None:
        for resolved, superclass_file in self.superclasses(file):
            found = self.field(resolved, name) if superclass_file else None
            if found:
                return found[0], "field of a superclass in the project" if found[0] else found[1]
        return None

    def field(self, owner: str, name: str) -> tuple[str | None, str] | None:
        """Type of a field declared in the file of a class of the project."""
        file = self.file_of.get(owner)
        declared = [item for item in file.declarations.get(name, [])
                    if item[1] == "local" and not methods_around(file, item[0])] if file else []
        if not declared:
            return None
        resolved, how = self.resolve(file, declared[0][2])
        return resolved, "field of a class of the project" if resolved else how

    def internal(self, full: str) -> bool:
        parts = full.split(".")
        return any(".".join(parts[:index]) in self.packages for index in range(1, len(parts)))

    def resolve(self, file: JavaFile, text: str) -> tuple[str | None, str]:
        """Type text from the code -> (full name or None, how it was resolved)."""
        if "|" in text:  # catch (A | B e): all alternatives
            parts = [self.resolve(file, part)[0] for part in text.split("|")]
            return ("|".join(parts), "several types") if all(parts) else (None, "no type")
        name = re.sub(r"@\w+(\([^)]*\))?\s*", "", text)  # annotations on the type
        name = re.sub(r"\bfinal\s+", "", name)
        while "<" in name:  # remove generics, also nested ones
            stripped = re.sub(r"<[^<>]*>", "", name)
            if stripped == name:
                break
            name = stripped
        name = "".join(name.split())
        array = ""
        while name.endswith("[]") or name.endswith("..."):
            array += "[]"
            name = name[:-2] if name.endswith("[]") else name[:-3]
        if name == "var":
            return None, "var"
        if name in PRIMITIVES:
            return name + array, "primitive"
        if not (NAME.match(name) or DOTTED_NAME.match(name)):
            return None, "no type"
        first, _, rest = name.partition(".")
        if rest and first[:1].islower():
            return name + array, "fully qualified"
        full, how = self.simple(file, first)
        if full is None:
            return None, how
        return (full + ("." + rest if rest else "")) + array, how

    def simple(self, file: JavaFile, name: str) -> tuple[str | None, str]:
        if name in file.imports:
            return file.imports[name], "import"
        if name in file.classes and name != Path(file.path).stem:
            return f"{file.own}.{name}", "class in the file"
        own = f"{file.package}.{name}" if file.package else name
        if own in self.classes:
            return own, "same package"
        if name in JAVA_LANG:
            return "java.lang." + name, "java.lang"
        packages = [package for package in file.wildcards if not package.startswith("static:")]
        for package in packages:
            if f"{package}.{name}" in self.classes:
                return f"{package}.{name}", "wildcard import (project)"
        if len(packages) == 1:
            return f"{packages[0]}.{name}", "wildcard import (assumed)"
        if len(name) == 1:
            return None, "type parameter"
        return None, "not resolved" if not packages else "ambiguous (wildcard imports)"


def methods_around(file: JavaFile, offset: int) -> list[tuple[int, int]]:
    return sorted((span for span in file.methods if span[0] <= offset < span[1]), key=lambda span: span[1] - span[0])


def variable(file: JavaFile, name: str, offset: int) -> tuple[str, str] | None:
    """The declaration of the variable that applies at the offset: (type text, kind) or None."""
    candidates = file.declarations.get(name, [])
    for start, end in methods_around(file, offset):
        before = [item for item in candidates if start <= item[0] <= offset and item[0] < end]
        if before:
            return max(before)[2], max(before)[1]
    fields = [item for item in candidates if item[1] == "local" and not methods_around(file, item[0])]
    if fields:
        return fields[0][2], "field"
    return None


def own_method(types: Types, file: JavaFile, method: str, through_super: bool) -> tuple[str | None, str]:
    """A call without receiver or through this/super: own method, static import or inherited."""
    if not through_super and method in file.method_names:
        return file.own, "own method"
    if not through_super and method in file.static_imports:
        return types.resolve(file, file.static_imports[method])[0], "static import"
    static = [package[7:] for package in file.wildcards if package.startswith("static:")]
    if not through_super and len(static) == 1 and not file.superclass:
        return types.resolve(file, static[0])[0], "static wildcard import (assumed)"
    last = None
    for resolved, superclass_file in types.superclasses(file):
        last = resolved
        if superclass_file and method in superclass_file.method_names:
            return resolved, "method of a superclass in the project"
    if last:
        return last, "superclass (assumed)"
    if file.superclass:
        return None, "superclass not resolved"
    return None, "inherited or statically imported"


def receiver_type(types: Types, file: JavaFile, call: dict) -> tuple[str | None, str]:
    if call["kind"] == "constructor":
        return types.resolve(file, call["type_text"])
    if call["kind"] == "no_receiver" or call["receiver"] in ("this", "super"):
        return own_method(types, file, call["method"], call["receiver"] == "super")
    receiver = call["receiver"]
    while receiver.startswith("(") and closing_bracket(receiver, 0) == len(receiver):  # brackets around it all
        inner = receiver[1:-1].strip()
        cast = CAST.match(inner)
        if cast and inner[cast.end():].strip():
            resolved, how = types.resolve(file, cast.group(1))
            return resolved, how if resolved is None else "cast"
        receiver = inner
    if LITERAL.match(receiver):
        return "java.lang.String", "literal"
    new = NEW.match(receiver)
    if new:
        end = closing_bracket(receiver, new.end() - 1)
        rest = receiver[end:].strip() if end > 0 else "?"
        if rest.startswith("{"):  # anonymous class
            body_end = closing_bracket(receiver, receiver.index("{", end))
            rest = receiver[body_end:].strip() if body_end > 0 else "?"
        if not rest:
            return types.resolve(file, new.group(1))
    if receiver.startswith("this.") and NAME.match(receiver[5:]):
        fields = [item for item in file.declarations.get(receiver[5:], [])
                  if item[1] == "local" and not methods_around(file, item[0])]
        if fields:
            resolved, how = types.resolve(file, fields[0][2])
            return resolved, how if resolved is None else "declaration (field)"
        return types.inherited_field(file, receiver[5:]) or (None, "field not in the file")
    if NAME.match(receiver):
        declaration = variable(file, receiver, call["offset"])
        if declaration:
            resolved, how = types.resolve(file, declaration[0])
            return resolved, how if resolved is None else f"declaration ({declaration[1]})"
        if receiver[:1].isupper():
            return types.resolve(file, receiver)  # static call through the class name
        inherited = types.inherited_field(file, receiver)
        if inherited:
            return inherited
        resolved, how = types.resolve(file, receiver)  # a class with a lower-case name (e.g. from SWIG)
        if resolved and how in ("import", "class in the file", "same package"):
            return resolved, how
        return None, "variable not in the file"
    if receiver in JAVA_LANG_FIELDS and "System" not in file.imports and "System" not in file.classes:
        return JAVA_LANG_FIELDS[receiver], "field in java.lang"
    if DOTTED_NAME.match(receiver):
        first, last = receiver.split(".")[0], receiver.rsplit(".", 1)[1]
        head = receiver.rsplit(".", 1)[0]
        if variable(file, first, call["offset"]) or (first[:1].islower() and first in file.declarations):
            return None, "field of an object"
        if head.rsplit(".", 1)[-1][:1].isupper():  # head is a class: last is a field or an inner class
            owner, _ = types.resolve(file, head)
            found = types.field(owner, last) if owner else None
            if found:
                return found
            if last[:1].isupper() and not (len(last) > 1 and last.isupper()):
                return types.resolve(file, receiver)  # inner class
            return None, "static field"
        if last[:1].isupper():
            return types.resolve(file, receiver)  # package.Class
        return None, "field of an object"
    return None, "expression (chained, cast, array)"


# --- Evaluation ---

def extract(project: Path, data: Mapping) -> list[Call]:
    """The Java calls of the project, file by file and in the order of the code."""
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
