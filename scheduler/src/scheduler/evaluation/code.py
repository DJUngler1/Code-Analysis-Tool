"""Step 6, preparation: reading the project's source code for the models.

- strip_comments: the source without comments ([llm.input] strip_comments).
- mask: the source with comments and the contents of strings blanked, to find its structure.
- CallExcerpts: the code of a security finding as the function it is in (up to LINES_AFTER_FINDING lines
  after the finding) and the functions called there, also in other files and over several levels, nearer
  calls first, at most code_chars together ([llm.input] security_excerpt = "calls", call_depth).

The structure comes from heuristics, not from a compiler: functions from braces (indentation in Python),
calls from `name(`. A call is followed only where the code names its target: a function of the same file, a
class name before the call (`Utils.encode(`, `new Test().run(`) or the declared type of a variable
(`Thing thing` -> `thing.run(`; for an interface, its implementations). Calls with more than
MAX_CALL_CANDIDATES possible targets are left out rather than guessed; code outside the project (libraries,
the JDK) is not read. Overloads and types that only follow from assignments are not resolved.
"""

from __future__ import annotations

import os
import re
from bisect import bisect_right
from collections import defaultdict, deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from scheduler.evaluation.config import InputConfig

MAX_SOURCE_BYTES = 2_000_000  # larger source files are not read for code excerpts
MAX_CALL_CANDIDATES = 3  # a call with more possible targets is left out
MAX_INDEX_FILES = 20_000  # files per language read for the index of functions
LINES_AFTER_FINDING = 3  # lines of the finding's function shown after it (and searched for calls)

# [llm.input] strip_comments: languages with // and /* */ comments, and with # comments.
C_LIKE_SUFFIXES = {".java", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx", ".cs", ".js", ".jsx", ".mjs",
                   ".cjs", ".ts", ".tsx", ".mts", ".cts", ".rs", ".kt", ".kts", ".scala", ".go", ".swift", ".groovy",
                   ".gradle"}
HASH_SUFFIXES = {".py", ".pyi"}
JS_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
# Languages whose single quotes delimit strings; elsewhere 'x' is a character (or a Rust lifetime).
SINGLE_QUOTE_STRINGS = JS_SUFFIXES | HASH_SUFFIXES
# Languages whose backticks delimit strings (JavaScript templates, raw strings in Go).
BACKTICK_STRINGS = JS_SUFFIXES | {".go"}
# Languages whose functions can call each other, for the index of functions (security_excerpt = "calls").
FAMILIES = {**dict.fromkeys((".java", ".kt", ".kts", ".scala", ".groovy"), "jvm"),
            **dict.fromkeys(JS_SUFFIXES, "js"),
            **dict.fromkeys((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"), "c"),
            ".cs": "cs", ".rs": "rust", ".go": "go", ".swift": "swift", ".py": "python", ".pyi": "python"}
# Languages in which `name(...) {` with nothing before it is a call with a trailing lambda, not a definition.
TRAILING_LAMBDAS = {".kt", ".kts", ".scala", ".groovy", ".swift"}
VENDORED_FOLDERS = {"vendor", "vendored", "third_party", "thirdparty", "third-party", "external", "extern",
                    "node_modules", "bower_components"}
BUILD_FOLDERS = {"target", "build", "out", "dist", "__pycache__"}  # build output, left out of the index

# Words before "(" that are no function names (control flow, operators, words that start a definition).
NOT_NAMES = {"if", "for", "foreach", "while", "switch", "catch", "return", "throw", "throws", "sizeof", "typeof",
             "synchronized", "assert", "elif", "and", "or", "not", "in", "is", "lambda", "yield", "await", "with",
             "except", "def", "class", "fn", "func", "function", "fun", "do", "else", "try", "case", "instanceof",
             "super", "this", "self", "decltype", "alignof", "noexcept", "static_assert", "async"}
# Keywords of single languages, which elsewhere are ordinary names (lock(), select(), match()).
NOT_NAMES_OF = {".cs": {"lock", "fixed", "checked", "unchecked", "using", "foreach"}, ".kt": {"when"},
                ".kts": {"when"}, ".go": {"go", "defer", "select"}, ".rs": {"match", "loop", "unsafe"},
                ".swift": {"guard"}, ".scala": {"match"}}
RECEIVER_SELF = {"this", "self", "super", "Self"}
NOT_TYPES = {"return", "new", "final", "var", "val", "let", "const", "auto", "static", "public", "private",
             "protected", "else", "throw", "case", "yield", "await", "in", "of", "is", "as", "await", "mut", "ref",
             "out", "readonly", "volatile", "transient"}

_IDENTIFIER = r"[A-Za-z_$][\w$]*"
_C_SPECIAL = re.compile(r"//|/\*|[\"'`]")
_HASH_SPECIAL = re.compile(r"#|[\"']")
_BOUNDARY = re.compile(r"[{};]")
_CALL = re.compile(rf"({_IDENTIFIER})\s*\(")
_TYPE_BLOCK = re.compile(rf"\b(class|interface|enum|record|struct|trait|object|protocol|extension|impl)\s+"
                         rf"(?:<[^>]*>\s*)?({_IDENTIFIER})")
_RUST_IMPL_FOR = re.compile(rf"\bimpl\b\s*(?:<[^>]*>\s*)?({_IDENTIFIER})(?:<[^>]*>)?\s+for\s+({_IDENTIFIER})")
_SUPERTYPES = re.compile(r"\b(?:extends|implements)\s+([^{]+)")
_GO_RECEIVER = re.compile(rf"\bfunc\s*\(\s*{_IDENTIFIER}?\s*\*?\s*({_IDENTIFIER})")
_JS_ARROW = re.compile(rf"({_IDENTIFIER})\s*[=:]\s*(?:async\s+)?(?:\([^()]*\)|{_IDENTIFIER})\s*(?::[^=]+)?=>\s*$")
_JS_FUNCTION = re.compile(rf"({_IDENTIFIER})\s*[=:]\s*(?:async\s+)?function\b[^(]*\([^()]*\)\s*$")
_PY_DEF = re.compile(rf"^(\s*)(?:async\s+)?def\s+({_IDENTIFIER})\s*\(")
_PY_CLASS = re.compile(rf"^(\s*)class\s+({_IDENTIFIER})\s*(?:\(([^)]*)\))?")


# --- comments and strings ---


def _segments(text: str, suffix: str) -> Iterator[tuple[str, int, int]]:
    """(kind, start, stop) over the whole text; kind is code, comment or string. Unknown languages: all code."""
    if suffix not in C_LIKE_SUFFIXES and suffix not in HASH_SUFFIXES:
        yield "code", 0, len(text)
        return
    hash_comments = suffix in HASH_SUFFIXES
    special = _HASH_SPECIAL if hash_comments else _C_SPECIAL
    quotes = "\"" + ("'" if suffix in SINGLE_QUOTE_STRINGS else "") + ("`" if suffix in BACKTICK_STRINGS else "")
    index, length = 0, len(text)
    while index < length:
        match = special.search(text, index)
        if match is None:
            yield "code", index, length
            return
        start, token = match.start(), match.group()
        if token in ("#", "//"):
            end = text.find("\n", start)
            kind, stop = "comment", length if end == -1 else end  # the newline itself is code
        elif token == "/*":
            end = text.find("*/", start + 2)
            kind, stop = "comment", length if end == -1 else end + 2
        elif token == "`" and "`" not in quotes:
            kind, stop = "code", start + 1
        else:
            delimiter = text[start:start + 3] if text[start:start + 3] in ('"""', "'''") else token
            kind, stop = "string", _string_stop(text, start + len(delimiter), delimiter)
            if token not in quotes and stop - start > 6:
                kind, stop = "code", start + 1  # no character literal ('x', '\n'), e.g. a Rust lifetime
        if start > index:
            yield "code", index, start
        yield kind, start, stop
        index = stop


def _string_stop(text: str, index: int, delimiter: str) -> int:
    """Where the string ends: after its closing delimiter (escapes skipped). A string on one line that is not
    closed ends at the end of the line; a multi-line string (triple quotes, backticks) at the end of the text."""
    multi_line = len(delimiter) == 3 or delimiter == "`"
    while index < len(text):
        if text[index] == "\\":
            index += 2
            continue
        if text.startswith(delimiter, index):
            return index + len(delimiter)
        if not multi_line and text[index] == "\n":
            return index
        index += 1
    return len(text)


def strip_comments(text: str, suffix: str) -> str:
    """The source without comments (// and /* */, or # for Python); strings stay, line numbers stay.

    For [llm.input] strip_comments: comments can tell a model what the code does instead of the code itself,
    e.g. in benchmarks that explain in comments which branch is safe. Other languages stay as they are."""
    return "".join("\n" * text.count("\n", start, stop) if kind == "comment" else text[start:stop]
                   for kind, start, stop in _segments(text, suffix))


def mask(text: str, suffix: str) -> str:
    """The source with comments and strings replaced by spaces (newlines stay): same length, same lines."""
    return "".join(text[start:stop] if kind == "code" else re.sub(r"[^\n]", " ", text[start:stop])
                   for kind, start, stop in _segments(text, suffix))


# --- functions ---


@dataclass(frozen=True)
class Function:
    file: str  # relative to the project
    name: str
    owner: str | None  # the class (struct, impl, ...) it belongs to
    start: int  # first line (header and annotations)
    end: int  # last line
    body: int  # offset of the body from the start of the first line; calls before it are in the header
    has_body: bool = True  # False for a declaration without a body (interfaces, abstract methods)

    @property
    def title(self) -> str:
        return f"{self.owner}.{self.name}" if self.owner else self.name


@dataclass(frozen=True)
class Call:
    name: str
    line: int
    receiver: str | None = None  # the name before the dot: a class, a variable, this/self
    kind: str = "none"  # none, self, class, variable, unknown
    qualifier: str | None = None  # a qualified class name before the call (a.b.C)


def functions_of(file: str, masked: str, suffix: str) -> tuple[list[Function], dict[str, set[str]]]:
    """The functions of a masked source text, and its subtypes: supertype -> the types that extend it."""
    if suffix in HASH_SUFFIXES:
        return _python_functions(file, masked)
    if suffix not in C_LIKE_SUFFIXES or suffix == ".gradle":
        return [], {}
    starts = [0] + [match.end() for match in re.finditer("\n", masked)]

    def line_of(position: int) -> int:
        return bisect_right(starts, position)

    functions: list[Function] = []
    subtypes: dict[str, set[str]] = defaultdict(set)
    stack: list[tuple[str, str | None, str | None, int, int]] = []  # kind, name, owner, header start, brace
    last = 0
    for match in _BOUNDARY.finditer(masked):
        char, position = match.group(), match.start()
        header = masked[last:position]
        header_start = last + len(header) - len(header.lstrip())
        if char == "{":
            kind, name, owner = _block(header, suffix, subtypes)
            stack.append((kind, name, owner or _owner(stack), header_start, position))
        elif char == "}":
            if stack:
                kind, name, owner, start, brace = stack.pop()
                if kind == "function":
                    first = line_of(start)
                    functions.append(Function(file, name, owner, first, line_of(position), brace - starts[first - 1]))
        elif stack and stack[-1][0] == "type" and "=" not in header:  # a declaration without a body
            name = _function_name(header, suffix)
            if name:
                first = line_of(header_start)
                functions.append(Function(file, name, _owner(stack), first, line_of(position),
                                          position - starts[first - 1], has_body=False))
        last = position + 1
    return functions, subtypes


def _owner(stack: list) -> str | None:
    return next((name for kind, name, *_ in reversed(stack) if kind == "type"), None)


def _block(header: str, suffix: str, subtypes: dict[str, set[str]]) -> tuple[str, str | None, str | None]:
    """What a block opened by "{" is: ("type", name, None), ("function", name, owner) or ("other", None, None)."""
    flat = _outside_parens(header)
    impl_for = _RUST_IMPL_FOR.search(flat)
    if impl_for:
        subtypes[impl_for.group(1)].add(impl_for.group(2))
        return "type", impl_for.group(2), None
    type_block = _TYPE_BLOCK.search(flat)
    if type_block:
        name = type_block.group(2)
        for supertype in _supertypes(flat[type_block.end():]):
            subtypes[supertype].add(name)
        return "type", name, None
    anonymous = re.search(rf"\bnew\s+(?:[\w$.]+\.)?({_IDENTIFIER})\s*(?:<[^>]*>)?\s*\([^()]*\)\s*$", header)
    if anonymous:
        return "type", anonymous.group(1), None
    name = _function_name(header, suffix)
    if name:
        go_receiver = _GO_RECEIVER.search(header) if suffix == ".go" else None
        cpp_owner = re.search(rf"({_IDENTIFIER})\s*::\s*~?{re.escape(name)}\s*\(", header)
        owner = go_receiver.group(1) if go_receiver else cpp_owner.group(1) if cpp_owner else None
        return "function", name, owner
    return "other", None, None


def _supertypes(text: str) -> list[str]:
    """The simple names after extends/implements (Java, TypeScript, ...) or ":" (Kotlin, C#, Swift)."""
    found = []
    for match in _SUPERTYPES.finditer(text):
        found += [part for part in re.split(r"[,\s]+", re.sub(r"<[^<>]*>", "", match.group(1))) if part]
    if not found and text.lstrip().startswith(":"):
        found = [part for part in re.split(r"[,\s]+", re.sub(r"<[^<>]*>|\([^()]*\)", "", text.lstrip()[1:]))
                 if part]
    return [part.split(".")[-1] for part in found if re.fullmatch(r"[\w$.]+", part)
            and part not in ("extends", "implements", "where")]


def _outside_parens(text: str) -> str:
    """The text with what is inside parentheses blanked; the parentheses and newlines stay (same length)."""
    out, depth = [], 0
    for char in text:
        if char == ")" and depth:
            depth -= 1
        out.append(char if depth == 0 or char == "\n" else " ")
        if char == "(":
            depth += 1
    return "".join(out)


def _function_name(header: str, suffix: str) -> str | None:
    """The name of the function a header defines (`void run(int a) throws X`, `fn run() -> T`), or None."""
    text = header.strip()
    if not text:
        return None
    if suffix in JS_SUFFIXES:
        arrow = _JS_ARROW.search(text) or _JS_FUNCTION.search(text)
        if arrow:
            return arrow.group(1)
    flat = _outside_parens(text)
    for opening in (match.start() for match in re.finditer(r"\(", flat)):
        name = re.search(rf"({_IDENTIFIER})\s*$", text[:opening])
        if not name or name.group(1) in NOT_NAMES or name.group(1) in NOT_NAMES_OF.get(suffix, ()):
            continue  # e.g. the receiver of a Go method: func (r *Recv) Run(...)
        prefix = text[:name.start()].rstrip()
        if prefix.endswith("@"):
            continue  # an annotation before the function
        if prefix.endswith((".", "->", "::")) and not re.search(rf"{_IDENTIFIER}\s*::$", prefix) \
                or re.search(r"\bnew$", prefix):
            return None  # a call (obj.run(x) -> {) or a constructor call
        close = _closing(text, opening)
        if close is None:
            return None  # a call whose arguments go on: run(() -> {
        tail = _outside_parens(text[close + 1:])
        if "=" in tail.replace("=>", "").replace("==", "") or re.search(rf"\.\s*{_IDENTIFIER}\s*\(", tail):
            return None
        if not prefix and suffix in TRAILING_LAMBDAS:
            return None  # run(x) { ... } is a call with a trailing lambda there
        return name.group(1)
    return None


def _closing(text: str, open_index: int) -> int | None:
    depth = 0
    for index in range(open_index, len(text)):
        depth += {"(": 1, ")": -1}.get(text[index], 0)
        if depth == 0:
            return index
    return None


def _python_functions(file: str, masked: str) -> tuple[list[Function], dict[str, set[str]]]:
    lines = masked.split("\n")
    functions: list[Function] = []
    subtypes: dict[str, set[str]] = defaultdict(set)
    stack: list[tuple[int, str, str, int, str | None]] = []  # indent, kind, name, first line, owner
    last_code = 0

    def close(indent: int) -> None:
        while stack and stack[-1][0] >= indent:
            depth, kind, name, first, owner = stack.pop()
            if kind == "function":
                functions.append(Function(file, name, owner, first, max(first, last_code), len(lines[first - 1])))

    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        close(indent)
        definition = _PY_DEF.match(line)
        type_block = _PY_CLASS.match(line)
        owner = next((name for _, kind, name, _, _ in reversed(stack) if kind == "type"), None)
        if definition:
            stack.append((indent, "function", definition.group(2), number, owner))
        elif type_block:
            stack.append((indent, "type", type_block.group(2), number, None))
            for base in (type_block.group(3) or "").split(","):
                base = base.strip().split(".")[-1]
                if re.fullmatch(_IDENTIFIER, base):
                    subtypes[base].add(type_block.group(2))
        last_code = number
    close(-1)
    return functions, subtypes


def calls_in(function: Function, masked_lines: list[str]) -> list[Call]:
    """The calls in a function's body, in the order of the code."""
    text = "\n".join(masked_lines[function.start - 1:function.end])
    starts = [0] + [match.end() for match in re.finditer("\n", text)]
    keywords = NOT_NAMES | NOT_NAMES_OF.get(PurePosixPath(function.file).suffix.lower(), set())
    found = []
    for match in _CALL.finditer(text):
        name = match.group(1)
        if match.start() < function.body or name in keywords:
            continue
        before = text[max(0, match.start() - 300):match.start()].rstrip()
        if before.endswith("@") or re.search(r"\b(new|def|fn|func|function|fun)$", before):
            continue  # an annotation, a constructor call or a definition
        line = function.start + bisect_right(starts, match.start()) - 1
        separator = re.search(r"(\.|::|->|\?\.)$", before)
        if not separator:
            found.append(Call(name, line))
            continue
        found.append(_receiver(name, line, before[:separator.start()].rstrip()))
    return found


def _receiver(name: str, line: int, before: str) -> Call:
    if before.endswith(")"):  # new Test().run( or a call result
        depth, index = 0, len(before) - 1
        while index >= 0:
            depth += {")": 1, "(": -1}.get(before[index], 0)
            if depth == 0:
                break
            index -= 1
        constructor = re.search(rf"\bnew\s+([\w$.]+?)\s*(?:<[^>]*>)?\s*$", before[:max(index, 0)])
        if constructor:
            chain = constructor.group(1)
            return Call(name, line, chain.split(".")[-1], "class", chain if "." in chain else None)
        return Call(name, line, None, "unknown")
    chain_match = re.search(r"([\w$]+(?:\s*\.\s*[\w$]+)*)$", before)
    if not chain_match:
        return Call(name, line, None, "unknown")
    chain = re.sub(r"\s+", "", chain_match.group(1))
    receiver = chain.split(".")[-1]
    if receiver in RECEIVER_SELF:
        return Call(name, line, receiver, "self")
    if receiver[:1].isupper():
        return Call(name, line, receiver, "class", chain if "." in chain else None)
    return Call(name, line, receiver, "variable")


# --- the index of a project's functions ---


class CodeIndex:
    """The functions of all files of one language family in the project (built once, on first use)."""

    def __init__(self, project: Path, family: str):
        self.project = project
        self.family = family
        self.by_name: dict[str, list[Function]] = defaultdict(list)
        self.by_file: dict[str, list[Function]] = defaultdict(list)
        self.subtypes: dict[str, set[str]] = defaultdict(set)
        self.files = 0
        self.complete = True  # False if the project has more than MAX_INDEX_FILES files of the family
        self._build()

    def _build(self) -> None:
        for folder, folders, names in os.walk(self.project):
            folders[:] = sorted(name for name in folders if not name.startswith(".")
                                and name.lower() not in VENDORED_FOLDERS | BUILD_FOLDERS)
            for name in sorted(names):
                suffix = PurePosixPath(name).suffix.lower()
                if FAMILIES.get(suffix) != self.family:
                    continue
                if self.files >= MAX_INDEX_FILES:
                    self.complete = False
                    return
                path = Path(folder) / name
                try:
                    if path.stat().st_size > MAX_SOURCE_BYTES:
                        continue
                    text = path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                self.files += 1
                file = path.relative_to(self.project).as_posix()
                functions, subtypes = functions_of(file, mask(text, suffix), suffix)
                for function in functions:
                    self.by_name[function.name].append(function)
                    self.by_file[file].append(function)
                for supertype, names in subtypes.items():
                    self.subtypes[supertype] |= names


class CallExcerpts:
    """The code of a finding as the function it is in and the functions that one calls (security_excerpt)."""

    def __init__(self, project: Path | None, lines_of: Callable[[str], list[str] | None],
                 limits: InputConfig = InputConfig()):
        self.project = project
        self.lines_of = lines_of  # the lines the models see (SourceReader.lines: without comments if set)
        self.limits = limits
        self._indexes: dict[str, CodeIndex] = {}
        self._masked: dict[str, list[str]] = {}

    def index(self, family: str) -> CodeIndex:
        if family not in self._indexes:
            self._indexes[family] = CodeIndex(self.project, family)
        return self._indexes[family]

    def masked_lines(self, file: str) -> list[str]:
        if file not in self._masked:
            lines = self.lines_of(file) or []
            self._masked[file] = mask("\n".join(lines), PurePosixPath(file).suffix.lower()).split("\n")
        return self._masked[file]

    def excerpt(self, file: str | None, line: int | None, end_line: int | None = None) -> str | None:
        """The excerpt, at most code_chars long; None if the finding is in no function (then the caller uses
        the lines around it)."""
        family = FAMILIES.get(PurePosixPath(file or "").suffix.lower())
        lines = self.lines_of(file) if file else None
        if self.project is None or family is None or not lines or not line or not 1 <= line <= len(lines):
            return None
        index = self.index(family)
        around = [function for function in index.by_file.get(file, [])
                  if function.has_body and function.start <= line <= function.end]
        if not around:
            return None
        function = min(around, key=lambda candidate: candidate.end - candidate.start)  # the innermost
        last = min(max(end_line or line, line), line + 4)
        budget = self.limits.code_chars
        first, shown = self._finding_part(function, file, line, last)
        parts, used = [first], len(first)
        seen = {(function.file, function.start)}
        calls = [call for call in calls_in(function, self.masked_lines(file)) if call.line in shown]
        queue = deque((call, function, 1) for call in calls)
        while queue and self.limits.call_depth:
            call, caller, depth = queue.popleft()
            for target in self.resolve(call, caller, index):
                if (target.file, target.start) in seen:
                    continue
                seen.add((target.file, target.start))
                where = "same file" if target.file == file else target.file
                part = self._render(target, f"{where}: {target.title}",
                                    f"called at line {call.line}" + ("" if target.has_body else ", no body"))
                if used + 1 + len(part) > budget:
                    continue  # does not fit; a smaller later one may
                parts.append(part)
                used += 1 + len(part)
                if target.has_body and depth < self.limits.call_depth:
                    inner_calls = calls_in(target, self.masked_lines(target.file))
                    queue.extend((inner, target, depth + 1) for inner in inner_calls)
        return "\n".join(parts)

    def resolve(self, call: Call, caller: Function, index: CodeIndex) -> list[Function]:
        """The functions a call can reach, at most MAX_CALL_CANDIDATES; [] if it is unknown or ambiguous."""
        named = index.by_name.get(call.name, [])
        if call.kind in ("none", "self"):
            found = [function for function in named if function.file == caller.file]
            same_owner = [function for function in found if function.owner == caller.owner]
            found = same_owner or found
        elif call.kind == "class":
            found = self._of_types({call.receiver}, named, caller, index, call.qualifier)
        elif call.kind == "variable":
            types = self._declared_types(call.receiver, caller)
            found = self._of_types(types, named, caller, index, None) if types else []
            if not types:  # a module (Python: module.run())
                found = [function for function in named if PurePosixPath(function.file).stem == call.receiver]
        else:
            found = [function for function in named if function.file == caller.file]
        bodies = [function for function in found if function.has_body]
        if not bodies and found:  # only declarations: show those
            bodies = found
        return bodies if len(bodies) <= MAX_CALL_CANDIDATES else []

    def _of_types(self, types: set[str], named: list[Function], caller: Function, index: CodeIndex,
                  qualifier: str | None) -> list[Function]:
        found = [function for function in named if function.owner in types]
        if found and not any(function.has_body for function in found):  # an interface: its implementations
            implementations = set().union(*(index.subtypes.get(name, set()) for name in types))
            found += [function for function in named if function.owner in implementations]
        same_file = [function for function in found if function.file == caller.file]
        if same_file:
            return same_file
        if qualifier:
            path = qualifier.replace(".", "/")
            matching = [function for function in found if path in function.file]
            found = matching or found
        return found

    def _declared_types(self, variable: str | None, caller: Function) -> set[str]:
        """The types a variable is declared with in the calling function or in its file (fields)."""
        if not variable:
            return set()
        lines = self.masked_lines(caller.file)
        texts = ["\n".join(lines[caller.start - 1:caller.end]), "\n".join(lines)]
        name = re.escape(variable)
        patterns = (rf"({_IDENTIFIER})\s*(?:<[^;{{}}()]*?>)?\s*(?:\[\s*\])*\s+{name}\s*[=;,):]",
                    rf"\b{name}\s*:\s*({_IDENTIFIER})",
                    rf"\b{name}\s*(?::[^=;]+)?=\s*new\s+(?:[\w$]+\.)*({_IDENTIFIER})",
                    rf"\b{name}\s*=\s*([A-Z][\w$]*)\s*\(")
        for text in texts:
            types = {match.group(1) for pattern in patterns for match in re.finditer(pattern, text)} - NOT_TYPES
            if types:
                return types
        return set()

    def _render(self, function: Function, title: str, note: str) -> str:
        lines = self.lines_of(function.file) or []
        body = [f"{number}: {lines[number - 1].rstrip()}" for number in range(function.start, function.end + 1)
                if number <= len(lines) and lines[number - 1].strip()]
        return "\n".join([f"--- {title} (lines {function.start}-{function.end}), {note} ---", *body])

    def _finding_part(self, function: Function, file: str, line: int, last: int) -> tuple[str, set[int]]:
        """The function with the finding from its header to LINES_AFTER_FINDING lines after the finding (what
        comes later cannot change the data that reaches it), and the line numbers shown. If that is longer than
        code_chars: the header and as many lines up to the finding as fit."""
        lines = self.lines_of(file) or []
        stop = min(function.end, last + LINES_AFTER_FINDING)
        masked = "\n".join(self.masked_lines(file)[function.start - 1:function.end])
        header_end = min(line - 1, function.start + masked.count("\n", 0, function.body))  # the line with "{"
        title = f"--- {file}: {function.title} (lines {function.start}-{function.end}), finding at line {line}"
        numbered = {number: f"{number}: {lines[number - 1].rstrip()}" for number in range(function.start, stop + 1)
                    if number <= len(lines) and lines[number - 1].strip()}
        text = "\n".join([title + (", cut after it" if stop < function.end else "") + " ---", *numbered.values()])
        if len(text) <= self.limits.code_chars:
            return text, set(range(function.start, stop + 1))
        title += ", shortened ---"
        header = [numbered[number] for number in range(function.start, header_end + 1) if number in numbered]
        kept: list[str] = []
        used = len(title) + sum(len(row) + 1 for row in header) + 2  # 2: the line with "…"
        shown = set(range(function.start, header_end + 1))
        for number in range(last, header_end, -1):  # backwards from the finding
            row = numbered.get(number)
            if row is not None and used + len(row) + 1 > self.limits.code_chars:
                break
            if row is not None:
                kept.insert(0, row)
                used += len(row) + 1
            shown.add(number)
        text = "\n".join([title, *header, "…", *kept])
        limit = self.limits.code_chars
        return (text if len(text) <= limit else text[:limit - 1].rstrip() + "…"), shown
