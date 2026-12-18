"""What the API extraction of every language shares.

OpenGrep runs once with the extraction patterns of all languages of the
project, the way step 3 scans: in a container without network, with the
project mounted read-only and OpenGrep's built-in ignore list instead of the
project's .semgrepignore. Each language module turns the matches into calls:
file, line, kind, receiver, method, number of arguments and, where it can be
determined from the code, the receiver's type (a class or a module).

The text of a metavariable is read from the file through its byte offsets, not
from OpenGrep's normalized `abstract_content` (which drops e.g. the dots of
`java.io.File`).
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

ORIGINS = ("external", "internal", "unknown")


@dataclass
class Call:
    """One call in the project: a row of calls.csv."""

    file: str  # relative to the project
    line: int
    kind: str  # "method" (with receiver), "function" (without receiver), "constructor"
    receiver: str  # the receiver's text; "" without one
    method: str  # "<init>" for constructors
    arguments: int
    type: str = ""  # the receiver's type or module, fully qualified where possible; "" if unknown
    returned_by: str = ""  # type unknown: the call whose return value the receiver is ("T.m")
    resolution: str = ""  # how the type was found (or why not)
    origin: str = "unknown"  # "external", "internal" (a type of the project) or "unknown"


@dataclass(frozen=True)
class Api:
    """An external API: the unit the reasoning model labels."""

    language: str
    owner: str  # type or module; for a receiver of unknown type: "(T.m())", the call that returned it
    method: str
    arguments: int
    calls: int = 0
    files: int = 0
    example: str = ""  # file:line of the first call
    # Folders of the calls, most calls first ("." for the project root): the model judges by them whether the API is
    # only used in parts the threat model names as not shipped.
    folders: tuple[str, ...] = ()

    @property
    def key(self) -> tuple[str, str, int]:
        return self.owner, self.method, self.arguments

    @property
    def signature(self) -> str:
        return f"{self.owner}.{self.method}/{self.arguments}"


@dataclass
class SourceFile:
    """A file of the project as the extraction sees it."""

    path: str  # relative to the project
    text: bytes
    calls: list[dict] = field(default_factory=list)

    def snippet(self, start: int, end: int) -> str:
        return self.text[start:end].decode("utf-8", errors="replace")


def relative(path: str) -> str:
    return path[2:] if path.startswith("./") else path


def metavariable(file: SourceFile, match: Mapping, name: str) -> tuple[str, int, int] | None:
    """Text of a metavariable from the file, with start and end (byte offsets)."""
    value = (match.get("extra") or {}).get("metavars", {}).get(name)
    if not value or "offset" not in value.get("start", {}):
        return None
    start, end = value["start"]["offset"], value["end"]["offset"]
    return file.snippet(start, end), start, end


def rule_kind(match: Mapping) -> str:
    """The extraction rule of a match: ids are "<language key>-<kind>", OpenGrep prefixes the path."""
    return str(match.get("check_id", "")).rsplit(".", 1)[-1].split("-", 1)[-1]


def count_arguments(text: str) -> int:
    """Number of arguments in the text between a call's parentheses."""
    if not text.strip():
        return 0
    depth, count, index = 0, 1, 0
    while index < len(text):
        char = text[index]
        if char in "\"'`":
            end = text.find(char, index + 1)
            while end > 0 and text[end - 1] == "\\" and text[end - 2:end] != "\\\\":
                end = text.find(char, end + 1)
            index = end if end > 0 else len(text)
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            count += 1
        index += 1
    return count


def closing_bracket(text: str, index: int) -> int:
    """Index after the bracket that closes text[index] (strings are skipped), else -1."""
    depth = 0
    while index < len(text):
        char = text[index]
        if char in "\"'`":
            inner = index + 1
            while inner < len(text) and text[inner] != char:
                inner += 2 if text[inner] == "\\" else 1
            index = inner
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return -1


def read_files(project: Path, data: Mapping, extensions: tuple[str, ...]) -> dict[str, SourceFile]:
    """The scanned files of one language, and the files with matches."""
    files: dict[str, SourceFile] = {}
    paths = [relative(path) for path in (data.get("paths") or {}).get("scanned", [])]
    paths += [relative(match.get("path", "")) for match in data.get("results", [])]
    for path in paths:
        if path.endswith(extensions) and path not in files and (project / path).is_file():
            files[path] = SourceFile(path, (project / path).read_bytes())
    return files


def matches_for(data: Mapping, key: str) -> list[dict]:
    """The matches of one language's extraction rules (rule ids "<key>-<kind>")."""
    return [match for match in data.get("results", [])
            if str(match.get("check_id", "")).rsplit(".", 1)[-1].startswith(f"{key}-")]


def chain(calls: list[Call], spans: list[tuple[int, int, int | None]]) -> None:
    """Fill `returned_by` for receivers of unknown type that are the result of another call.

    `spans` holds, per call, its start and end offset and the end of its receiver
    (None without one). In `a.b().c()` both calls start at the same offset and
    `a.b()` ends first: inner calls are handled first."""
    known: dict[tuple[int, int], str] = {}
    order = sorted(range(len(calls)), key=lambda index: (spans[index][0], spans[index][1]))
    for index in order:
        call = calls[index]
        start, end, receiver_end = spans[index]
        if not call.type and receiver_end is not None:
            returned = known.get((start, receiver_end), "")
            if returned:
                call.returned_by = returned
                call.resolution = "return value of a call"
        owner = call.type or (f"({call.returned_by}())" if call.returned_by else "")
        if owner:
            known[(start, end)] = f"{owner}.{call.method}"


def apis(language: str, calls: Iterable[Call], *, excluded_owners: Iterable[str] = ()) -> list[Api]:
    """External APIs: calls with a type or a known returning call, by (owner, method, arguments).

    Test libraries (`excluded_owners`, prefixes) are left out, as IRIS does (A.1)."""
    prefixes = tuple(excluded_owners)
    grouped: dict[tuple[str, str, int], list[Call]] = {}
    for call in calls:
        if call.origin != "external" and not (call.origin == "unknown" and call.returned_by):
            continue
        owner = call.type or f"({call.returned_by}())"
        if call.type and prefixes and call.type.startswith(prefixes):
            continue
        grouped.setdefault((owner, call.method, call.arguments), []).append(call)
    result = [Api(language, owner, method, arguments, len(group), len({call.file for call in group}),
                  f"{group[0].file}:{group[0].line}", folders_of(group))
              for (owner, method, arguments), group in grouped.items()]
    return sorted(result, key=lambda api: (-api.calls, api.owner, api.method, api.arguments))


def folders_of(calls: list[Call]) -> tuple[str, ...]:
    """The folders of the calls, most calls first, then by name."""
    counts: dict[str, int] = {}
    for call in calls:
        folder = Path(call.file).parent.as_posix()
        counts[folder] = counts.get(folder, 0) + 1
    return tuple(sorted(counts, key=lambda folder: (-counts[folder], folder)))


def summary(calls: list[Call], external: list[Api]) -> dict:
    typed = sum(1 for call in calls if call.type)
    returned = sum(1 for call in calls if call.returned_by)
    return {
        "calls": len(calls),
        "with_type": typed,
        "share_with_type": round(typed / len(calls), 4) if calls else None,
        "returned_by_known": returned,
        "share_type_or_returned_by": round((typed + returned) / len(calls), 4) if calls else None,
        "origin": dict(Counter(call.origin for call in calls)),
        "resolution": dict(Counter(call.resolution for call in calls).most_common()),
        "kind": dict(Counter(call.kind for call in calls)),
        "files": len({call.file for call in calls}),
        "external_apis": len(external),
        "external_owners": len({api.owner for api in external}),
    }


def write_calls(path: Path, calls: list[Call]) -> None:
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=[item.name for item in fields(Call)])
        writer.writeheader()
        writer.writerows(asdict(call) for call in calls)


def write_apis(path: Path, external: list[Api]) -> None:
    with path.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(["owner", "method", "arguments", "calls", "files", "example", "folders"])
        for api in external:
            writer.writerow([api.owner, api.method, api.arguments, api.calls, api.files, api.example,
                             "; ".join(api.folders)])


def write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
