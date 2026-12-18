"""Detect the programming languages of a project by the size of its source files."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from scheduler.acceptance.filetree import ProjectFile
from scheduler.acceptance.generated import exclusion_reason

SUPPORTED_LANGUAGES = ("C#", "Java", "JavaScript", "TypeScript", "Python", "Rust")

_SUPPORTED_EXTENSIONS = {
    "C#": (".cs",),
    "Java": (".java",),
    "JavaScript": (".js", ".mjs", ".cjs", ".jsx"),
    "TypeScript": (".ts", ".tsx", ".mts", ".cts"),
    "Python": (".py", ".pyi"),
    "Rust": (".rs",),
}

# Recognised so the abort message can name the language. Shell, HTML, CSS,
# SQL, config and markup files are deliberately not counted as languages.
# C and C++ were supported until 2026-12-18; .h counts as C.
_UNSUPPORTED_EXTENSIONS = {
    "C": (".c", ".h"),
    "C++": (".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".ipp"),
    "Go": (".go",),
    "Kotlin": (".kt",),
    "Scala": (".scala",),
    "Swift": (".swift",),
    "Objective-C": (".m", ".mm"),
    "PHP": (".php",),
    "Ruby": (".rb",),
    "Dart": (".dart",),
    "Elixir": (".ex", ".exs"),
    "Haskell": (".hs",),
    "Lua": (".lua",),
    "R": (".r",),
    "Perl": (".pl", ".pm"),
}

EXTENSION_TO_LANGUAGE = {
    ext: language
    for table in (_SUPPORTED_EXTENSIONS, _UNSUPPORTED_EXTENSIONS)
    for language, extensions in table.items()
    for ext in extensions
}

@dataclass(frozen=True)
class LanguageReport:
    # Bytes of source code per language, largest first.
    bytes_by_language: Mapping[str, int]
    # Source files not counted (generated, minified, ...): path -> reason.
    excluded: Mapping[str, str] = field(default_factory=dict)

    @property
    def total_bytes(self) -> int:
        return sum(self.bytes_by_language.values())

    @property
    def primary(self) -> str | None:
        return next(iter(self.bytes_by_language), None)

    @property
    def primary_supported(self) -> bool:
        return self.primary in SUPPORTED_LANGUAGES

    @property
    def others(self) -> tuple[str, ...]:
        """All non-primary languages with source code, however small their share."""
        return tuple(language for language in self.bytes_by_language if language != self.primary)

    @property
    def supported_others(self) -> tuple[str, ...]:
        return tuple(language for language in self.others if language in SUPPORTED_LANGUAGES)

    @property
    def unsupported_others(self) -> tuple[str, ...]:
        return tuple(language for language in self.others if language not in SUPPORTED_LANGUAGES)

    def share(self, language: str) -> float:
        total = self.total_bytes
        return self.bytes_by_language.get(language, 0) / total if total else 0.0


def detect_languages(files: Iterable[ProjectFile], root: Path) -> LanguageReport:
    """Bytes of source code per language, without generated files (acceptance/generated.py)."""
    totals: Counter[str] = Counter()
    excluded: dict[str, str] = {}
    for file in files:
        suffix = file.path.suffix.lower()
        if suffix not in EXTENSION_TO_LANGUAGE:
            continue
        if reason := exclusion_reason(root / file.path):
            excluded[file.path.as_posix()] = reason
            continue
        totals[EXTENSION_TO_LANGUAGE[suffix]] += file.size

    ordered = sorted((+totals).items(), key=lambda item: (-item[1], item[0]))
    return LanguageReport(dict(ordered), excluded)

