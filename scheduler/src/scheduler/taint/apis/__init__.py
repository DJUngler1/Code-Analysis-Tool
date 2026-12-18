"""API extraction (step 3a): which APIs the project calls, per language.

One OpenGrep run in the OpenGrep image, with the extraction patterns of every
language of the project; the language modules turn the matches into calls
(apis/core.py has what they share).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType

from scheduler.linting.session import last_lines
from scheduler.static_analysis.context import AnalysisContext
from scheduler.taint.apis import csharp, java, javascript, python, rust
from scheduler.taint.apis.core import Api, Call, apis, summary, write_apis, write_calls, write_json

# Tool language -> module. JavaScript and TypeScript share one module.
MODULES: dict[str, ModuleType] = {language: module for module in (csharp, java, javascript, python, rust)
                                  for language in module.LANGUAGES}
TIMEOUT_SECONDS = 60 * 60


class ExtractionError(Exception):
    """OpenGrep gave no usable report for the extraction patterns."""


@dataclass
class Extraction:
    calls: dict[str, list[Call]] = field(default_factory=dict)  # by tool language
    apis: dict[str, list[Api]] = field(default_factory=dict)  # external APIs by tool language
    summary: dict[str, dict] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)  # errors OpenGrep reported (files it could not parse, ...)
    duration_seconds: float = 0.0
    command: object = None  # CommandResult


def rules_for(languages: list[str]) -> str:
    """The extraction patterns of the languages, as one rule file."""
    modules = list(dict.fromkeys(MODULES[language] for language in languages if language in MODULES))
    return "rules:\n" + "".join(module.RULES for module in modules)


def extract(ctx: AnalysisContext, out_dir: Path, image: str, ignore_options: list[str]) -> Extraction:
    """Run the extraction patterns, write calls.csv, apis.csv and summary.json per language into `out_dir`."""
    from scheduler.static_analysis.opengrep import parse_errors  # avoids an import cycle

    languages = [language for language in ctx.languages if language in MODULES]
    out_dir.mkdir(parents=True, exist_ok=True)
    rules = out_dir / "extraction-rules.yaml"
    rules.write_text(rules_for(languages), encoding="utf-8")
    report = out_dir / "opengrep-apis.json"
    started = time.monotonic()
    result = ctx.runner.run(
        image,
        ["opengrep", "scan", "--config", str(rules), *ignore_options, "--disable-version-check",
         f"--json-output={report}", "."],
        workdir=ctx.project, mounts=[ctx.step_dir], read_only=[ctx.mount_root], timeout=TIMEOUT_SECONDS,
        network="none",
    )
    (out_dir / "opengrep-apis.stderr.txt").write_text(result.stderr, encoding="utf-8")
    try:
        data = json.loads(report.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        data = None
    if result.exit_code != 0 or not isinstance(data, dict):
        reason = "timed out" if result.timed_out else f"exit code {result.exit_code}"
        raise ExtractionError(f"opengrep failed on the extraction patterns ({reason}): {last_lines(result.stderr)}")
    extraction = Extraction(problems=parse_errors(data.get("errors", []), ctx.acceptance.languages.excluded),
                            command=result)
    for language in languages:
        module = MODULES[language]
        calls = [call for call in module.extract(ctx.project, data)
                 if call.file not in ctx.acceptance.languages.excluded and module.language_of(call.file) == language]
        external = apis(language, calls, excluded_owners=module.EXCLUDED_OWNERS)
        extraction.calls[language], extraction.apis[language] = calls, external
        extraction.summary[language] = summary(calls, external)
        folder = out_dir / slug(language)
        folder.mkdir(exist_ok=True)
        write_calls(folder / "calls.csv", calls)
        write_apis(folder / "apis.csv", external)
        write_json(folder / "summary.json", extraction.summary[language])
    extraction.duration_seconds = round(time.monotonic() - started, 1)
    return extraction


def slug(language: str) -> str:
    """Folder and file name of a language: "C#" -> "csharp"."""
    return {"C#": "csharp"}.get(language, language.lower())
