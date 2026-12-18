"""OpenGrep: run the active rule sets on the project, read its JSON report.

OpenGrep runs in a fresh container of code-analysis/opengrep:
- without network: the rules are part of the image, nothing leaves the machine;
- with the project mounted read-only: it cannot change the code;
- with OpenGrep's built-in default ignore list (tests/, build/, vendor/,
  node_modules/, *.min.js, ...) instead of the project's .semgrepignore, which
  would replace that list (same principle as step 2: project configuration
  is ignored). In a git project OpenGrep scans the files git knows.

Besides the rule sets, the scan runs the taint rules step 3 generated for the
project (scheduler.taint, rule set "llm-taint"); only those run across files
(`--enable-interfile` with the rule option `taint_interfile`).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from scheduler.linting.docker import DockerError
from scheduler.linting.model import Status
from scheduler.linting.reports import relative_file
from scheduler.linting.session import last_lines
from scheduler.static_analysis.context import AnalysisContext, language_of
from scheduler.static_analysis.model import AnalysisFinding, AnalysisRun
from scheduler.static_analysis.rulesets import RuleSet, RulesetError, load_config

TOOL = "opengrep"
IMAGE = "code-analysis/opengrep:latest"
BUILD_HINT = "docker compose -f docker/docker-compose.yml --profile tools build opengrep"
# OpenGrep reads the ignore file of this name at the project root; no project
# has one, so OpenGrep uses its built-in default list (src/targeting/
# Semgrepignore.ml in OpenGrep 2.x) and the project's .semgrepignore is not read.
IGNORE_OPTIONS = ["--semgrepignore-filename", ".code-analysis-no-semgrepignore"]
# Rule set name of the generated taint rules (scheduler.taint).
GENERATED_RULESET = "llm-taint"
TIMEOUT_SECONDS = 60 * 60
MAX_LISTED_FILES = 10

_SEVERITIES = {
    "ERROR": "error", "CRITICAL": "error", "HIGH": "error",
    "WARNING": "warning", "MEDIUM": "warning",
    "INFO": "note", "LOW": "note", "INVENTORY": "note", "EXPERIMENT": "note",
}
# "Ran 433 rules on 5 files" (OpenGrep 1.x), "5 files · 433 rules" (2.x).
_SUMMARY = re.compile(r"Ran (?P<rules>\d+) rules? on (?P<files>\d+) files?|(?P<files2>\d+) files? · (?P<rules2>\d+) rules?")


@dataclass
class OpenGrepReport:
    findings: list[AnalysisFinding]
    # Files OpenGrep could not (fully) analyse and other errors it reported.
    problems: list[str]
    dropped: int  # findings in generated files
    files_scanned: int | None


def run_opengrep(ctx: AnalysisContext, generated: Path | None = None, *, generated_ids: Collection[str] = (),
                 interfile: bool = False) -> AnalysisRun:
    """Scan with the active rule sets and the generated taint rules in the folder `generated` (if any), whose rule
    ids are `generated_ids`."""
    try:
        config = load_config(ctx.settings.config_file)
        ctx.runner.ensure_image(IMAGE)
    except (RulesetError, DockerError) as exc:
        return AnalysisRun(tool=TOOL, status=Status.FAILED, notes=[str(exc)])
    languages = list(ctx.languages)
    used = [(ruleset, ruleset.folders_for(languages)) for ruleset in config.active]
    run = AnalysisRun(
        tool=TOOL,
        status=Status.SKIPPED,
        rulesets=[_ruleset_info(ruleset, folders) for ruleset, folders in used if folders],
    )
    uncovered = [language for language in languages if not any(ruleset.folders_for([language])
                                                                for ruleset in config.active)]
    names = ", ".join(ruleset.name for ruleset in config.active)
    if uncovered:
        run.notes.append(f"no rules for {', '.join(uncovered)} in the active rule sets ({names})")
    if generated is not None:
        run.rulesets.append({"name": GENERATED_RULESET, "repository": None, "commit": None, "license": None,
                             "folders": [generated.relative_to(ctx.step_dir).as_posix()]})
    if not run.rulesets:
        return run

    versions = ctx.runner.image_versions(IMAGE)
    run.version = versions.get(TOOL)
    # The image contains only the rule sets that were active when it was built.
    missing = [ruleset.name for ruleset, _ in used if f"ruleset:{ruleset.name}" not in versions]
    outdated = [ruleset.name for ruleset, _ in used
                if ruleset.name not in missing and versions[f"ruleset:{ruleset.name}"] != ruleset.commit]
    if missing or outdated:
        run.status = Status.FAILED
        problems = []
        if missing:
            problems.append(f"{', '.join(missing)} not in the image (rule sets are only downloaded "
                            "while they are active, when the image is built)")
        if outdated:
            problems.append(f"{', '.join(outdated)} in the image at another commit than in {config.path.name}")
        run.notes.append(
            f"the image {IMAGE} does not match {config.path.name}: {'; '.join(problems)}. "
            f"Rebuilding downloads the active rule sets, which means accepting their licenses:\n  {BUILD_HINT}"
        )
        return run

    out_dir = ctx.step_dir / TOOL
    out_dir.mkdir(parents=True, exist_ok=True)
    json_report, sarif_report = out_dir / "opengrep.json", out_dir / "opengrep.sarif"
    command = ["opengrep", "scan"]
    for ruleset, folders in used:
        for folder in folders:
            command += ["--config", str(ruleset.image_path(folder))]
    if generated is not None:
        command += ["--config", str(generated)]
        if interfile:  # only rules with the option taint_interfile run across files
            command += ["--enable-interfile"]
    command += [
        "--taint-intrafile",  # taint flows across functions within a file
        *IGNORE_OPTIONS,
        "--disable-version-check",
        f"--json-output={json_report}",
        f"--sarif-output={sarif_report}",
        ".",
    ]
    started = time.monotonic()
    result = ctx.runner.run(
        IMAGE,
        command,
        workdir=ctx.project,
        mounts=[ctx.step_dir],
        read_only=[ctx.mount_root],
        timeout=TIMEOUT_SECONDS,
        network="none",
    )
    run.duration_seconds = round(time.monotonic() - started, 1)
    run.commands.append(result)
    run.output_dir = out_dir.relative_to(ctx.step_dir).as_posix()
    (out_dir / "opengrep.stdout.txt").write_text(result.stdout, encoding="utf-8")
    (out_dir / "opengrep.stderr.txt").write_text(result.stderr, encoding="utf-8")
    if summary := _SUMMARY.search(result.stderr):
        run.rules_run = int(summary.group("rules") or summary.group("rules2"))

    try:
        data = json.loads(json_report.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        data = None
    if result.exit_code != 0 or not isinstance(data, dict):
        run.status = Status.FAILED
        reason = "timed out" if result.timed_out else f"exit code {result.exit_code}"
        errors = parse_errors(data.get("errors", []), ctx.acceptance.languages.excluded) if isinstance(data, dict) else []
        run.notes += [f"opengrep failed ({reason}): {last_lines(result.stderr)}", *errors[:MAX_LISTED_FILES]]
        return run

    report = parse_report(
        data, project=ctx.project, rulesets=[ruleset for ruleset, _ in used],
        excluded=ctx.acceptance.languages.excluded,
        generated_ids=generated_ids if generated is not None else (),
    )
    run.findings = report.findings
    run.files_scanned = report.files_scanned
    if report.dropped:
        run.notes.append(f"{report.dropped} findings in generated files left out")
    if report.problems:
        run.status = Status.PARTIAL
        shown = report.problems[:MAX_LISTED_FILES]
        more = len(report.problems) - len(shown)
        run.notes.append(
            f"not (fully) analysed: {'; '.join(shown)}" + (f"; and {more} more (opengrep.json)" if more else "")
        )
    else:
        run.status = Status.OK
    return run


def parse_report(
    data: Mapping, *, project: Path, rulesets: Iterable[RuleSet], excluded: Mapping[str, str],
    generated_ids: Collection[str] = (),
) -> OpenGrepReport:
    """Findings and problems from OpenGrep's JSON report (`--json-output`); `generated`: (rule set name, prefix) of
    rule folders that are no rule set of code-analysis.toml."""
    prefixes = [(ruleset.name, _rule_prefix(ruleset)) for ruleset in rulesets]
    generated = set(generated_ids)
    findings: list[AnalysisFinding] = []
    dropped = 0
    for result in data.get("results", []):
        file = relative_file(result.get("path"), project)
        if file in excluded:
            dropped += 1
            continue
        extra = result.get("extra") or {}
        metadata = extra.get("metadata") or {}
        start, end = result.get("start") or {}, result.get("end") or {}
        ruleset, rule = _split_rule_id(str(result.get("check_id", "unknown")), prefixes, generated)
        tool_severity = str(extra.get("severity", "WARNING")).upper()
        findings.append(
            AnalysisFinding(
                tool=TOOL,
                ruleset=ruleset,
                rule=rule,
                severity=_SEVERITIES.get(tool_severity, "warning"),
                tool_severity=tool_severity,
                message=str(extra.get("message", "")).strip(),
                language=language_of(file, project),
                file=file,
                line=start.get("line"),
                column=start.get("col"),
                end_line=end.get("line"),
                end_column=end.get("col"),
                category=_text(metadata.get("category")),
                subcategory=_texts(metadata.get("subcategory")),
                cwe=_texts(metadata.get("cwe")),
                owasp=_texts(metadata.get("owasp")),
                confidence=_text(metadata.get("confidence")),
                likelihood=_text(metadata.get("likelihood")),
                impact=_text(metadata.get("impact")),
                fingerprint=_text(extra.get("fingerprint")),
            )
        )
    scanned = (data.get("paths") or {}).get("scanned")
    return OpenGrepReport(
        findings=findings,
        problems=parse_errors(data.get("errors", []), excluded),
        dropped=dropped,
        files_scanned=len(scanned) if isinstance(scanned, list) else None,
    )


def parse_errors(errors: Iterable[Mapping], excluded: Mapping[str, str]) -> list[str]:
    """The errors of an OpenGrep report, one line each (files of `excluded` left out)."""
    problems: list[str] = []
    for error in errors:
        kind = error.get("type") or "error"
        if isinstance(kind, list):  # some error types are reported as ["Kind", details]
            kind = kind[0] if kind else "error"
        kind = str(kind)
        path = error.get("path")
        if path:
            if path in excluded:
                continue  # generated file, not analysed on purpose
            entry = f"{path} ({kind})"
        else:
            message = str(error.get("message") or "").strip().splitlines()
            entry = f"{kind}: {message[0] if message else 'no details'}"
        if entry not in problems:
            problems.append(entry)
    return problems


def _rule_prefix(ruleset: RuleSet) -> str:
    """OpenGrep prefixes rule ids with the path of the rule file: /a/b/x.yaml -> a.b.<id>."""
    return str(ruleset.image_path("")).strip("/").replace("/", ".") + "."


def _split_rule_id(check_id: str, prefixes: list[tuple[str, str]],
                   generated: Collection[str] = ()) -> tuple[str | None, str]:
    for name, prefix in prefixes:
        if check_id.startswith(prefix):
            return name, check_id[len(prefix):]
    # Generated rules: the prefix OpenGrep puts before them depends on the path of their folder.
    parts = check_id.split(".")
    for size in (2, 3):
        rule = ".".join(parts[-size:])
        if rule in generated:
            return GENERATED_RULESET, rule
    return None, check_id


def _text(value: object) -> str | None:
    return str(value) if value not in (None, "") else None


def _texts(value: object) -> tuple[str, ...]:
    if value in (None, ""):
        return ()
    if isinstance(value, list):
        return tuple(str(item) for item in value)
    return (str(value),)


def _ruleset_info(ruleset: RuleSet, folders: list[str]) -> dict:
    return {
        "name": ruleset.name,
        "repository": ruleset.repository,
        "commit": ruleset.commit,
        "license": ruleset.license,
        "folders": folders,
    }
