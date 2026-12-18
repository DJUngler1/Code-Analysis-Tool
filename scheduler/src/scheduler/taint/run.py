"""The OpenGrep part of step 3 with the taint analysis after IRIS.

3a API extraction -> 3b taint specification (reasoning model) -> 3c taint rules
-> OpenGrep with the rule sets and the generated rules. Results:

step3-static-analysis/taint/
  apis/       extraction-rules.yaml, opengrep-apis.json; per language: calls.csv, apis.csv, summary.json
  specs/      labels.json (every label with its reason), requests/NNN-<language>-<cwe>.json
  rules/      llm-taint-<language>.yaml (taint rules and the check rules of the control count)
  summary.json  candidates, requests, tokens, labels per CWE, rules, control count

If [taint] is off, OpenGrep scans with the rule sets only. If the extraction
or the specification fails (Ollama unreachable, model missing), OpenGrep scans
with the rule sets too and the failed entry makes step 3 incomplete.
"""

from __future__ import annotations

import time
from collections import Counter
from dataclasses import asdict
from pathlib import Path

from scheduler.evaluation.config import ConfigError as LlmConfigError
from scheduler.evaluation.config import load_config as load_llm_config
from scheduler.evaluation.ollama import Exchange, OllamaClient, OllamaError, model_key
from scheduler.evaluation.prompts import PromptError
from scheduler.evaluation.threat import run_threat_model
from scheduler.linting.docker import DockerError
from scheduler.linting.model import Status
from scheduler.static_analysis import opengrep
from scheduler.static_analysis.context import AnalysisContext
from scheduler.static_analysis.model import AnalysisRun
from scheduler.taint import rules as taint_rules
from scheduler.taint.apis import MODULES, ExtractionError, extract
from scheduler.taint.apis.core import write_json
from scheduler.taint.config import TaintConfigError, cwe_specs, load_config
from scheduler.taint.specify import NOT_SHIPPED_HEADING, not_shipped, specify

TAINT_DIR = "taint"
EXTRACTION = "api-extraction"
SPECIFICATION = "taint-specification"


def run_opengrep_with_taint(ctx: AnalysisContext) -> list[AnalysisRun]:
    """The runs of the OpenGrep thread: extraction, specification (if [taint] is on) and the scan."""
    try:
        config = load_config(ctx.settings.config_file)
    except TaintConfigError as exc:  # the scan runs with the rule sets; the error makes it fail
        scan = opengrep.run_opengrep(ctx)
        if str(exc) not in scan.notes:
            scan.notes.append(f"taint analysis not run: {exc}")
        scan.status = Status.FAILED
        return [scan]
    if not config.enabled:
        return [opengrep.run_opengrep(ctx)]
    languages = [language for language in ctx.languages if language in MODULES]
    if not languages:
        return [AnalysisRun(tool=EXTRACTION, status=Status.SKIPPED, notes=["no language of the taint analysis"]),
                opengrep.run_opengrep(ctx)]

    taint_dir = ctx.step_dir / TAINT_DIR
    summary: dict = {"cwes": list(config.cwes), "benchmark_cwes": list(config.benchmark_cwes),
                     "apis_per_request": config.apis_per_request, "interfile": config.interfile}
    extraction_run, extraction = _extract(ctx, taint_dir)
    summary["extraction"] = extraction_run.details
    runs = [extraction_run]
    if extraction is None:
        runs.append(opengrep.run_opengrep(ctx))
        write_json(taint_dir / "summary.json", summary)
        return runs

    spec_run, labels = _specify(ctx, config, extraction.apis, taint_dir / "specs")
    summary["specification"] = spec_run.details
    runs.append(spec_run)
    rules_dir, rule_sets = None, {}
    if labels:
        rule_sets = taint_rules.build(labels, cwe_specs(), interfile=config.interfile)
        files = taint_rules.write(rule_sets, taint_dir / "rules")
        rules_dir = taint_dir / "rules" if files else None
        for rules in rule_sets.values():
            spec_run.notes += rules.notes
    generated_ids = {rule["id"] for rules in rule_sets.values() for rule in rules.taint + rules.checks}
    scan = opengrep.run_opengrep(ctx, rules_dir, generated_ids=generated_ids, interfile=config.interfile)
    summary["rules"] = {language: [rule["id"] for rule in rules.taint] for language, rules in rule_sets.items()}
    summary["control"] = _control(scan, rule_sets, labels)
    summary["findings"] = dict(Counter(finding.rule for finding in scan.findings
                                       if finding.ruleset == taint_rules.RULESET))
    runs.append(scan)
    write_json(taint_dir / "summary.json", summary)
    return runs


def _extract(ctx: AnalysisContext, taint_dir: Path):
    run = AnalysisRun(tool=EXTRACTION, status=Status.OK, output_dir=f"{TAINT_DIR}/apis")
    started = time.monotonic()
    try:
        ctx.runner.ensure_image(opengrep.IMAGE)
        extraction = extract(ctx, taint_dir / "apis", opengrep.IMAGE, opengrep.IGNORE_OPTIONS)
    except (DockerError, ExtractionError) as exc:
        run.status = Status.FAILED
        run.notes.append(str(exc))
        run.duration_seconds = round(time.monotonic() - started, 1)
        return run, None
    run.duration_seconds = extraction.duration_seconds
    run.version = ctx.runner.image_versions(opengrep.IMAGE).get(opengrep.TOOL)
    if extraction.command is not None:
        run.commands.append(extraction.command)
    run.files_scanned = sum(item["files"] for item in extraction.summary.values())
    run.details = {"languages": extraction.summary}
    if extraction.problems:
        run.status = Status.PARTIAL
        shown = extraction.problems[:opengrep.MAX_LISTED_FILES]
        run.notes.append(f"not (fully) analysed: {'; '.join(shown)}"
                         + (f"; and {len(extraction.problems) - len(shown)} more" if len(extraction.problems) > len(shown)
                            else ""))
    return run, extraction


def _specify(ctx: AnalysisContext, config, apis: dict, specs_dir: Path):
    run = AnalysisRun(tool=SPECIFICATION, status=Status.OK, output_dir=f"{TAINT_DIR}/specs")
    started = time.monotonic()
    candidates = {language: items for language, items in apis.items() if items}
    run.details = {"candidates": {language: len(items) for language, items in candidates.items()}}
    if not candidates:
        run.status = Status.SKIPPED
        run.notes.append("no external API found")
        return run, []
    try:
        llm = load_llm_config(ctx.settings.config_file)
        reasoning = llm.reasoning_for("taint")
    except LlmConfigError as exc:
        run.status = Status.FAILED
        run.notes.append(str(exc))
        return run, []
    run.version = reasoning.model
    client = ctx.ollama(ctx.settings.ollama_base_url) if ctx.ollama else OllamaClient(ctx.settings.ollama_base_url)
    requests_dir = specs_dir / "requests"
    requests_dir.mkdir(parents=True, exist_ok=True)
    count = 0

    def log(exchange: Exchange) -> None:
        nonlocal count
        count += 1
        write_json(requests_dir / f"{count:03d}.json", {
            "attempts": exchange.attempts, "duration_seconds": exchange.duration_seconds, "error": exchange.error,
            "request": exchange.request, "response": exchange.response})

    labels = []
    try:
        installed = {model_key(name) for name in client.installed()}
        if model_key(reasoning.model) not in installed:
            run.status = Status.FAILED
            run.notes.append(f"the reasoning model {reasoning.model} is not installed in Ollama "
                             f"(ollama pull {reasoning.model}); scanned with the rule sets only")
            return run, []
        # Of the run's confirmed threat model (copied before step 2) only the section "Not shipped", taken from the
        # whole text: shortened to context_chars it could be cut off, as it is near the end.
        threat_model, info = run_threat_model(ctx.step_dir.parent, 10**9)
        text, given = not_shipped(threat_model, llm.threat_model.context_chars)
        run.details["threat_model"] = {"given": given, "chars": len(text),
                                       **{key: (info or {}).get(key) for key in ("source", "sha256")}}
        if given == "none":
            run.notes.append("no threat model in the run folder: every folder counts as shipped")
        elif given == "whole":
            run.notes.append(f'the threat model has no section "{NOT_SHIPPED_HEADING}": the model got all of it')
        labels, stats = specify(client, reasoning, config, cwe_specs(), candidates, log, ctx.out, text)
        run.details["statistics"] = stats.to_json()
        if stats.failed_requests or stats.unlabelled_apis:
            run.status = Status.PARTIAL
            run.notes.append(f"{stats.unlabelled_apis} APIs without a valid answer, {stats.failed_requests} "
                             "failed requests")
    except (OllamaError, PromptError) as exc:
        run.status = Status.FAILED
        run.notes.append(f"{exc}; scanned with the rule sets only")
        labels = []
    finally:
        try:
            client.unload(reasoning.model)
        except OllamaError:
            pass
    run.duration_seconds = round(time.monotonic() - started, 1)
    write_json(specs_dir / "labels.json", [asdict(label) for label in labels])
    per_cwe: dict[str, Counter] = {}
    for label in labels:
        per_cwe.setdefault(f"{label.language} {label.cwe}", Counter())[label.label] += 1
    run.details["labels"] = {key: dict(value) for key, value in sorted(per_cwe.items())}
    return run, labels


def _control(scan: AnalysisRun, rule_sets: dict, labels: list) -> dict:
    """Remove the matches of the check rules from the findings; per API: calls of the extraction, matches."""
    matches: Counter = Counter()
    kept = []
    for finding in scan.findings:
        if finding.ruleset == taint_rules.RULESET and finding.rule.startswith("check."):
            matches[finding.rule] += 1
        else:
            kept.append(finding)
    scan.findings = kept
    calls = {(label.language, label.signature): label.calls for label in labels}
    result: dict = {}
    for language, rules in rule_sets.items():
        apis = [{"api": signature, "calls": calls.get((language, signature), 0), "matches": matches[rule_id]}
                for rule_id, signature in rules.check_apis.items()]
        if not apis:
            continue
        result[language] = {
            "apis": len(apis),
            "calls": sum(item["calls"] for item in apis),
            "matches": sum(item["matches"] for item in apis),
            "apis_without_match": sum(1 for item in apis if not item["matches"]),
            "per_api": apis,
        }
    return result

