"""Step 6 of the workflow: evaluate the results of steps 2 to 5 with local LLMs, then write the final audit.

Three areas: security (step 4 and the findings of step 3 whose tool category
is security, correctness or reliability, or missing), code quality (step 2 and
the other findings of step 3), test quality (step 5). For the areas listed in
code-analysis.toml ([llm] areas) whose steps ran:
1. Python prepares the items: ids, duplicates, groups, code context (items.py).
2. Optional, security only: the decision model drops the findings that are noise according to the threat model,
   if it is sure (prefilter.py, [llm.prefilter]). Then it is unloaded: the two models are never loaded together.
3. Area by area, the reasoning model decides every item and gives its reasons (decide.py). Python builds the
   area's report from the decisions, and the reasoning model summarizes it (report.py). At the end it is unloaded.
4. Python writes the final audit from the reports (audit.py).
With `resume` (--evaluate <run folder> --resume), every request that an earlier evaluation of the run already
answered is taken from its log instead of asking again (resume.py), e.g. after a stop in the middle.

The security area also gets the run's threat model (threat-model.md in the run folder, written before step 2 by
scheduler.threat_model) in all its prompts.

<OUTPUT_DIR>/<project>/<date_time>/
  audit.md, audit.json      the final audit
  threat-model.md, .json    the threat model the run used (confirmed by the user)
  step6-llm-evaluation/
    summary.json            models, settings; per area: status, items, pre-filter (security), decisions, report
                            (requests, durations, tokens)
    <area>/items.json       the prepared items: ids, duplicates, code context
    <area>/decisions.json   per item: label, title, reason, recommendation, review_hint, review flag, who decided
                            (decided_by: model, default, tool, prefilter); duplicates: duplicate_of; security with the
                            pre-filter: its label, probabilities and confidence (prefilter)
    <area>/decisions_info.json  the evaluation that made the decisions: start, models, settings, statistics
    <area>/report.json      the area's report: structure by the tool, texts from the decisions, summary by the model
    <area>/requests/NNN-prefilter.json, NNN-decision.json, NNN-report.json   every request and answer (with the
                            reasoning model's reasoning)
"""

from __future__ import annotations

import shutil
import traceback
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from scheduler.config import Settings
from scheduler.evaluation.audit import AUDIT_JSON, AUDIT_MD, write_audit
from scheduler.evaluation.config import AREAS, ConfigError, InputConfig, LlmConfig, ReasoningConfig, load_config
from scheduler.evaluation.decide import DecisionStats, decide_area
from scheduler.evaluation.items import (EVALUATION_DIR, AreaItems, SourceReader, code_quality_items, project_of,
                                        security_items, test_items)
from scheduler.evaluation.ollama import OllamaClient, OllamaError, model_key
from scheduler.evaluation.prefilter import AREA as PREFILTER_AREA
from scheduler.evaluation.prefilter import PrefilterStats, dropped_decision, prefilter_area
from scheduler.evaluation.report import SummaryStats, build_report, write_summary
from scheduler.evaluation.resume import RequestLog, prepare_resume
from scheduler.evaluation.resume import write_json as _write_json
from scheduler.evaluation.threat import run_threat_model
from scheduler.linting.model import Status

STEP_DIR = EVALUATION_DIR
AREA_ITEMS: dict[str, Callable[[Path, SourceReader, InputConfig], AreaItems]] = {
    "security": security_items, "code_quality": code_quality_items, "test_quality": test_items}
AREA_NAMES = {"security": "security", "code_quality": "code quality", "test_quality": "test quality"}


@dataclass
class AreaRun:
    area: str
    status: Status = Status.SKIPPED
    items: int = 0
    duplicates: int = 0
    prefilter: PrefilterStats | None = None  # security, if it is on and there is a threat model
    decisions: DecisionStats | None = None
    report: SummaryStats | None = None
    statistics: dict = field(default_factory=dict)  # the report's statistics, for the console
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return {"area": self.area, "status": self.status.value, "items": self.items, "duplicates": self.duplicates,
                "prefilter": self.prefilter.to_json() if self.prefilter else None,
                "decisions": self.decisions.to_json() if self.decisions else None,
                "report": self.report.to_json() if self.report else None, "notes": self.notes}


@dataclass
class EvaluationResult:
    run_dir: Path | None
    areas: list[AreaRun] = field(default_factory=list)
    models: dict[str, dict] = field(default_factory=dict)
    audit: Path | None = None
    errors: list[str] = field(default_factory=list)
    threat_model: dict | None = None  # what summary.json records about the run's threat model (security)

    @property
    def complete(self) -> bool:
        return not self.errors and all(area.status in (Status.OK, Status.SKIPPED) for area in self.areas)


def run_evaluation(
    run_dir: Path,
    settings: Settings,
    *,
    resume: bool = False,
    client: OllamaClient | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    out: Callable[[str], None] = print,
) -> EvaluationResult:
    started = now()
    step_dir = run_dir / STEP_DIR
    if resume:
        prepare_resume(step_dir)  # the logged requests and answers stay
    else:
        # Results of an earlier evaluation of this run (--evaluate) are replaced, not mixed.
        shutil.rmtree(step_dir, ignore_errors=True)
    for name in (AUDIT_MD, AUDIT_JSON):
        (run_dir / name).unlink(missing_ok=True)
    step_dir.mkdir(parents=True, exist_ok=True)
    result = EvaluationResult(run_dir)
    config: LlmConfig | None = None
    try:
        config = load_config(settings.config_file)
    except ConfigError as exc:
        result.errors.append(str(exc))
    project = project_of(run_dir)

    prepared: list[tuple[AreaRun, AreaItems]] = []
    if config is not None:
        prepared = _prepare(run_dir, step_dir, config, project, result, out)
        if resume:  # results of areas that are skipped now are not kept, as without resume
            evaluated = {run.area for run, _ in prepared}
            for run in result.areas:
                if run.status is Status.SKIPPED and run.area not in evaluated:
                    shutil.rmtree(step_dir / run.area, ignore_errors=True)
    if config is not None and prepared:
        # Time limit, repetitions and keep_alive come with each request, from the model's own settings.
        client = client or OllamaClient(settings.ollama_base_url)
        try:
            _check_models(client, config, result)
            if not result.errors:
                _evaluate(client, config, prepared, run_dir, step_dir, result, out,
                          started=started.isoformat(timespec="seconds"), resume=resume)
        except OllamaError as exc:  # unreachable, or stopped answering
            result.errors.append(str(exc))
            if any(run.prefilter or run.decisions for run, _ in prepared):
                result.errors.append("The answers so far are kept. Go on where it stopped with "
                                     f"`code-analysis --evaluate {run_dir} --resume`.")
            for model in config.models().values():  # best effort
                _unload(client, model)
        finally:
            for run, _ in prepared:
                if run.status is Status.SKIPPED:  # prepared, but it got no report
                    run.status = Status.FAILED
                    stopped = (f"stopped after {run.decisions.decided} of {run.decisions.items} decisions"
                               if run.decisions else "not evaluated")
                    run.notes.append(f"{stopped} (see the errors of step 6)")

    summary = _summary(result, settings, config, project, started, now())
    if any((step_dir / run.area / "report.json").is_file() for run in result.areas):
        try:
            result.audit = write_audit(run_dir, summary)
            summary["audit"] = [result.audit.name, result.audit.with_suffix(".json").name]
        except Exception as exc:  # noqa: BLE001 – reported, the reports stay
            (step_dir / "internal-error-audit.txt").write_text(traceback.format_exc(), encoding="utf-8")
            result.errors.append(f"the audit could not be written: {exc}")
            summary["complete"] = False
            summary["errors"] = result.errors
    _write_json(step_dir / "summary.json", summary)
    return result


def _prepare(run_dir: Path, step_dir: Path, config: LlmConfig, project: Path | None, result: EvaluationResult,
             out: Callable[[str], None]) -> list[tuple[AreaRun, AreaItems]]:
    reader = SourceReader(project, config.input)
    prepared = []
    for name in AREAS:
        run = AreaRun(name)
        result.areas.append(run)
        if name not in config.areas:
            run.notes.append("not in [llm] areas of code-analysis.toml")
            out(f"  {AREA_NAMES[name]:<14} skipped: not in [llm] areas of code-analysis.toml")
            continue
        try:
            items = AREA_ITEMS[name](run_dir, reader, config.input)
        except Exception as exc:  # noqa: BLE001 – reported like a failed tool, the other areas go on
            (step_dir / f"internal-error-{name}.txt").write_text(traceback.format_exc(), encoding="utf-8")
            run.status = Status.FAILED
            run.notes.append(f"preparing the items failed: {exc}")
            out(f"  {AREA_NAMES[name]:<14} failed: {exc}")
            continue
        items.facts["project"] = str(project) if project else None
        if name == "security" and items.available:
            text, result.threat_model = run_threat_model(run_dir, config.threat_model.context_chars)
            items.threat_model = text or ""
            if text is None:
                items.notes.append("No threat model in the run folder: the security decisions were made without one"
                                   + (", and the pre-filter was skipped." if config.prefilter.enabled else "."))
        run.notes += items.notes
        if not items.available:
            out(f"  {AREA_NAMES[name]:<14} skipped: {' '.join(items.notes)}")
            continue
        run.items, run.duplicates = len(items.items), len(items.duplicates)
        _write_json(step_dir / name / "items.json", items.to_json())
        out(f"  {AREA_NAMES[name]:<14} {describe_items(items)}")
        prepared.append((run, items))
    return prepared


def describe_items(items: AreaItems) -> str:
    kinds: dict[str, int] = {}
    for item in items.items:
        kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
    names = {"static": ("static finding", "static findings"),
             "dependency": ("dependency finding", "dependency findings"),
             "lint_group": ("group of lint findings", "groups of lint findings"),
             "static_group": ("group of static analysis findings", "groups of static analysis findings"),
             "test_failure": ("group of failed tests", "groups of failed tests"),
             "weak_file": ("weakly tested file", "weakly tested files"),
             "mutant": ("surviving mutant", "surviving mutants")}
    parts = [plural(count, *names[kind]) for kind, count in kinds.items()] or ["nothing to decide"]
    text = ", ".join(parts)
    if items.duplicates:
        text += f" ({plural(len(items.duplicates), 'duplicate', 'duplicates')} merged by the tool)"
    if items.area == "code_quality" and items.facts.get("input_findings"):
        text += f" from {items.facts['input_findings']} findings"
    return text


def plural(count: int, singular: str, several: str) -> str:
    return f"{count} {singular if count == 1 else several}"


def _check_models(client: OllamaClient, config: LlmConfig, result: EvaluationResult) -> None:
    installed = client.installed()  # raises OllamaError if Ollama is not reachable
    by_key = {model_key(name): (name, digest) for name, digest in installed.items()}
    names = {"prefilter": "the decision model of the pre-filter", "reasoning": "the reasoning model"}
    for role, model in config.models().items():
        found = by_key.get(model_key(model))
        if found is None:
            off = ", or turn the pre-filter off ([llm.prefilter] enabled = false)" if role == "prefilter" else ""
            result.errors.append(f"{names[role]}, {model}, is not installed in Ollama. Install it on the host "
                                 f"with `ollama pull {model}`, or change [llm.{role}] model in "
                                 f"code-analysis.toml{off}.")
        else:
            result.models[role] = {"name": found[0], "digest": found[1]}


def _evaluate(client: OllamaClient, config: LlmConfig, prepared: list[tuple[AreaRun, AreaItems]], run_dir: Path,
              step_dir: Path, result: EvaluationResult, out: Callable[[str], None], *, started: str,
              resume: bool) -> None:
    digests = {model: result.models[role]["digest"] for role, model in config.models().items()}
    logs = {run.area: RequestLog(step_dir / run.area, digests, resume=resume) for run, _ in prepared}
    if resume:
        reusable = sum(log.reusable for log in logs.values())
        out(f"\n  --resume: {plural(reusable, 'answer', 'answers')} of the earlier evaluation found; a request that "
            "is exactly the same is not asked again.")
    verdicts = _prefilter(client, config, prepared, logs, run_dir, result, out)
    if verdicts is None:
        return

    model = config.reasoning.model
    out(f"\n  Deciding with {model} (reasoning model) ...")
    try:
        for run, items in prepared:
            log = logs[run.area]
            client.reuse = log.find
            settings = config.reasoning_for(run.area)  # [llm.reasoning] with the area's own values
            decisions = _decide(client, config, settings, run, items, verdicts if run.area == PREFILTER_AREA else {},
                                step_dir / run.area, result, log, started, out)
            draft = build_report(items, decisions, run_dir, config.input)
            run.report = SummaryStats()
            run.statistics = draft.report.get("statistics", {})
            try:
                write_summary(client, settings, draft, language=config.report_language, stats=run.report,
                              threat_model=items.threat_model, log=log.writer("report"))
            finally:  # also when Ollama stops answering: the decisions are complete, only the summary is missing
                _write_json(step_dir / run.area / "report.json", draft.report)
                run.status = _status(run)
                out(f"    {AREA_NAMES[run.area]}: {_describe_report(run)}")
            log.finish()
    finally:
        client.reuse = None
        _unload(client, model)


def _prefilter(client: OllamaClient, config: LlmConfig, prepared: list[tuple[AreaRun, AreaItems]],
               logs: dict[str, RequestLog], run_dir: Path, result: EvaluationResult,
               out: Callable[[str], None]) -> dict[str, dict] | None:
    """The pre-filter's verdicts per security finding (none if it does not run); None if the evaluation must stop."""
    chosen = next(((run, items) for run, items in prepared if run.area == PREFILTER_AREA), None)
    if chosen is None or not config.prefilter.enabled:
        return {}
    run, items = chosen
    if not items.threat_model:
        out("\n  Pre-filter skipped: the run has no threat model, and the pre-filter judges by it alone.")
        return {}
    if not items.items:
        return {}
    _unload(client, config.reasoning.model)  # e.g. still loaded from an earlier run
    out(f"\n  Pre-filtering the security findings with {config.prefilter.model} (decision model) ...")
    run.prefilter = PrefilterStats()
    log = logs[run.area]
    client.reuse = log.find
    try:
        verdicts = prefilter_area(client, config.prefilter, items, stats=run.prefilter, log=log.writer("prefilter"),
                                  out=out)
    finally:
        client.reuse = None
        out(f"    {AREA_NAMES[run.area]}: {_describe_prefilter(run.prefilter, config.prefilter.min_probability)}")
    if not _unload(client, config.prefilter.model):
        result.errors.append(f"the decision model {config.prefilter.model} could not be unloaded; nothing was decided, "
                             "so that the two models are never loaded together. Stop it with "
                             f"`ollama stop {config.prefilter.model}` and go on with "
                             f"`code-analysis --evaluate {run_dir} --resume`.")
        return None
    return verdicts


def _decide(client: OllamaClient, config: LlmConfig, settings: ReasoningConfig, run: AreaRun, items: AreaItems,
            verdicts: dict[str, dict], folder: Path, result: EvaluationResult, log: RequestLog, started: str,
            out: Callable[[str], None]) -> dict[str, dict]:
    """The decisions of one area: those of the pre-filter and those of the reasoning model."""
    decisions = {item_id: dropped_decision(verdict) for item_id, verdict in verdicts.items() if verdict["dropped"]}
    run.decisions = DecisionStats()
    try:
        decide_area(client, settings, items, language=config.report_language, decisions=decisions,
                    stats=run.decisions, skip=frozenset(decisions), log=log.writer("decision"), out=out)
    finally:  # also when Ollama stops answering: what was decided so far is kept
        for item_id, verdict in verdicts.items():
            if item_id in decisions:
                decisions[item_id]["prefilter"] = verdict
        _write_json(folder / "decisions.json", [{"id": item_id, **decision}
                                                for item_id, decision in decisions.items()])
        info = {"started": started, "model": result.models["reasoning"], "settings": asdict(settings),
                "report_language": config.report_language, "input": asdict(config.input),
                "stats": run.decisions.to_json(),
                "prefilter": {"model": result.models["prefilter"], "settings": asdict(config.prefilter),
                              "stats": run.prefilter.to_json()} if run.prefilter else None}
        if run.area == PREFILTER_AREA:
            info["threat_model"] = result.threat_model
        _write_json(folder / "decisions_info.json", info)
        out(f"    {AREA_NAMES[run.area]}: {_describe_decisions(run.decisions)}")
    return decisions


def _unload(client: OllamaClient, model: str) -> bool:
    try:
        loaded = [model_key(name) for name in client.loaded()]
    except OllamaError:
        return False
    return model_key(model) not in loaded or client.unload(model)


def _status(run: AreaRun) -> Status:
    decisions, report = run.decisions, run.report
    if decisions and decisions.items and decisions.defaulted == decisions.items:
        return Status.FAILED  # no item got a decision from the model
    if (decisions and not decisions.complete) or (report and report.summary_missing):
        return Status.PARTIAL
    return Status.OK


def _describe_requests(stats: PrefilterStats | DecisionStats | SummaryStats) -> str:
    reused = f", {stats.reused_requests} of them reused" if stats.reused_requests else ""
    return f"({plural(stats.requests, 'request', 'requests')}{reused}, {stats.duration_seconds:.0f} s)"


def _describe_prefilter(stats: PrefilterStats, min_probability: float) -> str:
    text = (f"{stats.dropped} of {stats.items} dropped as noise (probability of at least {min_probability:g}) "
            f"{_describe_requests(stats)}")
    if stats.unanswered:
        text += f"; {stats.unanswered} without a valid answer (they stay)"
    return text


def _describe_decisions(stats: DecisionStats) -> str:
    labels = ", ".join(f"{count} {label}" for label, count in stats.labels.most_common()) or "nothing to decide"
    text = f"{labels} {_describe_requests(stats)}"
    if stats.decided < stats.items:
        text += f"; stopped after {stats.decided} of {stats.items}"
    if stats.review:
        text += f"; {stats.review} to review"
    if stats.defaulted:
        text += f"; {stats.defaulted} without a valid answer (default label, flagged for review)"
    return text


def _describe_report(run: AreaRun) -> str:
    report = run.report
    assert report is not None
    return (f"report with {plural(report.entries, 'entry', 'entries')} {_describe_requests(report)}"
            + ("; summary missing" if report.summary_missing else ""))


def _summary(result: EvaluationResult, settings: Settings, config: LlmConfig | None, project: Path | None,
             started: datetime, finished: datetime) -> dict:
    return {
        "step": "6 – LLM evaluation",
        "project": str(project) if project else None,
        "started": started.isoformat(timespec="seconds"),
        "finished": finished.isoformat(timespec="seconds"),
        "complete": result.complete,
        "errors": result.errors,
        "ollama": settings.ollama_base_url,
        "models": result.models,
        "threat_model": result.threat_model,
        "settings": asdict(config) if config else None,
        "areas": [run.to_json() for run in result.areas],
        "audit": None,
    }
