"""Taint specification (step 3b): the reasoning model labels the extracted APIs per CWE.

One request per language, CWE and batch of APIs ([taint] apis_per_request, 30
as in IRIS for external APIs; fewer if they do not fit the context window).
The answer names only the APIs that are a source, sink or sanitizer, with a
reason; the others are none, which keeps the answers short. The system message
has the section "Not shipped" of the run's threat model (not_shipped), and each
API the folders it is called in: an API that is only called in parts that are not
shipped is not relevant. An answer that is
no valid JSON is asked again in halves, a single API with another seed, as the
decisions of step 6 are (evaluation/decide.py). Every request and its answer
goes to specs/requests/.
"""

from __future__ import annotations

import csv
import io
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

from scheduler.evaluation.config import ReasoningConfig
from scheduler.evaluation.decide import ask, record_exchange
from scheduler.evaluation.ollama import Exchange, OllamaClient, answer_json, clean_text
from scheduler.evaluation.prompts import PromptError, render, sections
from scheduler.threat_model import SECTIONS
from scheduler.taint.apis.core import Api
from scheduler.taint.config import CweSpec, TaintConfig

LABELS = ("source", "sink", "sanitizer")
EXAMPLE_LABELS = ("source", "sink", "sanitizer", "none")
REASON_CHARS = 300
FOLDERS_SHOWN = 3  # folders of an API in the request; the others are counted
NOT_SHIPPED_HEADING = next(heading for key, heading, _ in SECTIONS if key == "not_shipped")
NO_THREAT_MODEL = "No threat model was provided for this run: treat every folder as shipped."


@dataclass(frozen=True)
class Label:
    """An API the reasoning model labelled for one CWE."""

    language: str
    cwe: str
    owner: str
    method: str
    arguments: int
    label: str  # source, sink or sanitizer
    sink_args: tuple[int | str, ...]  # sinks: argument positions from 0, or "this"
    reason: str
    calls: int = 0
    example: str = ""

    @property
    def signature(self) -> str:
        return f"{self.owner}.{self.method}/{self.arguments}"


@dataclass
class SpecificationStats:
    requests: int = 0
    reused_requests: int = 0
    failed_requests: int = 0
    invalid_answers: int = 0
    split_requests: int = 0
    unlabelled_apis: int = 0  # APIs without a valid answer after all attempts
    ignored_entries: int = 0  # entries of an answer with an unknown id, label or argument
    prompt_tokens: int = 0
    output_tokens: int = 0
    duration_seconds: float = 0.0
    labels: dict[str, int] = field(default_factory=lambda: dict.fromkeys(LABELS, 0))
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        data = asdict(self)
        data["duration_seconds"] = round(self.duration_seconds, 1)
        return data


@dataclass(frozen=True)
class TaintPrompt:
    context: str
    question: str
    labels: dict[str, str]
    answer: str


def load_prompt() -> TaintPrompt:
    from importlib import resources

    try:
        text = resources.files("scheduler.taint").joinpath("prompts", "taint_specification.md").read_text(
            encoding="utf-8")
    except FileNotFoundError as exc:
        raise PromptError("prompt taint_specification.md is missing") from exc
    parts = sections(text)
    missing = [title for title in ("Context", "Question", "Labels", "Answer") if title not in parts]
    if missing:
        raise PromptError(f"prompt taint_specification.md has no section {', '.join(missing)}")
    labels = {label: " ".join(body.split()) for label, body in sections(parts["Labels"], 3).items()}
    if set(labels) != set(LABELS):
        raise PromptError(f"prompt taint_specification.md must have the labels {', '.join(LABELS)} under ## Labels")
    return TaintPrompt(parts["Context"], parts["Question"], labels, parts["Answer"])


def answer_schema(size: int) -> dict:
    return {
        "type": "object",
        "properties": {"relevant": {"type": "array", "items": {
            "type": "object",
            "properties": {
                "id": {"type": "integer", "minimum": 1, "maximum": size},
                "label": {"type": "string", "enum": list(LABELS)},
                "sink_args": {"type": "array", "items": {"anyOf": [{"type": "integer", "minimum": 0},
                                                                    {"type": "string", "enum": ["this"]}]}},
                "reason": {"type": "string"},
            },
            "required": ["id", "label", "sink_args", "reason"],
        }}},
        "required": ["relevant"],
    }


def not_shipped(threat_model: str | None, limit: int) -> tuple[str, str]:
    """What the model is told about the parts that are not shipped, and where it comes from: the section
    "Not shipped" of the threat model ("section"), the whole threat model shortened to `limit` if it has no such
    section, e.g. one the project wrote itself ("whole"), or that there is none ("none")."""
    if not threat_model:
        return NO_THREAT_MODEL, "none"
    part = sections(threat_model).get(NOT_SHIPPED_HEADING, "").strip()
    if part:
        return f"Not shipped, according to the threat model of the project:\n{part}", "section"
    shown = threat_model if len(threat_model) <= limit else threat_model[:limit].rstrip() + " …"
    return f'The threat model of the project (it has no section "{NOT_SHIPPED_HEADING}"):\n{shown}', "whole"


def system_message(prompt: TaintPrompt, language: str, not_shipped_text: str = NO_THREAT_MODEL) -> str:
    labels = "\n".join(f"- {label}: {text}" for label, text in prompt.labels.items())
    return render(prompt.context, LANGUAGE=language, LABELS=labels, ANSWER=" ".join(prompt.answer.split()),
                  NOT_SHIPPED=not_shipped_text)


def called_in(api: Api) -> str:
    """The first FOLDERS_SHOWN folders of an API's calls, and how many more there are."""
    shown = "; ".join(api.folders[:FOLDERS_SHOWN])
    rest = len(api.folders) - FOLDERS_SHOWN
    return f"{shown} (+{rest} more)" if rest > 0 else shown


def user_message(prompt: TaintPrompt, cwe: CweSpec, language: str, batch: list[Api]) -> str:
    examples = cwe.examples.get(language, {})
    lines = [f"- {label}: {examples[label]}" for label in EXAMPLE_LABELS if examples.get(label)]
    table = io.StringIO()
    writer = csv.writer(table, lineterminator="\n")
    for number, api in enumerate(batch, start=1):
        writer.writerow([number, api.owner, api.method, api.arguments, called_in(api)])
    return render(prompt.question, LANGUAGE=language, CWE_ID=cwe.id.removeprefix("CWE-"), CWE_TITLE=cwe.name,
                  CWE_DESCRIPTION=cwe.description,
                  EXAMPLES="\n".join(lines) or "(no examples for this language)", APIS=table.getvalue().rstrip())


class Specifier:
    """The requests of one language and CWE."""

    def __init__(self, client: OllamaClient, config: ReasoningConfig, prompt: TaintPrompt, cwe: CweSpec,
                 language: str, stats: SpecificationStats, log: Callable[[Exchange], None],
                 not_shipped_text: str = NO_THREAT_MODEL):
        self.client, self.config, self.prompt, self.cwe, self.language = client, config, prompt, cwe, language
        self.stats, self.log = stats, log
        self.system = system_message(prompt, language, not_shipped_text)
        self.labels: list[Label] = []

    def pack(self, apis: list[Api], per_request: int) -> list[list[Api]]:
        """Consecutive APIs in batches of `per_request` that fit the context window."""
        budget = self.config.input_chars() - len(self.system) - len(user_message(self.prompt, self.cwe,
                                                                                  self.language, []))
        batches: list[list[Api]] = []
        current: list[Api] = []
        size = 0
        for api in apis:
            length = len(api.owner) + len(api.method) + len(called_in(api)) + 16
            if current and (len(current) >= per_request or size + length > budget):
                batches.append(current)
                current, size = [], 0
            current.append(api)
            size += length
        if current:
            batches.append(current)
        return batches

    def label(self, batch: list[Api], attempt: int = 0) -> None:
        answer = self._ask(batch, attempt)
        if answer is not None:
            self._take(batch, answer)
            return
        if len(batch) > 1:  # a smaller request gives a shorter answer: split and ask again
            self.stats.split_requests += 1
            half = len(batch) // 2
            self.label(batch[:half], attempt)
            self.label(batch[half:], attempt)
        elif attempt < self.config.retries:
            self.label(batch, attempt + 1)
        else:
            self.stats.unlabelled_apis += 1

    def _ask(self, batch: list[Api], attempt: int) -> list | None:
        user = user_message(self.prompt, self.cwe, self.language, batch)
        exchange = ask(self.client, self.config, self.system, user, answer_schema(len(batch)), attempt)
        self.log(exchange)
        record_exchange(self.stats, exchange)
        answer = answer_json(exchange) if exchange.response is not None else None
        relevant = answer.get("relevant") if isinstance(answer, dict) else None
        if not isinstance(relevant, list):
            if exchange.response is not None:
                self.stats.invalid_answers += 1
            return None
        return relevant

    def _take(self, batch: list[Api], relevant: list) -> None:
        seen: set[int] = set()
        for entry in relevant:
            if not isinstance(entry, dict):
                self.stats.ignored_entries += 1
                continue
            number, label = entry.get("id"), entry.get("label")
            if not isinstance(number, int) or not 1 <= number <= len(batch) or number in seen or label not in LABELS:
                self.stats.ignored_entries += 1
                continue
            api = batch[number - 1]
            arguments = _sink_args(entry.get("sink_args"), api.arguments) if label == "sink" else ()
            if arguments is None:
                self.stats.ignored_entries += 1
                continue
            seen.add(number)
            self.stats.labels[label] += 1
            self.labels.append(Label(self.language, self.cwe.id, api.owner, api.method, api.arguments, label,
                                     arguments, (clean_text(entry.get("reason")) or "")[:REASON_CHARS],
                                     api.calls, api.example))


def _sink_args(value: object, count: int) -> tuple[int | str, ...] | None:
    """The sink arguments of an answer; None if one does not exist. [] means: any argument."""
    if not isinstance(value, list):
        return ()
    result: list[int | str] = []
    for item in value:
        if item == "this" or (isinstance(item, int) and not isinstance(item, bool) and 0 <= item < max(count, 1)):
            if item not in result:
                result.append(item)
        else:
            return None
    return tuple(result)


def specify(client: OllamaClient, config: ReasoningConfig, taint: TaintConfig, cwes: dict[str, CweSpec],
            apis: dict[str, list[Api]], log: Callable[[Exchange], None],
            out: Callable[[str], None] = print, not_shipped_text: str = NO_THREAT_MODEL
            ) -> tuple[list[Label], SpecificationStats]:
    """Label the APIs of every language for every CWE that applies to it; `not_shipped_text` from not_shipped()."""
    prompt = load_prompt()
    stats = SpecificationStats()
    labels: list[Label] = []
    for language, candidates in apis.items():
        for cwe_id in taint.all_cwes:
            cwe = cwes[cwe_id]
            if language not in cwe.languages or not candidates:
                continue
            specifier = Specifier(client, config, prompt, cwe, language, stats, log, not_shipped_text)
            batches = specifier.pack(candidates, taint.apis_per_request)
            out(f"  {'':<22}   taint specification: {language}, {cwe_id}: {len(candidates)} APIs, "
                f"{len(batches)} requests")
            for batch in batches:
                specifier.label(batch)
            labels += specifier.labels
    return labels, stats
