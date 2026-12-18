"""Step 6, decisions: the reasoning model decides every item and gives its reasons.

For each finding (security), group of findings (code quality) or test result
(test quality), the model answers with one of the prompt's labels, the reason
for it, a title, a recommendation (for labels that call for action) and a hint
for a human if something should be checked. The report takes these texts over
(report.py); no second model call writes them.

One request (/api/chat with a JSON schema) holds `findings_per_request` items of
the same prompt, fewer if they do not fit the context window:
- system message: the prompt's `## Context` (with the facts of the run and, for
  security, the threat model), its labels with their descriptions, and its
  `## Answer` (what to write into the fields of the answer);
- user message: the prompt's `## Question` once per item.
In the answer, the explanation comes before the label: the model justifies before
it decides. The model's field `explanation` is the `reason` of decisions.json (In the
runs of 18.12.2026 Ollama's structured output wrote the fields in alphabetical order,
whatever the order in the schema; so the name decides: `explanation` comes before
`label`, `reason` came after it).

An answer that is not valid (no JSON, an item missing, no valid label or no
reason) is split in half and asked again; a single item is asked again with
another seed, `retries` times. Then the item gets the prompt's default label
(REAL, PROJECT, CRITICAL, TEST_GAP) and is flagged for review. A decision that
only lacks its title or recommendation after the last attempt counts, without
them. Flagged for review are also the decisions with a `review_hint`.

Findings the pre-filter dropped (prefilter.py) are not asked; duplicates get the
label DUPLICATE from the tool.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Collection
from dataclasses import dataclass, field

from scheduler.evaluation.config import ReasoningConfig
from scheduler.evaluation.items import AreaItems
from scheduler.evaluation.ollama import Exchange, OllamaClient, answer_json, clean_text
from scheduler.evaluation.prompts import LabelPrompt, decision_prompt, render
from scheduler.evaluation.threat import NO_THREAT_MODEL

PROMPTS = {
    "static": "security_decision",
    "dependency": "security_decision",
    "lint_group": "quality_decision",
    "static_group": "quality_decision",
    "test_failure": "test_failure_decision",
    "weak_file": "test_file_decision",
    "mutant": "test_mutant_decision",
}
# Labels that call for action: their decisions need a recommendation.
ACTION_LABELS = ("REAL", "PROJECT", "CRITICAL", "TEST_GAP")
TEXT_FIELDS = ("title", "reason", "recommendation", "review_hint")
# Fields whose name in the model's answer differs from the one in decisions.json.
ANSWER_NAMES = {"reason": "explanation"}
PROGRESS_STEPS = 10


@dataclass
class DecisionStats:
    items: int = 0  # items asked (without duplicates and the findings the pre-filter dropped)
    decided: int = 0
    requests: int = 0
    reused_requests: int = 0  # of these, answered by the log of an earlier evaluation (--resume)
    failed_requests: int = 0
    invalid_answers: int = 0
    split_requests: int = 0
    duration_seconds: float = 0.0
    prompt_tokens: int = 0
    output_tokens: int = 0
    defaulted: int = 0  # no valid answer: the default label
    texts_missing: int = 0  # a valid label and reason, but no title or recommendation
    review: int = 0  # flagged for review: defaulted, or with a review hint
    labels: Counter = field(default_factory=Counter)
    notes: list[str] = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return self.decided == self.items and not self.defaulted and not self.texts_missing

    def to_json(self) -> dict:
        return {"items": self.items, "decided": self.decided, "requests": self.requests,
                "reused_requests": self.reused_requests, "failed_requests": self.failed_requests,
                "invalid_answers": self.invalid_answers, "split_requests": self.split_requests,
                "duration_seconds": round(self.duration_seconds, 1), "prompt_tokens": self.prompt_tokens,
                "output_tokens": self.output_tokens, "defaulted": self.defaulted,
                "texts_missing": self.texts_missing, "review": self.review, "labels": dict(self.labels),
                "notes": self.notes}


def system_message(prompt: LabelPrompt, area: AreaItems, language: str) -> str:
    values = {"RUN_CONTEXT": json.dumps(area.context, ensure_ascii=False),
              "THREAT_MODEL": area.threat_model or NO_THREAT_MODEL, "REPORT_LANGUAGE": language}
    labels = "\n".join(f"- {label}: {text}" for label, text in prompt.labels.items())
    return "\n\n".join((render(prompt.context, **values), f"Labels:\n{labels}", render(prompt.answer, **values)))


def question_for(prompt: LabelPrompt, item: dict) -> str:
    return render(prompt.question, ITEM=json.dumps({"id": item["id"], **item["data"]}, ensure_ascii=False))


def answer_schema(labels: Collection[str]) -> dict:
    """The answer: per item the explanation first, then the label (Ollama wrote them alphabetically)."""
    text = {"type": "string"}
    properties = {"explanation": text, "id": text, "label": {"type": "string", "enum": list(labels)}, "title": text,
                  "recommendation": text, "review_hint": text}
    return {"type": "object",
            "properties": {"decisions": {"type": "array", "items": {"type": "object", "properties": properties,
                                                                    "required": list(properties)}}},
            "required": ["decisions"]}


def decide_area(client: OllamaClient, config: ReasoningConfig, area: AreaItems, *, language: str,
                decisions: dict[str, dict], stats: DecisionStats, skip: Collection[str] = (),
                log: Callable[[Exchange], None] = lambda exchange: None,
                out: Callable[[str], None] = print) -> None:
    """Fills `decisions` (by id) and `stats`, also as far as it got when Ollama stops answering.

    `skip`: ids that are already decided (dropped by the pre-filter)."""
    for duplicate, canonical in area.duplicates.items():
        decisions[duplicate] = {"label": "DUPLICATE", "duplicate_of": canonical, "decided_by": "tool"}
        stats.labels["DUPLICATE"] += 1
    items = [item for item in area.items if item["id"] not in skip]
    stats.items = len(items)
    next_report = 1
    for name in dict.fromkeys(PROMPTS[item["kind"]] for item in items):
        prompt = decision_prompt(name)
        decider = _Decider(client, config, prompt, system_message(prompt, area, language), decisions, stats, log)
        for batch in decider.pack([item for item in items if PROMPTS[item["kind"]] == name]):
            decider.decide(batch)
            if stats.decided * PROGRESS_STEPS >= next_report * stats.items and stats.decided < stats.items:
                out(f"    {area.area.replace('_', ' ')}: {stats.decided} of {stats.items} decided "
                    f"({stats.requests} requests)")
                next_report = stats.decided * PROGRESS_STEPS // stats.items + 1


class _Decider:
    """The requests of one prompt."""

    def __init__(self, client: OllamaClient, config: ReasoningConfig, prompt: LabelPrompt, system: str,
                 decisions: dict[str, dict], stats: DecisionStats, log: Callable[[Exchange], None]):
        self.client, self.config, self.prompt, self.system = client, config, prompt, system
        self.decisions, self.stats, self.log = decisions, stats, log
        self.schema = answer_schema(prompt.labels)
        self.incomplete: dict[str, dict] = {}  # decisions without a title or recommendation, until the last attempt
        self.error = "no valid answer"

    def pack(self, items: list[dict]) -> list[list[dict]]:
        """Consecutive items in batches that fit the context window (at least one item per batch)."""
        budget = self.config.input_chars() - len(self.system)
        batches: list[list[dict]] = []
        current: list[dict] = []
        size = 0
        for item in items:
            length = len(question_for(self.prompt, item)) + 2
            if length > budget and not self.stats.notes:
                self.stats.notes.append("at least one decision request is longer than the context window allows "
                                        "(estimated with chars_per_token); sent anyway")
            if current and (len(current) >= self.config.findings_per_request or size + length > budget):
                batches.append(current)
                current, size = [], 0
            current.append(item)
            size += length
        if current:
            batches.append(current)
        return batches

    def decide(self, batch: list[dict], attempt: int = 0) -> None:
        answer = self._ask(batch, attempt)
        missing = self._take(batch, answer)
        if not missing:
            return
        if answer is not None:  # valid JSON, but decisions missing or incomplete
            self.stats.invalid_answers += 1
        if len(missing) > 1:  # a smaller request gives a shorter answer: split and ask again
            self.stats.split_requests += 1
            half = len(missing) // 2
            self.decide(missing[:half], attempt)
            self.decide(missing[half:], attempt)
        elif attempt < self.config.retries:
            self.decide(missing, attempt + 1)
        else:
            self._give_up(missing[0]["id"])

    def _take(self, batch: list[dict], answer: dict | None) -> list[dict]:
        """Store the complete decisions of an answer; returns the items without one."""
        written = [entry for entry in (answer or {}).get("decisions") or [] if isinstance(entry, dict)]
        ids = {item["id"] for item in batch}
        if len(batch) == 1 and len(written) == 1:  # one question, one answer: they belong together
            written = [written[0] | {"id": batch[0]["id"]}]
        done: set[str] = set()
        for entry in written:
            item_id = entry.get("id")
            if item_id not in ids or item_id in done:
                continue
            decision = validate(entry, self.prompt.labels)
            if decision is None:
                continue
            if decision["title"] is None or (decision["label"] in ACTION_LABELS
                                             and decision["recommendation"] is None):
                self.incomplete[item_id] = decision
                continue
            done.add(item_id)
            self._store(item_id, decision)
        if answer is not None and len(done) < len(batch):
            self.error = "the answer has no valid label and reason"
        return [item for item in batch if item["id"] not in done]

    def _give_up(self, item_id: str) -> None:
        decision = self.incomplete.get(item_id)
        if decision is not None:  # the decision itself is valid
            self.stats.texts_missing += 1
            self._store(item_id, decision)
            return
        self.stats.defaulted += 1
        self._store(item_id, {"label": self.prompt.default, **{name: None for name in TEXT_FIELDS}, "review": True,
                              "decided_by": "default",
                              "error": f"no valid answer after {self.config.retries + 1} attempts: {self.error}"})

    def _store(self, item_id: str, decision: dict) -> None:
        self.decisions[item_id] = decision
        self.stats.decided += 1
        self.stats.labels[decision["label"]] += 1
        self.stats.review += decision["review"]

    def _ask(self, batch: list[dict], attempt: int) -> dict | None:
        user = "\n\n".join(question_for(self.prompt, item) for item in batch)
        exchange = ask(self.client, self.config, self.system, user, self.schema, attempt)
        self.log(exchange)
        record_exchange(self.stats, exchange)
        if exchange.response is None:
            self.error = exchange.error or "no answer"
            return None
        answer = answer_json(exchange)
        if answer is None:  # no JSON, e.g. cut off at num_predict
            self.stats.invalid_answers += 1
            self.error = "the answer is no valid JSON"
        return answer


def validate(entry: dict, labels: Collection[str]) -> dict | None:
    """The decision for decisions.json, or None without a valid label and reason."""
    label = str(entry.get("label") or "").strip().upper()
    texts = {name: clean_text(entry.get(ANSWER_NAMES.get(name, name))) for name in TEXT_FIELDS}
    if label not in labels or texts["reason"] is None:
        return None
    if label not in ACTION_LABELS:
        texts["recommendation"] = None
    return {"label": label, **texts, "review": texts["review_hint"] is not None, "decided_by": "model"}


# --- requests to the reasoning model, also for the summaries (report.py) ---


def ask(client: OllamaClient, config: ReasoningConfig, system: str, user: str, schema: dict,
        attempt: int) -> Exchange:
    """One request with the settings of [llm.reasoning]; a repeated one (attempt > 0) with another seed."""
    options = config.options()
    if attempt:  # the same seed gives the same answer again
        options["seed"] = config.seed + attempt
    return client.chat(config.model, system, user, schema, options=options, think=config.think,
                       retries=config.retries, timeout=config.timeout_seconds, keep_alive=config.keep_alive)


def record_exchange(stats, exchange: Exchange) -> None:
    """Count a request in the statistics (DecisionStats or report.SummaryStats)."""
    stats.requests += 1
    stats.reused_requests += exchange.reused
    stats.duration_seconds += exchange.duration_seconds
    if exchange.response is None:
        stats.failed_requests += 1
        return
    stats.prompt_tokens += int(exchange.response.get("prompt_eval_count") or 0)
    stats.output_tokens += int(exchange.response.get("eval_count") or 0)
