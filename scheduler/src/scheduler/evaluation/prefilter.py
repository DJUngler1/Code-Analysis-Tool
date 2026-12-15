"""Step 6, pre-filter: the decision model drops security findings that are noise according to the threat model.

Optional ([llm.prefilter] enabled). It answers one question per finding: can
this finding matter for the project, judged by the threat model alone? Whether
the finding is right, and whether it can be exploited, is decided afterwards by
the reasoning model (decide.py). The model therefore gets the finding without
its code. Only the security area has a threat model, so only its findings are
filtered; without a threat model the pre-filter is skipped.

A finding is dropped only if the model is sure: the probability of NOISE is at
least [llm.prefilter] min_probability. Every other finding stays, also one
without a valid answer. A dropped finding keeps its record in decisions.json
(label NOISE, decided_by "prefilter") and is listed in the audit. Each record
has the verdict of the pre-filter (`prefilter`), also if the finding stays.

One request to /v1/systemone holds a batch of findings: the prompt's context is
the shared input (`state`), each finding is one `choice` question with the
prompt's labels as options. Ollama scores every question with its own copy of
the shared input, so the memory a request needs grows with the number of
questions. A batch therefore ends at `max_questions` or when the text the model
reads (shared input once per question, plus the questions) would exceed
`max_input_kib`. A failed request with several questions is split in half and
sent again; a single question is retried `retries` times.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass

from scheduler.evaluation.config import MAX_REQUEST_KIB, PrefilterConfig
from scheduler.evaluation.items import AreaItems
from scheduler.evaluation.ollama import Exchange, OllamaClient
from scheduler.evaluation.prompts import LabelPrompt, prefilter_prompt, render

PROMPT = "security_prefilter"
AREA = "security"
NOISE = "NOISE"
DECIDED_BY = "prefilter"  # decided_by of a dropped finding
HIDDEN_FIELDS = ("code",)  # the pre-filter judges the relevance, not the code
BODY_LIMIT = (MAX_REQUEST_KIB - 4) * 1024  # the endpoint's limit, with room for the JSON around the text
PROGRESS_STEPS = 10


@dataclass
class PrefilterStats:
    items: int = 0
    dropped: int = 0
    unanswered: int = 0  # no valid answer: the finding stays
    requests: int = 0
    reused_requests: int = 0  # of these, answered by the log of an earlier evaluation (--resume)
    failed_requests: int = 0
    split_requests: int = 0
    duration_seconds: float = 0.0
    input_tokens: int = 0

    def to_json(self) -> dict:
        return {"items": self.items, "dropped": self.dropped, "unanswered": self.unanswered,
                "requests": self.requests, "reused_requests": self.reused_requests,
                "failed_requests": self.failed_requests, "split_requests": self.split_requests,
                "duration_seconds": round(self.duration_seconds, 1), "input_tokens": self.input_tokens}


@dataclass
class Batch:
    state: str
    questions: dict[str, dict]


def question_for(prompt: LabelPrompt, item: dict) -> dict:
    shown = {"id": item["id"], **{key: value for key, value in item["data"].items() if key not in HIDDEN_FIELDS}}
    return {"type": "choice", "instructions": render(prompt.question, ITEM=json.dumps(shown, ensure_ascii=False)),
            "criteria": prompt.labels}


def pack(items: list[dict], prompt: LabelPrompt, state: str, config: PrefilterConfig) -> list[Batch]:
    """Consecutive items in batches within the limits (at least one item per batch)."""
    state_bytes = len(state.encode())
    limit = config.max_input_kib * 1024
    batches: list[Batch] = []
    current: dict[str, dict] = {}
    read = body = 0
    for item in items:
        question = question_for(prompt, item)
        size = len(json.dumps(question, ensure_ascii=False).encode())
        if current and (len(current) >= config.max_questions or read + state_bytes + size > limit
                        or body + size + state_bytes > BODY_LIMIT):
            batches.append(Batch(state, current))
            current, read, body = {}, 0, 0
        current[item["id"]] = question
        read += state_bytes + size
        body += size
    if current:
        batches.append(Batch(state, current))
    return batches


def prefilter_area(client: OllamaClient, config: PrefilterConfig, area: AreaItems, *, stats: PrefilterStats,
                   log: Callable[[Exchange], None] = lambda exchange: None,
                   out: Callable[[str], None] = print) -> dict[str, dict]:
    """The verdict per finding: label, probabilities, confidence (or the error) and whether it is dropped."""
    prompt = prefilter_prompt(PROMPT)
    state = render(prompt.context, RUN_CONTEXT=json.dumps(area.context, ensure_ascii=False),
                   THREAT_MODEL=area.threat_model)
    stats.items = len(area.items)
    verdicts: dict[str, dict] = {}
    done = 0
    next_report = 1
    for batch in pack(area.items, prompt, state, config):
        _ask(client, config, prompt, batch, verdicts, stats, log)
        done += len(batch.questions)
        if done * PROGRESS_STEPS >= next_report * stats.items and done < stats.items:
            out(f"    {area.area}: {done} of {stats.items} checked, {stats.dropped} dropped "
                f"({stats.requests} requests)")
            next_report = done * PROGRESS_STEPS // stats.items + 1
    return verdicts


def dropped_decision(verdict: dict) -> dict:
    """The record of a dropped finding in decisions.json."""
    return {"label": NOISE, "review": False, "decided_by": DECIDED_BY, "prefilter": verdict}


def _ask(client: OllamaClient, config: PrefilterConfig, prompt: LabelPrompt, batch: Batch, verdicts: dict[str, dict],
         stats: PrefilterStats, log: Callable[[Exchange], None]) -> None:
    ids = list(batch.questions)
    single = len(ids) == 1
    # A request with several items is split instead of repeated; a single item is repeated `retries` times.
    exchange = client.decide(config.model, batch.state, batch.questions, retries=config.retries if single else 0,
                             timeout=config.timeout_seconds, keep_alive=config.keep_alive)
    stats.requests += 1
    stats.reused_requests += exchange.reused
    stats.duration_seconds += exchange.duration_seconds
    log(exchange)

    def ask_again(chosen: list[str]) -> None:
        _ask(client, config, prompt, Batch(batch.state, {item_id: batch.questions[item_id] for item_id in chosen}),
             verdicts, stats, log)

    if exchange.response is None:
        stats.failed_requests += 1
        if single:
            _keep(ids[0], verdicts, stats, exchange.error or "no answer")
        else:  # a smaller request needs less memory: split and try again
            stats.split_requests += 1
            ask_again(ids[: len(ids) // 2])
            ask_again(ids[len(ids) // 2:])
        return
    stats.input_tokens += int((exchange.response.get("usage") or {}).get("input_tokens") or 0)
    answers = exchange.response.get("answers") or {}
    missing = []
    for item_id in ids:
        answer = answers.get(item_id) or {}
        if answer.get("choice") not in prompt.labels:
            missing.append(item_id)
            continue
        probabilities = {name: round(float(value), 4) for name, value in (answer.get("probabilities") or {}).items()}
        dropped = probabilities.get(NOISE, 0.0) >= config.min_probability
        verdicts[item_id] = {"label": answer["choice"], "probabilities": probabilities,
                             "confidence": round(float(answer.get("confidence") or 0.0), 4), "dropped": dropped}
        stats.dropped += dropped
    for item_id in missing:  # asked again one by one
        if single:
            _keep(item_id, verdicts, stats, "the answer has no valid label")
        else:
            ask_again([item_id])


def _keep(item_id: str, verdicts: dict[str, dict], stats: PrefilterStats, error: str) -> None:
    verdicts[item_id] = {"error": error, "dropped": False}
    stats.unanswered += 1
