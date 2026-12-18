"""Step 6: the decisions of the reasoning model (/api/chat with a JSON schema)."""

import json

import pytest
from evaluation_data import FakeClient, FakeOllama, items_in

from scheduler.evaluation.config import ReasoningConfig
from scheduler.evaluation.decide import DecisionStats, answer_schema, decide_area, system_message, validate
from scheduler.evaluation.items import AreaItems
from scheduler.evaluation.ollama import OllamaClient, OllamaUnavailable, clean_text, parse_json
from scheduler.evaluation.prompts import decision_prompt

LABELS = ("REAL", "FALSE_POSITIVE", "NOISE")


def static_items(count):
    return [{"id": f"S-{index:04d}", "kind": "static",
             "data": {"kind": "static finding", "rule": "r", "file": f"src/f{index}.py", "line": 1, "scope": "main",
                      "message": "m" * 200, "code": f"line{index}()"}}
            for index in range(1, count + 1)]


def area_with(items, duplicates=None):
    return AreaItems("security", items=items, duplicates=duplicates or {}, context={"static_tools": ["opengrep"]},
                     threat_model="Only src/ is shipped.")


def decide(fake, items, *, duplicates=None, skip=(), client=None, **config):
    decisions, stats = {}, DecisionStats()
    decide_area(client or FakeClient(fake), ReasoningConfig(**config), area_with(items, duplicates),
                language="German", decisions=decisions, stats=stats, skip=skip, out=lambda text: None)
    return decisions, stats


def asked(fake):
    """The ids of every decision request, in order, with its seed."""
    return [([item["id"] for item in items_in(body["messages"][1]["content"])], body["options"]["seed"])
            for endpoint, body in fake.requests if endpoint == "/api/chat"]


def test_the_system_message_has_rules_labels_and_the_answer_format():
    prompt = decision_prompt("security_decision")
    system = system_message(prompt, area_with([]), "German")
    assert "{{" not in system
    for expected in ("Only src/ is shipped.", '"static_tools": ["opengrep"]', "- REAL: ", "- FALSE_POSITIVE: ",
                     "- NOISE: ", "`review_hint`", "Write all texts in German."):
        assert expected in system, expected
    assert "## " not in system and "draft by Claude" not in system  # only the sections, not the introduction


def test_the_explanation_comes_before_the_label():
    schema = answer_schema(LABELS)
    item = schema["properties"]["decisions"]["items"]
    # Ollama wrote the fields alphabetically (18.12.2026), so `explanation` must sort before `label`.
    assert list(item["properties"]) == ["explanation", "id", "label", "title", "recommendation", "review_hint"]
    assert list(item["properties"]).index("explanation") < list(item["properties"]).index("label")
    assert "reason" not in item["properties"]
    assert item["required"] == list(item["properties"]) and item["properties"]["label"]["enum"] == list(LABELS)


def test_decisions_with_texts_review_duplicates_and_skipped_items():
    fake = FakeOllama()
    fake.labels = {"S-0002": "FALSE_POSITIVE"}
    fake.review = ("src/f2.py",)
    decisions, stats = decide(fake, static_items(3), duplicates={"S-0004": "S-0001"}, skip={"S-0003"}, seed=7)
    assert decisions["S-0001"] == {"label": "REAL", "title": "Title of S-0001", "reason": "Reason for S-0001.",
                                   "recommendation": "Fix S-0001.", "review_hint": None, "review": False,
                                   "decided_by": "model"}
    assert decisions["S-0002"] == decisions["S-0002"] | {"label": "FALSE_POSITIVE", "recommendation": None,
                                                         "review_hint": "Check S-0002.", "review": True}
    assert decisions["S-0004"] == {"label": "DUPLICATE", "duplicate_of": "S-0001", "decided_by": "tool"}
    assert "S-0003" not in decisions  # decided before, by the pre-filter
    assert asked(fake) == [(["S-0001"], 7), (["S-0002"], 7)]  # one finding per request by default
    assert (stats.items, stats.decided, stats.review, stats.requests) == (2, 2, 1, 2) and stats.complete
    assert stats.labels == {"REAL": 1, "FALSE_POSITIVE": 1, "DUPLICATE": 1}
    body = fake.requests[0][1]
    assert body["think"] is True and "line1()" in body["messages"][1]["content"]


def test_several_findings_per_request_if_they_fit_the_context_window():
    fake = FakeOllama()
    decide(fake, static_items(5), findings_per_request=2)
    assert [len(ids) for ids, _ in asked(fake)] == [2, 2, 1]
    fake = FakeOllama()
    items = static_items(4)
    for item in items:
        item["data"]["code"] = "x" * 6000
    decide(fake, items, findings_per_request=4, num_ctx=12288, num_predict=6144)  # 15,360 characters for the request
    assert [len(ids) for ids, _ in asked(fake)] == [1, 1, 1, 1]


def test_an_item_missing_in_the_answer_is_asked_alone_with_another_seed_then_gets_the_default():
    fake = FakeOllama()
    fake.drop_ids = {"S-0002"}
    decisions, stats = decide(fake, static_items(3), findings_per_request=3, retries=1)
    assert asked(fake) == [(["S-0001", "S-0002", "S-0003"], 42), (["S-0002"], 43)]
    assert decisions["S-0001"]["decided_by"] == decisions["S-0003"]["decided_by"] == "model"
    missing = decisions["S-0002"]
    assert missing == missing | {"label": "REAL", "decided_by": "default", "review": True, "title": None,
                                 "reason": None}
    assert missing["error"] == "no valid answer after 2 attempts: the answer has no valid label and reason"
    assert (stats.defaulted, stats.review, stats.decided, stats.invalid_answers) == (1, 1, 3, 2)
    assert not stats.complete


def test_an_answer_that_is_cut_off_is_split():
    fake = FakeOllama()
    original = fake._chat

    def chat(body):
        if len(items_in(body["messages"][1]["content"])) > 2:
            return {"message": {"content": '{"decisions": [{"id": "S-0'}, "done_reason": "length"}
        return original(body)

    fake._chat = chat
    decisions, stats = decide(fake, static_items(4), findings_per_request=4)
    assert [len(ids) for ids, _ in asked(fake)] == [4, 2, 2]
    assert (stats.split_requests, stats.invalid_answers) == (1, 1) and stats.complete and len(decisions) == 4


def test_a_decision_without_a_recommendation_counts_but_is_incomplete():
    fake = FakeOllama()
    fake.changes = {"S-0001": {"recommendation": ""}}
    decisions, stats = decide(fake, static_items(1), retries=2)
    assert [seed for _, seed in asked(fake)] == [42, 43, 44]
    assert decisions["S-0001"] == decisions["S-0001"] | {"label": "REAL", "decided_by": "model", "review": False,
                                                         "reason": "Reason for S-0001.", "recommendation": None}
    assert (stats.texts_missing, stats.defaulted) == (1, 0) and not stats.complete


def test_a_wrong_id_in_the_answer_to_a_single_finding_does_not_matter():
    fake = FakeOllama()
    fake.changes = {"S-0001": {"id": "S-1"}}
    decisions, stats = decide(fake, static_items(1))
    assert decisions["S-0001"]["label"] == "REAL" and stats.requests == 1


def test_validate():
    entry = {"id": "S-1", "explanation": " R ", "label": "noise", "title": "T", "recommendation": "Fix", "review_hint": "-"}
    assert validate(entry, LABELS) == {"label": "NOISE", "title": "T", "reason": "R", "recommendation": None,
                                       "review_hint": None, "review": False, "decided_by": "model"}
    assert validate(entry | {"label": "REAL"}, LABELS)["recommendation"] == "Fix"
    assert validate(entry | {"label": "MAYBE"}, LABELS) is None
    assert validate(entry | {"explanation": "null"}, LABELS) is None
    assert validate({k: v for k, v in entry.items() if k != "explanation"} | {"reason": "R"}, LABELS) is None  # the old name
    assert clean_text(" n/a ") is None and clean_text(3) is None and clean_text(" a ") == "a"
    assert parse_json('Here: {"a": 1} done') == {"a": 1} and parse_json("[1]") is None and parse_json("{") is None


def test_what_was_decided_is_kept_when_ollama_stops_answering():
    fake = FakeOllama()
    fake.stop_after = 2
    decisions, stats = {}, DecisionStats()
    with pytest.raises(OllamaUnavailable):
        decide_area(FakeClient(fake), ReasoningConfig(retries=0), area_with(static_items(9)), language="English",
                    decisions=decisions, stats=stats, out=lambda text: None)
    assert {item_id for item_id, decision in decisions.items() if decision["decided_by"] == "model"} == {
        "S-0001", "S-0002"}
    assert stats.decided < stats.items


def test_the_reasoning_models_own_settings_are_sent():
    fake = FakeOllama()
    timeouts = []

    def post(endpoint, body, timeout):
        timeouts.append(timeout)
        return fake.post(endpoint, body, timeout)

    client = OllamaClient("http://x", post=post, pause=0.0)
    decide(fake, static_items(1), client=client, timeout_seconds=70, keep_alive="1m", think="medium", min_p=0.1)
    body = fake.requests[0][1]
    assert timeouts == [70] and body["keep_alive"] == "1m" and body["think"] == "medium"
    assert body["options"]["min_p"] == 0.1 and body["options"]["num_ctx"] == 16384
    assert json.loads(json.dumps(body["format"]))["required"] == ["decisions"]
