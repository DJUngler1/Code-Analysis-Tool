"""Step 6: the pre-filter (decision model, /v1/systemone) and the Ollama client."""

import json

import pytest
from evaluation_data import FakeClient, FakeOllama

from scheduler.evaluation.config import PrefilterConfig
from scheduler.evaluation.items import AreaItems
from scheduler.evaluation.ollama import OllamaClient, OllamaError, OllamaUnavailable, model_key
from scheduler.evaluation.prefilter import PrefilterStats, pack, prefilter_area, question_for
from scheduler.evaluation.prompts import prefilter_prompt


def static_items(count):
    return [{"id": f"S-{index:04d}", "kind": "static",
             "data": {"kind": "static finding", "rule": "r", "file": f"src/f{index}.py", "line": 1, "scope": "main",
                      "message": "m" * 200, "code": "secret_code()"}}
            for index in range(1, count + 1)]


def area_with(items):
    return AreaItems("security", items=items, context={"static_tools": ["opengrep"]},
                     threat_model="Only src/ is shipped.")


def run_prefilter(client, config, items):
    stats = PrefilterStats()
    return prefilter_area(client, config, area_with(items), stats=stats, out=lambda text: None), stats


def test_pack_respects_question_and_size_limits():
    prompt = prefilter_prompt("security_prefilter")
    state = "s" * 1000
    items = static_items(30)
    config = PrefilterConfig(max_questions=8, max_input_kib=6)
    batches = pack(items, prompt, state, config)
    assert [item_id for batch in batches for item_id in batch.questions] == [item["id"] for item in items]
    for batch in batches:
        size = sum(len(json.dumps(question).encode()) + len(state) for question in batch.questions.values())
        assert len(batch.questions) <= 8
        assert size <= 6 * 1024 or len(batch.questions) == 1


def test_the_question_has_the_labels_but_no_code():
    item = static_items(1)[0]
    question = question_for(prefilter_prompt("security_prefilter"), item)
    assert question["type"] == "choice" and list(question["criteria"]) == ["RELEVANT", "NOISE"]
    assert '"id": "S-0001"' in question["instructions"] and "secret_code" not in question["instructions"]
    assert "code" in item["data"]  # the reasoning model still gets it


def test_a_finding_is_dropped_only_from_the_probability_on():
    fake = FakeOllama()
    fake.prefilter_noise = {"src/f1.py": 0.8, "src/f2.py": 0.7999, "src/f3.py": 0.95}
    verdicts, stats = run_prefilter(FakeClient(fake), PrefilterConfig(min_probability=0.8), static_items(4))
    assert {item_id: verdict["dropped"] for item_id, verdict in verdicts.items()} == {
        "S-0001": True, "S-0002": False, "S-0003": True, "S-0004": False}
    # Below the limit the finding stays, even if NOISE is the more likely label; the verdict is kept to check it.
    assert verdicts["S-0002"] == {"label": "NOISE", "probabilities": {"RELEVANT": 0.2001, "NOISE": 0.7999},
                                  "confidence": 0.7999, "dropped": False}
    assert (stats.items, stats.dropped, stats.unanswered, stats.requests) == (4, 2, 0, 1)
    body = fake.requests[0][1]
    assert "Only src/ is shipped." in body["state"] and "secret_code" not in json.dumps(body)


def test_a_failed_request_is_split_and_findings_without_an_answer_stay():
    fake = FakeOllama()
    fake.prefilter_noise = {"src/": 0.9}
    calls = []

    def post(endpoint, body, timeout):
        calls.append(len(body["questions"]))
        if len(body["questions"]) > 1:
            raise OllamaError("/v1/systemone: HTTP 400: input too large", 400)
        if "S-0002" in body["questions"]:
            return {"answers": {"S-0002": {"choice": "MAYBE"}}}  # not one of the labels
        return fake.post(endpoint, body, timeout)

    client = OllamaClient("http://x", post=post, pause=0.0, retries=1)
    verdicts, stats = run_prefilter(client, PrefilterConfig(max_questions=4), static_items(3))
    assert calls[0] == 3 and stats.split_requests >= 1
    assert verdicts["S-0001"]["dropped"] and verdicts["S-0003"]["dropped"]
    assert verdicts["S-0002"] == {"error": "the answer has no valid label", "dropped": False}
    assert (stats.dropped, stats.unanswered) == (2, 1)


def test_ollama_stopping_raises_after_failures_in_a_row():
    fake = FakeOllama()
    fake.fail.add("/v1/systemone")
    with pytest.raises(OllamaUnavailable, match="3 requests in a row"):
        run_prefilter(FakeClient(fake, max_failures=3), PrefilterConfig(max_questions=8, retries=0), static_items(8))
    assert len(fake.requests) == 3  # a request, then a half of it, then a half of that: then it stops


def test_the_decision_models_own_time_limit_retries_and_keep_alive():
    fake = FakeOllama()
    fake.fail.add("/v1/systemone")
    timeouts = []

    def post(endpoint, body, timeout):
        timeouts.append(timeout)
        return fake.post(endpoint, body, timeout)

    client = OllamaClient("http://x", post=post, pause=0.0, retries=5, timeout=900, keep_alive="10m",
                          max_failures=10)
    run_prefilter(client, PrefilterConfig(retries=1, timeout_seconds=30, keep_alive="1m"), static_items(1))
    assert timeouts == [30, 30]  # one item: asked 1 + retries times, with the model's time limit
    assert {body["keep_alive"] for _, body in fake.requests} == {"1m"}


def test_rejected_requests_do_not_count_as_ollama_stopping():
    def post(endpoint, body, timeout):
        raise OllamaError("HTTP 400: bad request", 400)

    client = OllamaClient("http://x", post=post, pause=0.0, retries=0, max_failures=2)
    for _ in range(5):
        assert client.decide("m", "s", {}).response is None


def test_model_key():
    assert model_key("qwen3.8") == model_key("qwen3.8:latest") == "qwen3.8:latest"
    assert model_key("registry.example/team/model") == "registry.example/team/model:latest"
    assert model_key("pplx-decider-flash:4b") == "pplx-decider-flash:4b"
