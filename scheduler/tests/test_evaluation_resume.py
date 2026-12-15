"""Step 6, --resume: a request that is exactly the same as an earlier one is answered from its log."""

import json

import pytest
from evaluation_data import INSTALLED, FakeClient, FakeOllama, items_in, make_run
from test_evaluation_run import evaluate, read, settings_for, with_threat_model

from scheduler.evaluation.config import AREAS
from scheduler.evaluation.ollama import Exchange
from scheduler.evaluation.resume import RequestLog, of_earlier_version

from conftest import REPOSITORY


@pytest.fixture
def run(tmp_path):
    folder = make_run(tmp_path)
    with_threat_model(folder)
    return folder


def asked(fake):
    """What was really sent to Ollama, without unloading."""
    return [(endpoint, body) for endpoint, body in fake.requests if endpoint != "/api/generate"]


def decided(fake):
    """The ids the reasoning model was asked to decide, in order."""
    return [item["id"] for endpoint, body in asked(fake)
            if endpoint == "/api/chat" and "decisions" in body["format"]["properties"]  # not a summary
            for item in items_in(body["messages"][1]["content"])]


def logs(run, area="security"):
    return sorted(path.name for path in (run / "step6-llm-evaluation" / area / "requests").iterdir())


def results(run):
    step = run / "step6-llm-evaluation"
    return {(area, name): read(step / area / name) for area in AREAS for name in ("decisions.json", "report.json")}


def changed_config(tmp_path, old, new):
    """The repository's code-analysis.toml with one value changed."""
    text = (REPOSITORY / "code-analysis.toml").read_text()
    assert old in text
    config = tmp_path / "code-analysis.toml"
    config.write_text(text.replace(old, new, 1))
    return settings_for(config)


def test_a_stopped_evaluation_goes_on_where_it_stopped(run, tmp_path):
    complete, whole, _ = evaluate(run)
    expected, order = results(run), decided(whole)
    assert complete.complete and order[:4] == ["S-0001", "S-0003", "D-0001", "D-0003"]

    settings = changed_config(tmp_path, "retries = 2                    #", "retries = 0                    #")
    stopping = FakeOllama()
    stopping.stop_after = 2  # in the middle of the security decisions
    stopped, stopping, _ = evaluate(run, stopping, client=FakeClient(stopping, max_failures=1), settings=settings)
    assert not stopped.complete and "Ollama stopped answering" in stopped.errors[0]
    assert f"`code-analysis --evaluate {run} --resume`" in stopped.errors[1]
    assert "stopped after 2 of 4 decisions" in stopped.areas[0].notes[-1]
    kept = read(run / "step6-llm-evaluation" / "security" / "decisions.json")
    assert [entry["id"] for entry in kept if entry["decided_by"] == "model"] == ["S-0001", "S-0003"]
    assert stopped.audit is None and stopping.loaded == []

    resumed, fake, out = evaluate(run, settings=settings, resume=True)
    assert resumed.complete, resumed.errors
    assert decided(fake) == order[2:]  # nothing is asked twice
    assert all(endpoint == "/api/chat" for endpoint, _ in asked(fake))  # the pre-filter's answers are reused, too
    assert results(run) == expected
    security = read(run / "step6-llm-evaluation" / "summary.json")["areas"][0]
    assert (security["decisions"]["requests"], security["decisions"]["reused_requests"]) == (4, 2)
    assert "of the earlier evaluation found" in out
    assert "requests were answered by the log of an earlier evaluation (--resume)" in (run / "audit.md").read_text()


def test_nothing_changed_nothing_is_asked(run):
    evaluate(run)
    before, names = results(run), logs(run)
    again, fake, _ = evaluate(run, resume=True)
    assert again.complete and fake.requests == []  # no model is even loaded
    assert results(run) == before and logs(run) == names


def test_only_what_a_changed_setting_affects_is_asked_again(run, tmp_path):
    evaluate(run)
    # Another threshold of the pre-filter changes no question: it is applied to the answers of the log.
    settings = changed_config(tmp_path, "min_probability = 0.8 ", "min_probability = 0.9 ")
    result, fake, _ = evaluate(run, settings=settings, resume=True)
    assert result.complete and fake.requests == []
    # Another way to think changes every request to the reasoning model, but none of the pre-filter.
    settings = changed_config(tmp_path, 'think = "medium"', 'think = "low"')
    result, fake, _ = evaluate(run, settings=settings, resume=True)
    assert result.complete and {endpoint for endpoint, _ in asked(fake)} == {"/api/chat"}
    assert len(decided(fake)) == sum(area.decisions.items for area in result.areas)
    # The logs it no longer uses are gone, the others keep their numbers.
    names = logs(run)
    assert [name for name in names if "prefilter" in name] == [name for name in names if name < "005"]
    assert all(read(run / "step6-llm-evaluation" / "security" / "requests" / name)["request"].get("think", "low")
               == "low" for name in names)


def test_a_changed_threat_model_asks_only_the_security_area_again(run):
    evaluate(run)
    with_threat_model(run, "# Threat model\n\nNo untrusted inputs: a command line tool for its own developers.")
    result, fake, _ = evaluate(run, resume=True)
    assert result.complete and decided(fake) == ["S-0001", "S-0003", "D-0001", "D-0003"]
    assert all("command line tool for its own developers" in json.dumps(body) for _, body in asked(fake))


def test_another_build_of_the_model_is_asked_again(run):
    evaluate(run)
    other = FakeOllama(installed=tuple(reversed(INSTALLED)))  # the same names, other digests
    result, fake, _ = evaluate(run, other, resume=True)
    assert result.complete and {endpoint for endpoint, _ in asked(fake)} == {"/v1/systemone", "/api/chat"}


def test_resume_without_an_earlier_evaluation_asks_everything(run):
    result, fake, out = evaluate(run, resume=True)
    assert result.complete and "--resume: 0 answers of the earlier evaluation found" in out
    assert len(decided(fake)) == sum(area.decisions.items for area in result.areas)


def test_a_failed_resume_keeps_the_answers(run):
    evaluate(run)
    failed, _, _ = evaluate(run, client=FakeClient(FakeOllama(), reachable=False), resume=True)
    assert not failed.complete
    result, fake, _ = evaluate(run, resume=True)
    assert result.complete and fake.requests == []


def test_resume_removes_areas_that_are_skipped_now(run, tmp_path):
    evaluate(run)
    settings = changed_config(tmp_path, 'areas = ["security", "code_quality", "test_quality"]',
                              'areas = ["code_quality"]')
    result, fake, _ = evaluate(run, settings=settings, resume=True)
    assert result.complete and fake.requests == []
    step = run / "step6-llm-evaluation"
    assert sorted(path.name for path in step.iterdir()) == ["code_quality", "summary.json"]


def test_without_resume_everything_is_asked_again(run):
    evaluate(run)
    result, fake, _ = evaluate(run)
    assert result.complete and len(decided(fake)) == sum(area.decisions.items for area in result.areas)
    assert result.areas[0].decisions.reused_requests == 0


def test_what_makes_two_requests_the_same(tmp_path):
    body = {"model": "m", "messages": [{"role": "user", "content": "a"}], "options": {"seed": 1}, "keep_alive": "10m"}
    log = RequestLog(tmp_path, {"m": "sha256:1"})
    log.writer("decision")(Exchange("/api/chat", body, {"message": {"content": "{}"}}, 3.5))
    log.writer("decision")(Exchange("/api/chat", body | {"model": "x"}, None, 1.0, error="HTTP 500"))
    log = RequestLog(tmp_path, {"m": "sha256:1", "x": "sha256:1"}, resume=True)
    assert log.reusable == 1 and log.count == 2  # failed requests are asked again; numbers go on after them
    found = log.find("/api/chat", body | {"keep_alive": "1m"})
    assert found.reused and found.duration_seconds == 3.5 and found.response == {"message": {"content": "{}"}}
    assert log.find("/api/chat", body | {"options": {"seed": 2}}) is None
    assert log.find("/api/generate", body) is None and log.find("/api/chat", body | {"model": "x"}) is None
    assert RequestLog(tmp_path, {"m": "sha256:2"}, resume=True).find("/api/chat", body) is None
    log.writer("report")(found)  # a reused answer is not logged again
    log.finish()
    assert [path.name for path in (tmp_path / "requests").iterdir()] == ["001-decision.json"]


def test_evaluations_of_earlier_versions_are_recognized(run):
    evaluate(run)
    step = run / "step6-llm-evaluation"
    assert not of_earlier_version(step) and not of_earlier_version(run / "nothing")
    first = step / "security" / "requests" / logs(run)[0]
    logged = read(first)
    del logged["digest"]
    first.write_text(json.dumps(logged))
    assert of_earlier_version(step)
