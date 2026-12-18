"""Taint specification of step 3b: batches, answers with only the relevant APIs, splitting, the prompt."""

from __future__ import annotations

from scheduler.evaluation.config import ReasoningConfig
from scheduler.taint.apis.core import Api
from scheduler.taint.config import TaintConfig, cwe_specs
from scheduler.taint.specify import (NO_THREAT_MODEL, answer_schema, called_in, load_prompt, not_shipped, specify,
                                     system_message, user_message)
from taint_data import FakeTaintClient, FakeTaintOllama

CONFIG = ReasoningConfig(retries=1)


def candidates(count: int) -> list[Api]:
    apis = [Api("Python", "os", "system", 1, 3, 2, "a.py:1"), Api("Python", "flask.request.args", "get", 1, 2, 1),
            Api("Python", "html", "escape", 1)]
    return apis + [Api("Python", f"lib{index}", "f", 0) for index in range(count - len(apis))]


def run(fake: FakeTaintOllama, apis: list[Api], **settings):
    taint = TaintConfig(cwes=("CWE-78",), benchmark_cwes=(), **settings)
    logged = []
    labels, stats = specify(FakeTaintClient(fake), CONFIG, taint, cwe_specs(), {"Python": apis}, logged.append,
                            out=lambda _: None)
    return labels, stats, logged


def test_thirty_apis_per_request_and_only_relevant_ones_in_the_answer():
    fake = FakeTaintOllama({"os.system": ("sink", [0]), "flask.request.args.get": ("source", []),
                            "html.escape": ("sanitizer", [])})
    labels, stats, logged = run(fake, candidates(65))
    assert stats.requests == 3 and len(logged) == 3  # 30 + 30 + 5
    assert [body["messages"][1]["content"].count(",lib") for body in fake.requests][:2] == [27, 30]
    assert {(label.signature, label.label, label.sink_args) for label in labels} == {
        ("os.system/1", "sink", (0,)), ("flask.request.args.get/1", "source", ()),
        ("html.escape/1", "sanitizer", ())}
    sink = next(label for label in labels if label.label == "sink")
    assert sink.reason == "os.system is a sink." and sink.calls == 3 and sink.example == "a.py:1"
    assert stats.labels == {"source": 1, "sink": 1, "sanitizer": 1} and stats.prompt_tokens == 300


def test_an_answer_that_is_no_json_is_asked_again_in_halves():
    fake = FakeTaintOllama({"os.system": ("sink", [0])})
    fake.invalid_above = 10
    labels, stats, _ = run(fake, candidates(30))
    assert stats.invalid_answers >= 1 and stats.split_requests >= 1
    assert [label.signature for label in labels] == ["os.system/1"] and stats.unlabelled_apis == 0


def test_a_single_api_without_valid_answer_is_counted():
    fake = FakeTaintOllama({})
    fake.invalid_above = -1  # every answer is broken (any request has more than -1 APIs)
    labels, stats, _ = run(fake, candidates(4))
    assert labels == [] and stats.unlabelled_apis == 4
    assert stats.requests == 4 + 3 + 4  # 4 APIs -> halves -> single ones, each asked twice (retries=1)


def test_invalid_entries_are_ignored():
    fake = FakeTaintOllama({"os.system": ("sink", [5]), "flask.request.args.get": ("source", [])})
    labels, stats, _ = run(fake, candidates(5))
    assert [label.signature for label in labels] == ["flask.request.args.get/1"]  # os.system has 1 argument
    assert stats.ignored_entries == 1


def test_receiver_as_sink_argument():
    fake = FakeTaintOllama({"os.system": ("sink", ["this"])})
    labels, _, _ = run(fake, candidates(3))
    assert labels[0].sink_args == ("this",)


def test_cwes_apply_to_their_languages_only():
    fake = FakeTaintOllama({})
    taint = TaintConfig(cwes=("CWE-79", "CWE-94"), benchmark_cwes=("CWE-501",))
    apis = {"Rust": [Api("Rust", "std::fs", "read", 1)], "Java": [Api("Java", "java.io.File", "<init>", 1)]}
    specify(FakeTaintClient(fake), CONFIG, taint, cwe_specs(), apis, lambda _: None, out=lambda _: None)
    asked = sorted((body["messages"][0]["content"].split(" libraries")[0].rsplit(" ", 1)[-1],
                    body["messages"][1]["content"].split(":")[0]) for body in fake.requests)
    # CWE-94 is not checked in Rust (no taint rule there), CWE-501 only in Java.
    assert [language for language, _ in asked] == ["Java", "Java", "Java", "Rust"]
    assert any("CWE-501" in title for _, title in asked)


def test_prompt():
    prompt = load_prompt()
    assert set(prompt.labels) == {"source", "sink", "sanitizer"}
    system = system_message(prompt, "Java")
    assert "APIs of Java libraries" in system and "- sink: " in system and '{"relevant": [...]}' in system
    assert system.endswith(NO_THREAT_MODEL)  # without a threat model the model is told so
    assert "- tests/ is not shipped." in system_message(prompt, "Java", "- tests/ is not shipped.")
    cwe = cwe_specs()["CWE-89"]
    user = user_message(prompt, cwe, "Java", [Api("Java", "java.sql.Statement", "executeQuery", 1,
                                                  folders=("src/main/java/app", "src/test/java/app"))])
    assert user.startswith("Improper Neutralization of Special Elements used in an SQL Command (CWE-89): ")
    assert "- sink: java.sql.Statement.executeQuery, argument 0" in user
    assert user.endswith("id,owner,method,arguments,called in\n"
                         "1,java.sql.Statement,executeQuery,1,src/main/java/app; src/test/java/app")
    assert "{{" not in system + user
    schema = answer_schema(30)
    assert schema["properties"]["relevant"]["items"]["properties"]["id"]["maximum"] == 30


THREAT_MODEL = """# Threat model

## Software and use

A web application.

## Untrusted inputs (trust boundaries)

- HTTP requests.

## Not shipped

- src/test, the build scripts.

## Assumptions to check

- none"""


def test_only_the_section_not_shipped_is_given():
    text, given = not_shipped(THREAT_MODEL, 2500)
    assert given == "section"
    assert text == "Not shipped, according to the threat model of the project:\n- src/test, the build scripts."
    assert "HTTP requests" not in text and "Assumptions" not in text


def test_a_threat_model_without_the_section_is_given_whole_and_shortened():
    own = "# Our threat model\n\nTests in tests/ are not shipped. " + "x" * 3000
    text, given = not_shipped(own, 100)
    assert given == "whole" and "Tests in tests/ are not shipped." in text and text.endswith(" …")
    assert len(text) < 200
    assert not_shipped(None, 2500) == (NO_THREAT_MODEL, "none")
    assert not_shipped("# Threat model\n\n## Not shipped\n\n", 2500)[1] == "whole"  # empty section


def test_called_in_names_three_folders_and_counts_the_others():
    api = Api("Python", "os", "system", 1, folders=("app", "tests", "scripts", "tools", "."))
    assert called_in(api) == "app; tests; scripts (+2 more)"
    assert called_in(Api("Python", "os", "system", 1, folders=("app",))) == "app"


def test_every_cwe_of_the_selection_is_described():
    specs = cwe_specs()
    taint = TaintConfig()
    assert set(taint.all_cwes) == set(specs)
    for spec in specs.values():
        assert spec.description and spec.group in ("top25", "benchmark")
        assert all(language in spec.examples for language in spec.languages)
        assert all("source" in examples and "none" in examples for examples in spec.examples.values())
