"""Step 6 as a whole: preparation, pre-filter, decisions, reports, audit, with a fake Ollama."""

import json

import pytest
from evaluation_data import (PREFILTER_MODEL, REASONING_MODEL, FakeClient, FakeOllama, add_quality_findings,
                             add_security_groups, items_in, make_run)

from scheduler.config import Settings
from scheduler.evaluation import run_evaluation
from scheduler.evaluation.audit import language_of, main as audit_main, write_audit
from scheduler.evaluation.decide import PROMPTS as DECISION_PROMPTS
from scheduler.evaluation.prompts import decision_prompt, report_prompt
from scheduler.evaluation.report import PROMPTS as REPORT_PROMPTS
from scheduler.linting import Status

from conftest import REPOSITORY


def settings_for(config_file=REPOSITORY / "code-analysis.toml"):
    return Settings(projects_dir=None, host_home=None, ollama_base_url="http://ollama.invalid",
                    config_file=config_file)


def evaluate(run, fake=None, *, settings=None, client=None, resume=False):
    fake = fake or FakeOllama()
    client = client or FakeClient(fake)
    lines = []
    result = run_evaluation(run, settings or settings_for(), resume=resume, client=client, out=lines.append)
    return result, fake, "\n".join(lines)


def read(path):
    return json.loads(path.read_text())


THREAT_MODEL = "# Threat model\n\n## Untrusted inputs (trust boundaries)\n\n- Players send image files."


def with_threat_model(run, text=THREAT_MODEL):
    """The run's threat model; the pre-filter only runs with one."""
    from scheduler.threat_model import ThreatModel, copy_to_run

    copy_to_run(run, ThreatModel(text, "results", run / "threat-model.md", "2026-11-18T08:00:00", "abc123def4567"))


def _fixed_lines(*texts):
    """The lines of prompt sections without a placeholder: they reach the system message unchanged."""
    return {line.strip() for text in texts for line in text.splitlines() if line.strip() and "{{" not in line}


def _security_lines():
    """Lines only the security prompts have, read from the prompt files, so any wording works."""
    def system(name):
        return decision_prompt(name).context if name.endswith("_decision") else report_prompt(name)["System"]

    security = {DECISION_PROMPTS["static"], REPORT_PROMPTS["security"]}
    others = (set(DECISION_PROMPTS.values()) | set(REPORT_PROMPTS.values())) - security
    lines = _fixed_lines(*map(system, security)) - _fixed_lines(*map(system, others))
    assert lines, "the security prompts have no line of their own"
    return lines


SECURITY_LINES = _security_lines()


def chats(fake, *, security):
    """The requests to the reasoning model, those of the security area or all others."""
    return [body for endpoint, body in fake.requests if endpoint == "/api/chat"
            and any(line in body["messages"][0]["content"] for line in SECURITY_LINES) == security]


def test_full_evaluation(tmp_path):
    run = make_run(tmp_path)
    with_threat_model(run)
    result, fake, out = evaluate(run)
    assert result.complete, result.errors
    assert [area.status for area in result.areas] == [Status.OK, Status.OK, Status.OK]
    assert fake.most_loaded == 1 and fake.loaded == []  # never both models, both unloaded at the end
    step = run / "step6-llm-evaluation"
    summary = read(step / "summary.json")
    assert summary["complete"] and summary["audit"] == ["audit.md", "audit.json"]
    assert summary["models"]["prefilter"]["name"] == PREFILTER_MODEL
    assert summary["models"]["reasoning"]["name"] == REASONING_MODEL
    security = next(area for area in summary["areas"] if area["area"] == "security")
    assert security["items"] == 4 and security["duplicates"] == 2
    assert security["decisions"]["labels"] == {"REAL": 3, "NOISE": 1, "DUPLICATE": 2}
    assert (security["prefilter"]["items"], security["prefilter"]["dropped"]) == (4, 0)
    assert all(area["prefilter"] is None for area in summary["areas"] if area["area"] != "security")
    decisions = {entry["id"]: entry for entry in read(step / "security" / "decisions.json")}
    assert decisions["S-0002"] == {"id": "S-0002", "label": "DUPLICATE", "duplicate_of": "S-0001",
                                   "decided_by": "tool"}
    assert decisions["S-0001"] == decisions["S-0001"] | {
        "label": "REAL", "reason": "Reason for S-0001.", "decided_by": "model",
        "prefilter": {"label": "RELEVANT", "probabilities": {"RELEVANT": 0.9, "NOISE": 0.1}, "confidence": 0.9,
                      "dropped": False}}
    report = read(step / "security" / "report.json")
    assert report["texts_missing"] == 0 and report["entries"][0]["title"] == "Title of D-0001"
    requests = sorted(path.name for path in (step / "security" / "requests").iterdir())
    assert requests[0] == "001-prefilter.json" and requests[-1].endswith("-report.json")
    assert sum(name.endswith("-decision.json") for name in requests) == 4  # one finding per request
    logged = read(step / "security" / "requests" / requests[-1])
    assert logged["response"]["message"]["thinking"] == "..."  # the model's reasoning is kept
    assert (run / "audit.md").is_file() and read(run / "audit.json")["key_figures"]["security"]["real"] == 3
    assert f"Pre-filtering the security findings with {PREFILTER_MODEL}" in out
    assert f"Deciding with {REASONING_MODEL}" in out


def test_static_findings_without_security_category_go_to_code_quality(tmp_path):
    run = make_run(tmp_path)
    add_quality_findings(run)
    result, fake, out = evaluate(run)
    assert result.complete, result.errors
    step = run / "step6-llm-evaluation"
    security = [item["id"] for item in read(step / "security" / "items.json")["items"]]
    assert security == ["S-0001", "S-0003", "S-0007", "S-0008", "S-0009", "D-0001", "D-0003"]
    quality = read(step / "code_quality" / "items.json")["items"]
    assert sorted(item["kind"] for item in quality).count("static_group") == 2
    # Both kinds of group are asked with the code quality prompt.
    questions = [body["messages"][1]["content"] for body in chats(fake, security=False)]
    assert any("python:S1192" in text and "Which label fits this group of findings?" in text for text in questions)
    assert "2 groups of static analysis findings" in out
    text = (run / "audit.md").read_text()
    assert ("3 findings of the static code analysis are in code quality (category neither security, correctness "
            "nor reliability).") in text
    assert "; 3 findings from the static code analysis);" in text
    assert "| sonarqube / python:S1192 (maintainability) | main | 2 |" in text


def test_settings_per_area_and_input_limits(tmp_path):
    config = tmp_path / "code-analysis.toml"
    config.write_text('[llm.input]\nmessage_chars = 10\n[llm.reasoning]\nthink = "low"\nkeep_alive = "2m"\n'
                      '[llm.reasoning.security]\nthink = "high"\n')
    run = make_run(tmp_path)
    result, fake, _ = evaluate(run, settings=settings_for(config))
    assert result.complete, result.errors
    security, others = chats(fake, security=True), chats(fake, security=False)
    assert security and {body["think"] for body in security} == {"high"}
    assert others and {body["think"] for body in others} == {"low"}
    assert {body["keep_alive"] for body in security + others} == {"2m"}
    items = read(run / "step6-llm-evaluation" / "security" / "items.json")["items"]
    assert items[0]["data"]["message"] == "SQL built…"  # message_chars = 10
    audit = (run / "audit.md").read_text()
    assert "- Models (decisions and summaries, Security): think high" in audit
    assert "- Code of the security findings: 2 lines before and after the finding; at most 400 characters." in audit


def test_audit_names_call_excerpts(tmp_path):
    config = tmp_path / "code-analysis.toml"
    config.write_text('[llm.input]\nsecurity_excerpt = "calls"\ncall_depth = 3\ncode_chars = 3000\n'
                      "strip_comments = true\n")
    run = make_run(tmp_path)
    result, _, _ = evaluate(run, settings=settings_for(config))
    assert result.complete, result.errors
    assert ("- Code of the security findings: the function with the finding (up to 3 lines after it) and the "
            "functions called there, also in other files, 3 levels deep; at most 3000 characters, without "
            "comments.") in (run / "audit.md").read_text()


def test_the_pre_filter_runs_before_the_reasoning_model(tmp_path):
    run = make_run(tmp_path)
    with_threat_model(run)
    fake = FakeOllama()
    fake.loaded = [REASONING_MODEL]  # still loaded from an earlier run: unloaded first
    result, fake, _ = evaluate(run, fake)
    assert result.complete and fake.most_loaded == 1
    endpoints = [endpoint for endpoint, _ in fake.requests if endpoint != "/api/generate"]
    assert endpoints.index("/api/chat") > max(index for index, endpoint in enumerate(endpoints)
                                              if endpoint == "/v1/systemone")


def test_findings_the_pre_filter_drops_never_reach_the_reasoning_model(tmp_path):
    run = make_run(tmp_path)
    with_threat_model(run)
    fake = FakeOllama()
    fake.prefilter_noise = {"tests/test_app.py": 0.93, "requests": 0.6}  # the second one is not sure enough
    result, fake, out = evaluate(run, fake)
    assert result.complete, result.errors
    assert "security: 1 of 4 dropped as noise (probability of at least 0.8)" in out
    decided = [item["id"] for body in chats(fake, security=True) for item in items_in(body["messages"][1]["content"])]
    assert decided == ["S-0001", "D-0001", "D-0003"]
    step = run / "step6-llm-evaluation" / "security"
    decisions = {entry["id"]: entry for entry in read(step / "decisions.json")}
    assert decisions["S-0003"] == {"id": "S-0003", "label": "NOISE", "review": False, "decided_by": "prefilter",
                                   "prefilter": {"label": "NOISE", "probabilities": {"RELEVANT": 0.07, "NOISE": 0.93},
                                                 "confidence": 0.93, "dropped": True}}
    assert decisions["D-0003"]["decided_by"] == "model" and decisions["D-0003"]["prefilter"]["label"] == "NOISE"
    info = read(step / "decisions_info.json")
    assert info["model"]["name"] == REASONING_MODEL and info["prefilter"]["model"]["name"] == PREFILTER_MODEL
    assert info["prefilter"]["settings"]["min_probability"] == 0.8 and info["prefilter"]["stats"]["dropped"] == 1
    text = (run / "audit.md").read_text()
    for expected in ("of 6 findings; 0 filtered, 1 dropped by the pre-filter, 2 duplicates merged.",
                     "<summary>Dropped by the pre-filter (1)</summary>",
                     f"The decision model ({PREFILTER_MODEL}) was sure that these findings are noise",
                     "| opengrep / generic.secrets.api-key | warning | 1 | tests/test_app.py:1 | 0.93 |",
                     "- Pre-filter ([llm.prefilter]): the decision model judged the security findings by the threat "
                     "model alone, without their code; dropped from a probability of 0.8 for NOISE.",
                     f"- Models (pre-filter): {PREFILTER_MODEL}"):
        assert expected in text, expected


def test_the_audit_lists_every_finding_the_pre_filter_dropped(tmp_path):
    run = make_run(tmp_path)
    add_security_groups(run)
    with_threat_model(run)
    config = tmp_path / "code-analysis.toml"
    config.write_text('[llm]\nreport_language = "German"\n')
    fake = FakeOllama()
    fake.prefilter_noise = {"c.raptor-typos": 0.85, "tomcat-embed-core": 0.9}
    result, _, _ = evaluate(run, fake, settings=settings_for(config))
    assert result.complete, result.errors
    text = (run / "audit.md").read_text()
    for expected in (", 7 vom Vorfilter verworfen, ", "<summary>Vom Vorfilter verworfen (7)</summary>",
                     "| opengrep | note | 4 | src/app.py:1 (+3 weitere) | 0.85 |",
                     "<summary>opengrep: 4 Befunde</summary>\n\n- `src/app.py`: 1, 3\n"
                     "- `tests/test_app.py`: 1, 3\n",
                     "<summary>tomcat-embed-core: 3 Befunde</summary>\n\n- 9.0.1 (D-0004)\n- 9.0.1 (D-0005)\n"):
        assert expected in text, expected


def test_pre_filter_off_or_without_a_threat_model(tmp_path):
    run = make_run(tmp_path)
    result, fake, out = evaluate(run)  # on, but the run has no threat model
    assert result.complete and "Pre-filter skipped: the run has no threat model" in out
    assert all(endpoint != "/v1/systemone" for endpoint, _ in fake.requests) and result.areas[0].prefilter is None
    assert "Pre-filter ([llm.prefilter]): skipped, there was no threat model" in (run / "audit.md").read_text()

    with_threat_model(run)
    config = tmp_path / "code-analysis.toml"
    config.write_text(f'[llm.prefilter]\nenabled = false\n[llm.reasoning]\nmodel = "{REASONING_MODEL}"\n')
    # Its model does not have to be installed then.
    result, fake, out = evaluate(run, FakeOllama(installed=(REASONING_MODEL,)), settings=settings_for(config))
    assert result.complete, result.errors
    assert all(endpoint != "/v1/systemone" for endpoint, _ in fake.requests) and "Pre-filter" not in out
    assert "prefilter" not in read(run / "step6-llm-evaluation" / "security" / "decisions.json")[2]
    assert "Pre-filter ([llm.prefilter]): off; the reasoning model decided every finding." in (
        run / "audit.md").read_text()


def test_nothing_is_decided_if_the_decision_model_cannot_be_unloaded(tmp_path):
    run = make_run(tmp_path)
    with_threat_model(run)
    fake = FakeOllama()
    fake.fail.add("/api/generate")
    result, fake, _ = evaluate(run, fake)
    assert not result.complete and "could not be unloaded" in result.errors[0] and "--resume" in result.errors[0]
    assert fake.most_loaded == 1 and all(endpoint != "/api/chat" for endpoint, _ in fake.requests)


def test_areas_without_their_steps_are_skipped(tmp_path):
    run = make_run(tmp_path, steps=(2,))
    result, fake, out = evaluate(run)
    assert result.complete
    assert [(area.area, area.status) for area in result.areas] == [
        ("security", Status.SKIPPED), ("code_quality", Status.OK), ("test_quality", Status.SKIPPED)]
    assert "security       skipped: Steps 3 and 4 did not run" in out
    assert "Not evaluated." in (run / "audit.md").read_text()


def test_areas_not_configured_are_skipped(tmp_path):
    config = tmp_path / "code-analysis.toml"
    config.write_text('[llm]\nareas = ["code_quality"]\n')
    run = make_run(tmp_path)
    result, fake, _ = evaluate(run, settings=settings_for(config))
    assert [area.status for area in result.areas] == [Status.SKIPPED, Status.OK, Status.SKIPPED]
    assert not (run / "step6-llm-evaluation" / "security").exists()


def test_nothing_to_evaluate_needs_no_ollama(tmp_path):
    run = make_run(tmp_path, steps=())
    result, fake, _ = evaluate(run, client=FakeClient(FakeOllama(), reachable=False))
    assert result.complete and result.audit is None
    assert all(area.status is Status.SKIPPED for area in result.areas)


def test_missing_model_stops_with_a_hint(tmp_path):
    run = make_run(tmp_path)
    result, fake, _ = evaluate(run, FakeOllama(installed=()))
    assert not result.complete
    assert result.errors == [
        f"the decision model of the pre-filter, {PREFILTER_MODEL}, is not installed in Ollama. Install it on the host "
        f"with `ollama pull {PREFILTER_MODEL}`, or change [llm.prefilter] model in code-analysis.toml, or turn the "
        "pre-filter off ([llm.prefilter] enabled = false).",
        f"the reasoning model, {REASONING_MODEL}, is not installed in Ollama. Install it on the host with "
        f"`ollama pull {REASONING_MODEL}`, or change [llm.reasoning] model in code-analysis.toml."]
    assert fake.requests == []
    assert all(area.status is Status.FAILED for area in result.areas)
    assert read(run / "step6-llm-evaluation" / "summary.json")["complete"] is False


def test_unreachable_ollama(tmp_path):
    run = make_run(tmp_path)
    result, _, _ = evaluate(run, client=FakeClient(FakeOllama(), reachable=False))
    assert not result.complete and "not reachable" in result.errors[0]
    assert result.audit is None


def test_a_missing_summary_makes_the_area_partial(tmp_path):
    run = make_run(tmp_path)
    fake = FakeOllama()
    fake.empty_summary = True
    result, _, _ = evaluate(run, fake)
    assert not result.complete and all(area.status is Status.PARTIAL for area in result.areas)
    report = read(run / "step6-llm-evaluation" / "security" / "report.json")
    assert report["texts_missing"] == 0 and report["texts"]["summary_text"] is None  # the decisions are there
    assert "| Title of D-0001 |" in (run / "audit.md").read_text()


def test_a_finding_without_a_valid_answer_is_listed_for_review(tmp_path):
    run = make_run(tmp_path)
    fake = FakeOllama()
    fake.drop_ids = {"S-0001"}
    result, _, out = evaluate(run, fake)
    assert not result.complete
    assert result.areas[0].status is Status.PARTIAL and result.areas[0].decisions.defaulted == 1
    assert "1 without a valid answer (default label, flagged for review)" in out
    text = (run / "audit.md").read_text()
    assert "_1 entries have no reason, title or recommendation" in text
    assert ("| Security | E-002 | REAL | – | src/app.py:4 | No valid answer of the reasoning model; the label is the "
            "default. |") in text
    assert "1 without a valid answer." in text


def test_without_any_valid_answer_the_area_failed(tmp_path):
    run = make_run(tmp_path, steps=(4,))
    fake = FakeOllama()
    fake.drop_ids = {"D-0001", "D-0002", "D-0003"}
    result, _, _ = evaluate(run, fake)
    assert result.areas[0].status is Status.FAILED


def test_invalid_llm_config(tmp_path):
    config = tmp_path / "code-analysis.toml"
    config.write_text("[llm.prefilter]\nmax_questions = 100\n")
    result, fake, _ = evaluate(make_run(tmp_path), settings=settings_for(config))
    assert not result.complete and "max_questions" in result.errors[0] and fake.requests == []


@pytest.mark.parametrize("language, expected", [("English", "en"), ("German", "de"), ("Deutsch", "de"),
                                                ("french", "en")])
def test_audit_language(language, expected):
    assert language_of(language) == expected


def test_audit_in_german_and_standalone(tmp_path, capsys):
    config = tmp_path / "code-analysis.toml"
    config.write_text('[llm]\nreport_language = "German"\n')
    run = make_run(tmp_path)
    evaluate(run, settings=settings_for(config))
    text = (run / "audit.md").read_text()
    assert "## 3. Sicherheit" in text and "### REAL-Befunde (3)" in text
    assert "#### Fundstellen der REAL-Gruppen" in text and "src/app.py:1 (+1 weitere)" in text
    assert "<summary>G-001 – ruff check / F401: 2 Befunde in 2 Dateien</summary>" in text
    (run / "audit.md").unlink()
    assert audit_main([str(run)]) == 0
    assert (run / "audit.md").read_text() == text
    assert "| Sicherheit | E-004 | NOISE | Title of S-0003 | tests/test_app.py:1 | Check S-0003. |" in text
    assert audit_main([str(tmp_path)]) == 1 and "step 6 did not run" in capsys.readouterr().out


def test_the_audit_of_an_earlier_version_is_not_overwritten(tmp_path, capsys):
    run = make_run(tmp_path)
    evaluate(run)
    path = run / "step6-llm-evaluation" / "summary.json"
    summary = read(path)
    summary["settings"] = {"decision": {}, "report": {}, "recheck": {}}  # the tables of the earlier version
    path.write_text(json.dumps(summary))
    (run / "audit.md").write_text("the old audit")
    assert audit_main([str(run)]) == 1 and "earlier version of the tool" in capsys.readouterr().out
    assert (run / "audit.md").read_text() == "the old audit"


def test_audit_content(tmp_path):
    run = make_run(tmp_path)
    evaluate(run)
    write_audit(run)
    text = (run / "audit.md").read_text()
    for expected in ("# Code analysis audit: project", "| 6 – LLM evaluation | complete |",
                     "- Security: 3 REAL findings (1 error, 1 high, 1 medium) of 6 findings; 1 filtered, "
                     "2 duplicates merged.",
                     "| E-002 | error | 1 | CWE-89 | Title of S-0001 | src/app.py:4 | Reason for S-0001. "
                     "| Fix S-0001. |",
                     "| E-001 | high | 1 | – | Title of D-0001 | lodash@4.17.20 | Reason for D-0001. | Fix D-0001. |",
                     "- To review: 3 decisions with a review hint, 0 without a valid answer.",
                     "<summary>Filtered (1)</summary>", "```diff\n@@ -1,3 +1,3 @@",
                     "| Python (requirements.txt) | coverage.py | ok | 60.0% | – |",
                     "| Security | E-004 | NOISE | Title of S-0003 | tests/test_app.py:1 | Check S-0003. |",
                     # Code quality: where the findings are, in the table and as a list per REAL group.
                     "| G-001 | error | ruff check / F401 | main | 2 | src/app.py:1 (+1 more) | Title of ",
                     "#### Locations of the REAL groups",
                     "<summary>G-001 – ruff check / F401: 2 findings in 2 files</summary>",
                     "- `src/app.py`: 1\n- `src/other.py`: 1",
                     "<summary>G-002 – biome / lint/style/useTemplate: 1 finding in 1 file</summary>",
                     "| G-003 | NOISE | ruff check / E501 | test | 1 | tests/test_app.py:1 | Reason for ",
                     f"- Models (decisions and summaries): {REASONING_MODEL} (000000000000)"):
        assert expected in text, expected
    audit = read(run / "audit.json")
    assert audit["areas"]["security"]["report"]["statistics"]["input_findings"] == 6
    assert [entry["id"] for entry in audit["review"]] == ["E-004", "G-003", "E-001"]


def test_the_audit_names_no_rule_of_opengrep(tmp_path):
    """The audit may be passed on: OpenGrep findings by CWE and OWASP, without the id and message of their rule."""
    run = make_run(tmp_path)
    add_quality_findings(run)
    findings_file = run / "step3-static-analysis" / "findings.json"
    findings = read(findings_file)
    findings[0]["owasp"] = ["A03:2021 - Injection"]  # python.sql-injection, merged with SonarQube's S3649
    findings_file.write_text(json.dumps(findings))
    config = tmp_path / "code-analysis.toml"
    config.write_text('[llm]\nareas = ["security", "code_quality", "test_quality"]\n')
    result, _, _ = evaluate(run, settings=settings_for(config))
    assert result.complete, result.errors
    text = (run / "audit.md").read_text()
    data = (run / "audit.json").read_text()
    opengrep = [finding for finding in findings if finding["tool"] == "opengrep"]
    for finding in opengrep:
        assert finding["rule"] not in text + data, finding["rule"]
        assert finding["message"] not in text + data, finding["message"]
    # The reports of step 6 keep everything.
    reports = "".join((run / "step6-llm-evaluation" / area / "report.json").read_text()
                      for area in ("security", "code_quality"))
    assert all(finding["rule"] in reports for finding in opengrep)
    for expected in ("| E-002 | error | 1 | CWE-89, A03:2021 | Title of S-0001 |",
                     "| sonarqube / python:S1192 (maintainability) |",  # other tools keep their rules
                     "| opengrep (Best-Practice) |",
                     "- Findings of opengrep are named by CWE and OWASP, without the id and message of their rule"):
        assert expected in text, expected
    entry = next(entry for entry in read(run / "audit.json")["areas"]["security"]["report"]["entries"]
                 if entry["entry_id"] == "E-002")
    assert entry["identifiers"]["rule_ids"] == [] and entry["message"] is None
    assert entry["identifiers"]["cwe"] == ["CWE-89"] and entry["identifiers"]["owasp"] == ["A03:2021"]


def test_security_groups_in_the_audit(tmp_path):
    run = make_run(tmp_path)
    add_security_groups(run)
    result, fake, _ = evaluate(run)
    assert result.complete, result.errors
    text = (run / "audit.md").read_text()
    for expected in ("### REAL findings (9)",
                     # The reason of a group is that of one finding; its location says which one.
                     "| E-004 | medium | 3 | – | Title of D-0004 | tomcat-embed-core@9.0.1 | "
                     "tomcat-embed-core@9.0.1: Reason for D-0004. | Fix D-0004. |",
                     "| E-006 | note | 2 | – | Title of S-0004 | src/app.py:1 (+1 more) | src/app.py:1: Reason for "
                     "S-0004. | Fix S-0004. |",
                     # Every finding of a group stays in the audit, as a collapsible list.
                     "<summary>E-004 – tomcat-embed-core: 3 findings</summary>",
                     "- GHSA-aaaa-0000-0001 (medium): 9.0.1 → 9.0.40",
                     "<summary>E-006 – opengrep: 2 findings in 1 file</summary>",
                     "- `src/app.py`: 1, 3",
                     "<summary>Filtered (3)</summary>",
                     "#### Locations of the filtered groups",
                     "<summary>E-008 – opengrep: 2 findings in 1 file</summary>",
                     "- `tests/test_app.py`: 1, 3",
                     # The fake gives a review hint for tests/: both findings of the group are listed.
                     "| Security | E-008 | NOISE | Title of S-0006 | tests/test_app.py:1 | Check S-0006. |",
                     "| Security | E-008 | NOISE | Title of S-0007 | tests/test_app.py:3 | Check S-0007. |"):
        assert expected in text, expected


def test_a_second_evaluation_replaces_the_first(tmp_path):
    run = make_run(tmp_path)
    evaluate(run)
    config = tmp_path / "code-analysis.toml"
    config.write_text('[llm]\nareas = ["code_quality"]\n')
    result, _, _ = evaluate(run, settings=settings_for(config))
    step = run / "step6-llm-evaluation"
    assert sorted(path.name for path in step.iterdir()) == ["code_quality", "summary.json"]
    assert sorted(path.name for path in (step / "code_quality" / "requests").iterdir()) == [
        "001-decision.json", "002-decision.json", "003-decision.json", "004-report.json"]
    assert "Not evaluated." in (run / "audit.md").read_text()


# --- threat model (written into the run folder before step 2): security only ---


def test_the_threat_model_reaches_only_the_security_prompts(tmp_path):
    run = make_run(tmp_path)
    with_threat_model(run)
    result, fake, _ = evaluate(run)
    assert result.complete, result.errors
    states = [body["state"] for endpoint, body in fake.requests if endpoint == "/v1/systemone"]
    assert states and all("Players send image files." in state for state in states)  # the pre-filter: security only
    security, others = chats(fake, security=True), chats(fake, security=False)
    assert len(security) == 5 and all("Players send image files." in body["messages"][0]["content"]
                                      for body in security)  # 4 decisions and the summary
    assert others and all("Players send image files." not in json.dumps(body) for body in others)
    step = run / "step6-llm-evaluation"
    info = read(step / "summary.json")["threat_model"]
    assert info["source"] == "results" and info["sha256"] == "abc123def4567" and not info["shortened"]
    assert read(step / "security" / "items.json")["threat_model"].startswith("# Threat model")
    text = (run / "audit.md").read_text()
    assert ("- Threat model (confirmed in the tool on 2026-11-18T08:00:00, SHA-256 abc123def456): used for the "
            "security decisions.") in text
    assert "<summary>Threat model</summary>" in text and "**Untrusted inputs (trust boundaries)**" in text


def test_without_threat_model_the_audit_says_so(tmp_path):
    run = make_run(tmp_path)
    result, _, _ = evaluate(run)
    assert result.complete and result.areas[0].notes[-1].startswith("No threat model in the run folder")
    assert read(run / "step6-llm-evaluation" / "summary.json")["threat_model"] is None
    assert "- No threat model: the security decisions were made without one." in (run / "audit.md").read_text()


def test_decisions_info_names_what_the_model_saw(tmp_path):
    run = make_run(tmp_path)
    with_threat_model(run)
    evaluate(run)
    info = read(run / "step6-llm-evaluation" / "security" / "decisions_info.json")
    from dataclasses import asdict

    from scheduler.evaluation.config import load_config

    assert info["input"] == asdict(load_config(REPOSITORY / "code-analysis.toml").input)  # the settings of the run
    assert info["threat_model"]["sha256"] == "abc123def4567"
    quality = read(run / "step6-llm-evaluation" / "code_quality" / "decisions_info.json")
    assert "threat_model" not in quality and quality["prefilter"] is None
