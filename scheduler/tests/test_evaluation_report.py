"""Step 6: reports – the structure Python builds from the decisions, and the summary of the reasoning model."""

import json

import pytest
from evaluation_data import PATCH, FakeClient, FakeOllama, add_quality_findings, add_security_groups, make_run

from scheduler.evaluation.config import ConfigError, InputConfig, ReasoningConfig, load_config
from scheduler.evaluation.items import SourceReader, code_quality_items, project_of, security_items, test_items
from scheduler.evaluation.prefilter import dropped_decision
from scheduler.evaluation.report import (SummaryStats, build_report, locations_by_file, patch_example, patch_sample,
                                         patch_stats, validate_summary, write_summary)


def decisions_for(area, labels=None):
    labels = labels or {}
    decisions = {item["id"]: {"label": labels.get(item["id"], "REAL"), "title": f"Title of {item['id']}",
                              "reason": f"Reason for {item['id']}.", "recommendation": f"Fix {item['id']}.",
                              "review_hint": None, "review": False, "decided_by": "model"} for item in area.items}
    decisions |= {duplicate: {"label": "DUPLICATE", "duplicate_of": canonical, "decided_by": "tool"}
                  for duplicate, canonical in area.duplicates.items()}
    return decisions


def test_security_report_keeps_every_finding_exactly_once(tmp_path):
    run = make_run(tmp_path)
    area = security_items(run, SourceReader(project_of(run)))
    draft = build_report(area, decisions_for(area, {"S-0003": "NOISE"}), run)
    report = draft.report
    source_ids = [source for entry in report["entries"] for source in entry["source_ids"]]
    assert sorted(source_ids) == ["D-0001", "D-0002", "D-0003", "S-0001", "S-0002", "S-0003"]
    assert report["statistics"]["input_findings"] == 6
    assert report["statistics"]["by_label"] == {"REAL": 3, "NOISE": 1, "DUPLICATE": 2}
    assert report["statistics"]["real_by_severity"] == {"error": 1, "high": 1, "medium": 1}
    # REAL first (by severity), then the filtered ones; numbered in that order.
    assert [(entry["entry_id"], entry["label"]) for entry in report["entries"]] == [
        ("E-001", "REAL"), ("E-002", "REAL"), ("E-003", "REAL"), ("E-004", "NOISE")]
    sql = next(entry for entry in report["entries"] if entry["source_ids"][0] == "S-0001")
    assert sql["tools"] == ["opengrep", "sonarqube"]
    assert sql["identifiers"]["rule_ids"] == ["python.sql-injection", "pythonsecurity:S3649"]
    assert sql["locations"] == [{"file": "src/app.py", "line": 4}] and sql["package"] is None
    lodash = next(entry for entry in report["entries"] if entry["source_ids"][0] == "D-0001")
    assert lodash["identifiers"]["cve"] == ["CVE-2021-23337"] and lodash["package"]["fixed_versions"] == ["4.17.21"]
    # The texts are those of the decisions; nothing was dropped by the pre-filter.
    assert (sql["title"], sql["reason"], sql["recommendation"]) == ("Title of S-0001", "Reason for S-0001.",
                                                                    "Fix S-0001.")
    assert report["texts_missing"] == 0 and report["prefiltered"] == {"count": 0, "groups": []}
    assert report["texts"] == {"summary_text": None, "run_notes": None}  # until the model wrote the summary
    assert draft.facts["real_entries"][0] == {"id": "E-001", "severity": "high", "category": "dependency", "count": 1,
                                              "package": "lodash", "title": "Title of D-0001",
                                              "reason": "Reason for D-0001."}
    assert "dropped_by_prefilter" not in draft.facts


def test_findings_the_prefilter_dropped_are_kept_apart(tmp_path):
    run = make_run(tmp_path)
    add_security_groups(run)
    area = security_items(run, SourceReader(project_of(run)))
    decisions = decisions_for(area, {"S-0003": "NOISE"})
    for item_id, probability in (("S-0001", 0.9), ("S-0004", 0.8), ("S-0005", 0.85), ("D-0003", 0.95)):
        decisions[item_id] = dropped_decision({"label": "NOISE", "confidence": probability, "dropped": True,
                                               "probabilities": {"RELEVANT": 0.1, "NOISE": probability}})
    draft = build_report(area, decisions, run)
    report = draft.report
    listed = [source for entry in report["entries"] for source in entry["source_ids"]]
    dropped = [source for group in report["prefiltered"]["groups"] for source in group["source_ids"]]
    # S-0002 is a duplicate of S-0001: every finding is in exactly one place.
    assert sorted(dropped) == ["D-0003", "S-0001", "S-0002", "S-0004", "S-0005"]
    assert sorted(listed + dropped) == sorted([*decisions])
    assert report["prefiltered"]["count"] == 4
    typos = next(group for group in report["prefiltered"]["groups"] if group.get("rules") == ["c.raptor-typos"])
    assert (typos["count"], typos["severities"]) == (2, {"note": 2})
    assert typos["findings"][0] == {"id": "S-0004", "severity": "note", "version": None, "scope": "main",
                                    "location": {"file": "src/app.py", "line": 1}, "probability": 0.8}
    stats = report["statistics"]
    assert (stats["input_findings"], stats["prefiltered"]) == (14, 4)
    assert stats["by_label"] == {"REAL": 7, "NOISE": 1, "DUPLICATE": 2}  # only the reasoning model's, and duplicates
    assert {"count": 1, "package": "requests"} in draft.facts["dropped_by_prefilter"]


NOISE_IN_TESTS = {"S-0003": "NOISE", "S-0006": "NOISE", "S-0007": "NOISE"}


def test_security_report_groups_by_rule_and_label(tmp_path):
    run = make_run(tmp_path)
    add_security_groups(run)
    area = security_items(run, SourceReader(project_of(run)))
    decisions = decisions_for(area, NOISE_IN_TESTS)
    decisions["S-0005"] |= {"review": True, "review_hint": "Check it."}
    draft = build_report(area, decisions, run, InputConfig(group_messages=1))
    report = draft.report
    # REAL of high, error or critical: one entry each; the others by rule (or package) and label; a group of one
    # is a single entry. Sorted by label, severity, size.
    assert [(entry["entry_id"], entry["label"], entry["count"], entry["source_ids"])
            for entry in report["entries"]] == [
        ("E-001", "REAL", 1, ["D-0001", "D-0002"]),
        ("E-002", "REAL", 1, ["S-0001", "S-0002"]),
        ("E-003", "REAL", 1, ["S-0008"]),
        ("E-004", "REAL", 3, ["D-0004", "D-0005", "D-0006"]),
        ("E-005", "REAL", 1, ["D-0003"]),
        ("E-006", "REAL", 2, ["S-0004", "S-0005"]),
        ("E-007", "NOISE", 1, ["S-0003"]),
        ("E-008", "NOISE", 2, ["S-0006", "S-0007"]),
    ]
    stats = report["statistics"]
    assert (stats["input_findings"], stats["report_entries"], stats["groups"]) == (14, 8, 3)
    assert stats["by_label"] == {"REAL": 9, "NOISE": 3, "DUPLICATE": 2}
    assert stats["real_by_severity"] == {"error": 2, "high": 1, "medium": 4, "note": 2}  # per finding
    typos = report["entries"][5]
    assert typos["locations"] == [{"file": "src/app.py", "line": 1}, {"file": "src/app.py", "line": 3}]
    assert (typos["files"], typos["severities"], typos["identifiers"]["rule_ids"]) == (1, {"note": 2},
                                                                                       ["c.raptor-typos"])
    # Every finding stays in the report, with its own decision; the group shows the texts of one of them.
    assert [(finding["source_ids"], finding["reason"], finding["review_hint"]) for finding in typos["findings"]] == [
        (["S-0004"], "Reason for S-0004.", None), (["S-0005"], "Reason for S-0005.", "Check it.")]
    assert (typos["title"], typos["texts_from"], typos["messages"]) == ("Title of S-0004", "S-0004", ["Possible typo"])
    assert (typos["review"], typos["review_findings"], stats["review"]) == (True, 1, 1)
    tomcat = report["entries"][3]
    assert tomcat["package"]["installed_versions"] == ["9.0.1"]
    assert tomcat["package"]["fixed_versions"] == ["9.0.40", "9.0.43"]
    assert [finding["identifiers"]["other"] for finding in tomcat["findings"]] == [
        ["GHSA-aaaa-0000-0001"], ["GHSA-aaaa-0000-0002"], ["GHSA-aaaa-0000-0003"]]
    assert [entry["count"] for entry in draft.facts["real_entries"]] == [1, 1, 1, 3, 1, 2]


def test_a_group_shows_the_texts_of_its_most_severe_finding(tmp_path):
    run = make_run(tmp_path)
    add_security_groups(run)
    area = security_items(run, SourceReader(project_of(run)))
    next(item for item in area.items if item["id"] == "S-0005")["data"]["severity"] = "warning"
    decisions = decisions_for(area)
    report = build_report(area, decisions, run).report
    assert next(entry for entry in report["entries"] if "S-0005" in entry["source_ids"])["texts_from"] == "S-0005"
    # A finding without a valid answer has no texts to show, however severe it is.
    decisions["S-0005"] = {"label": "REAL", "title": None, "reason": None, "recommendation": None,
                           "review_hint": None, "review": True, "decided_by": "default"}
    report = build_report(area, decisions, run).report
    group = next(entry for entry in report["entries"] if "S-0005" in entry["source_ids"])
    assert group["texts_from"] == "S-0004" and group["decided_by"] == "mixed" and report["texts_missing"] == 0


def test_entries_without_texts_are_counted(tmp_path):
    run = make_run(tmp_path)
    area = security_items(run, SourceReader(project_of(run)))
    decisions = decisions_for(area, {"S-0003": "NOISE"})
    decisions["S-0003"]["recommendation"] = None  # not needed for NOISE
    del decisions["D-0003"]  # never decided
    decisions["D-0001"]["recommendation"] = None
    report = build_report(area, decisions, run).report
    assert report["texts_missing"] == 2
    entry = next(entry for entry in report["entries"] if entry["source_ids"] == ["D-0003"])
    assert (entry["label"], entry["decided_by"], entry["review"], entry["title"]) == ("REAL", "missing", True, None)


def test_security_single_severity(tmp_path):
    run = make_run(tmp_path)
    add_security_groups(run)
    area = security_items(run, SourceReader(project_of(run)))
    report = build_report(area, decisions_for(area, NOISE_IN_TESTS), run,
                          InputConfig(security_single_severity="note")).report
    # Every REAL finding is an entry of its own; NOISE is still grouped.
    assert [entry["count"] for entry in report["entries"]] == [1] * 9 + [1, 2]
    assert report["statistics"]["groups"] == 1


@pytest.mark.parametrize("value, error", [('"Critical"', None), ('"urgent"', "must be one of")])
def test_security_single_severity_setting(tmp_path, value, error):
    config = tmp_path / "code-analysis.toml"
    config.write_text(f"[llm.input]\nsecurity_single_severity = {value}\n")
    if error is None:
        assert load_config(config).input.security_single_severity == "critical"
    else:
        with pytest.raises(ConfigError, match=error):
            load_config(config)


def test_quality_report_statistics_and_patch(tmp_path):
    run = make_run(tmp_path)
    area = code_quality_items(run, SourceReader(project_of(run)))
    noise = next(item["id"] for item in area.items if item["data"]["rule"] == "E501")
    report = build_report(area, decisions_for(area, {noise: "NOISE"}), run).report
    stats = report["statistics"]
    assert stats["input_findings"] == 5 and stats["exact_duplicates"] == 1
    assert stats["groups_by_label"] == {"REAL": 2, "NOISE": 1}
    assert stats["findings_by_label"] == {"REAL": 3, "NOISE": 1}
    assert stats["real_findings_by_severity"] == {"error": 2, "note": 1}
    assert [group["group_id"] for group in report["groups"]] == ["G-001", "G-002", "G-003"]
    assert report["groups"][0]["rule_id"] == "F401"  # REAL, highest severity first
    assert report["groups"][0]["locations"] == [{"file": "src/app.py", "lines": [1]},
                                                {"file": "src/other.py", "lines": [1]}]
    changes = report["formatter_changes"]
    assert changes["tools"] == ["biome"]
    assert (changes["files_changed"], changes["lines_added"], changes["lines_removed"]) == (1, 2, 2)
    assert changes["example"]["file"] == "src/util.js"
    assert changes["example"]["diff"].splitlines()[0] == "@@ -1,3 +1,3 @@"
    assert report["excluded_files"] == {"total": 1, "groups": [
        {"reason_or_pattern": "generated: header comment", "count": 1, "examples": ["src/gen.py"]}]}


def test_static_findings_in_the_reports(tmp_path):
    run = make_run(tmp_path)
    add_quality_findings(run)
    reader = SourceReader(project_of(run))
    security_area = security_items(run, reader)
    security = build_report(security_area, decisions_for(security_area), run).report
    assert security["statistics"]["input_findings"] == 9  # 6 of step 3, 3 of step 4
    assert security["statistics"]["static_findings_in_code_quality"] == 3
    quality_area = code_quality_items(run, reader)
    draft = build_report(quality_area, decisions_for(quality_area), run)
    stats = draft.report["statistics"]
    assert (stats["input_findings"], stats["lint_findings"], stats["static_findings"]) == (8, 5, 3)
    smell = next(group for group in draft.report["groups"] if group["rule_id"] == "python:S1192")
    assert smell["category"] == "maintainability" and smell["count"] == 2
    assert {"id": smell["group_id"], "label": "REAL", "tool": "sonarqube", "rule": "python:S1192",
            "category": "maintainability", "scope": "main", "severity": "warning", "count": 2,
            "files": smell["files"], "title": smell["title"], "reason": smell["reason"]} in draft.entries


def test_locations_by_file():
    assert locations_by_file([{"file": "a.py", "line": 3}, {"file": "a.py", "line": 9}, {"file": "b.py", "line": None},
                              {"file": "c.py", "line": 1}]) == [{"file": "a.py", "lines": [3, 9]},
                                                                {"file": "b.py", "lines": []},
                                                                {"file": "c.py", "lines": [1]}]


def test_patch_helpers():
    assert patch_stats(PATCH) == {"files_changed": 1, "lines_added": 2, "lines_removed": 2}
    example = patch_example(PATCH, limit=3)
    assert example == {"file": "src/util.js", "diff": "@@ -1,3 +1,3 @@\n-const a = 'x' + b\n+const a = `x${b}`;"}
    assert patch_example("") is None
    assert patch_sample(PATCH, 10_000).startswith("--- src/util.js\n@@")
    assert patch_sample(PATCH, 10) == ""


def test_test_report(tmp_path):
    run = make_run(tmp_path)
    area = test_items(run, SourceReader(project_of(run)))
    labels = {"T-001": "PROJECT", "F-0001": "NON_CRITICAL", "F-0002": "CRITICAL", "M-0001": "TEST_GAP"}
    report = build_report(area, decisions_for(area, labels), run).report
    kinds = [(entry["entry_id"], entry["kind"], entry["label"], entry["source_ids"]) for entry in report["entries"]]
    assert kinds == [("E-001", "failed_tests", "PROJECT", ["T-001"]),
                     ("E-002", "weakly_tested_file", "CRITICAL", ["F-0002"]),  # CRITICAL before NON_CRITICAL
                     ("E-003", "weakly_tested_file", "NON_CRITICAL", ["F-0001"]),
                     ("E-004", "surviving_mutant", "TEST_GAP", ["M-0001"])]
    stats = report["statistics"]
    assert stats["tests"] == {"passed": 1, "failed": 2, "error": 0, "skipped": 0}
    assert stats["mutation"][0]["score"] == 0.5 and stats["coverage"][0]["line_rate"] == 0.6


def test_validate_summary():
    assert validate_summary({"summary_text": "S", "change_types": ["a", ""]},
                            {"summary_text": "text", "change_types": "list"}) == {"summary_text": "S",
                                                                                  "change_types": ["a"]}
    assert validate_summary({"summary_text": ""}, {"summary_text": "text"}) is None
    assert validate_summary(None, {"summary_text": "text"}) is None


def summarize(draft, fake, **config):
    stats = SummaryStats()
    write_summary(FakeClient(fake), ReasoningConfig(**config), draft, language="English", stats=stats,
                  threat_model="Only src/ is shipped.")
    return stats


def test_the_summary_is_one_request_per_area(tmp_path):
    run = make_run(tmp_path)
    area = security_items(run, SourceReader(project_of(run)))
    draft = build_report(area, decisions_for(area, {"S-0003": "NOISE"}), run)
    fake = FakeOllama()
    stats = summarize(draft, fake)
    assert (stats.requests, stats.entries, stats.summary_missing) == (1, 4, False)
    assert draft.report["texts"] == {"summary_text": "summary_text text.", "run_notes": "run_notes text."}
    body = fake.requests[0][1]
    system, user = (message["content"] for message in body["messages"])
    assert "English" in system and "Only src/ is shipped." in system
    assert body["format"]["required"] == ["summary_text", "run_notes"]
    # The model sees the decisions with their reasons, but is not asked for the texts of the entries.
    assert "Reason for S-0001." in user and "Write the texts of each" not in user


def test_an_empty_summary_is_asked_again_then_stays_empty(tmp_path):
    run = make_run(tmp_path)
    area = security_items(run, SourceReader(project_of(run)))
    draft = build_report(area, decisions_for(area), run)
    fake = FakeOllama()
    fake.empty_summary = True
    stats = summarize(draft, fake, retries=2)
    assert [body["options"]["seed"] for _, body in fake.requests] == [42, 43, 44]
    assert stats.summary_missing and stats.invalid_answers == 3
    assert draft.report["texts"] == {"summary_text": None, "run_notes": None}


def test_summary_facts_are_shortened_to_fit_the_context(tmp_path):
    run = make_run(tmp_path)
    area = security_items(run, SourceReader(project_of(run)))
    decisions = decisions_for(area)
    decisions["S-0001"]["reason"] = "y" * 1000
    draft = build_report(area, decisions, run)
    assert max(len(entry["reason"]) for entry in draft.facts["real_entries"]) == 242  # 240 characters and " …"
    draft.facts["real_entries"] = [{"id": f"E-{index:03d}", "rule": "x" * 50} for index in range(2000)]
    fake = FakeOllama()
    summarize(draft, fake, num_ctx=4096, num_predict=1024)
    system, user = (message["content"] for message in fake.requests[-1][1]["messages"])
    facts = json.JSONDecoder().raw_decode(user, user.index("{\n"))[0]  # the prompt's text may follow the facts
    assert len(user) + len(system) <= (4096 - 1024) * 2.5
    assert facts["real_entries_left_out"] > 0


def quality_request(draft, **config):
    """The groups ({{ENTRIES}}) and facts ({{FACTS}}) the model got for the code quality summary."""
    fake = FakeOllama()
    summarize(draft, fake, **config)
    assert len(fake.requests) == 1
    system, user = (message["content"] for message in fake.requests[0][1]["messages"])
    assert len(user) + len(system) <= ReasoningConfig(**config).input_chars()
    decoder = json.JSONDecoder()
    groups, end = decoder.raw_decode(user, user.index("[\n"))
    return groups, decoder.raw_decode(user, user.index("{\n", end))[0]


def test_the_code_quality_summary_gets_titles_and_shortened_reasons(tmp_path):
    run = make_run(tmp_path)
    area = code_quality_items(run, SourceReader(project_of(run)))
    decisions = decisions_for(area, {"L-002": "NOISE"})
    decisions["L-001"] |= {"reason": "y" * 1000, "review_hint": "Check the import."}
    decisions["L-002"]["recommendation"] = None
    draft = build_report(area, decisions, run)
    texts = {group["source_ids"][0]: {key: group[key] for key in ("title", "reason", "recommendation", "review_hint")}
             for group in draft.report["groups"]}
    assert texts["L-001"] == {"title": "Title of L-001", "reason": "y" * 1000, "recommendation": "Fix L-001.",
                              "review_hint": "Check the import."}  # the report has them without the summary
    groups, facts = quality_request(draft)
    by_title = {group["title"]: group for group in groups}
    assert by_title["Title of L-001"]["reason"] == "y" * 240 + " …"  # shortened, as in the security summary
    assert not {"recommendation", "review_hint"} & {key for group in groups for key in group}
    assert by_title["Title of L-002"]["label"] == "NOISE"
    assert [group["id"] for group in groups] == [group["group_id"] for group in draft.report["groups"]]
    assert "real_groups" not in facts and facts["statistics"]["groups"] == len(groups)  # each group only once
    assert draft.report["texts"]["change_types"] == ["indentation"]


def many_groups(draft, real, filtered):
    texts = {"title": "A title", "reason": "y" * 240 + " …"}  # as build_quality shortens it
    draft.entries = [{"id": f"G-{index:03d}", "label": "REAL" if index < real else "NOISE", "rule": "x" * 20, **texts}
                     for index in range(real + filtered)]
    draft.facts["patch_sample"] = "p" * 30000
    return draft


@pytest.mark.parametrize("real, filtered, with_reason", [(15, 5, "all"), (90, 10, "some")])
def test_many_groups_the_most_important_ones_keep_their_reason(tmp_path, real, filtered, with_reason):
    run = make_run(tmp_path)
    area = code_quality_items(run, SourceReader(project_of(run)))
    groups, facts = quality_request(many_groups(build_report(area, decisions_for(area), run), real, filtered))
    assert len(groups) == real + filtered and "groups_left_out" not in facts
    assert all(group["title"] for group in groups)
    fields = ["reason" in group for group in groups]
    assert with_reason == ("all" if all(fields) else "some" if any(fields) else "none")
    assert fields == sorted(fields, reverse=True)  # the first groups, the most important ones
    assert len(facts["patch_sample"]) >= 1000


def test_too_many_groups_are_left_out_and_counted(tmp_path):
    run = make_run(tmp_path)
    area = code_quality_items(run, SourceReader(project_of(run)))
    groups, facts = quality_request(many_groups(build_report(area, decisions_for(area), run), 1000, 10))
    assert facts["groups_left_out"] == 1010 - len(groups) > 0
    assert groups[0]["id"] == "G-000" and sum(group["label"] == "NOISE" for group in groups) == 10

