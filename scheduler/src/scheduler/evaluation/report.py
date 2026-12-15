"""Step 6, reports: Python builds each area's report from the decisions, the reasoning model summarizes it.

Python turns the decisions into entries, counts, sorts and numbers them
(E-001, G-001), and computes the formatter statistics and the example diff
from changes.patch. The texts of an entry (title, reason, recommendation,
review hint) are those the reasoning model gave with its decision (decide.py).
Every input id ends up in exactly one entry's `source_ids`, or in those of the
findings the pre-filter dropped (`prefiltered`, security only).

In the security report, REAL findings of at least `security_single_severity`
([llm.input]) get an entry each; the other findings are grouped by rule (or
package) and label. A group shows the texts of its most severe finding
(`texts_from`); each finding keeps its own decision, texts and location in the
group's `findings`.

The reasoning model (/api/chat with a JSON schema) writes one answer per area:
the summary, notes on the run and the area's own texts (code quality: kinds of
formatter changes, unusual exclusions; test quality: assessments of the test
runs, the coverage and the mutation testing). It gets the statistics and the
entries with their titles and shortened reasons, not the complete answers of the
decisions; for code quality the groups come separately ({{ENTRIES}}), as many
as fit the context window. An answer that is not valid is asked again with
another seed, `retries` times; then the summary stays empty (`summary_missing`).
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from scheduler.evaluation.config import InputConfig, ReasoningConfig
from scheduler.evaluation.decide import ACTION_LABELS, TEXT_FIELDS, ask, record_exchange
from scheduler.evaluation.items import LINT_DIR, SEVERITY_RANK, AreaItems, highest, read_json
from scheduler.evaluation.ollama import Exchange, OllamaClient, answer_json, clean_text
from scheduler.evaluation.prefilter import DECIDED_BY as PREFILTER
from scheduler.evaluation.prefilter import NOISE
from scheduler.evaluation.prompts import render, report_prompt
from scheduler.evaluation.threat import NO_THREAT_MODEL

LABEL_ORDER = ("REAL", "PROJECT", "CRITICAL", "TEST_GAP", "ENVIRONMENT", "NON_CRITICAL", "POSSIBLY_EQUIVALENT",
               "LOW_VALUE", "FALSE_POSITIVE", "NOISE")
PROMPTS = {"security": "security_report", "code_quality": "quality_report", "test_quality": "test_report"}
# The context budget (chars_per_token) is in ReasoningConfig, the example and patch sizes in InputConfig.
PATCH_SAMPLE_LINES_PER_FILE = 30
EXCLUDED_EXAMPLES = 5
SAMPLE_LOCATIONS = 5
SUMMARY_LIST_MIN = 5
SUMMARY_REASON_CHARS = 240  # of an entry's reason in the facts for the summary
PATCH_SAMPLE_MIN = 2000  # the patch sample is not shortened below this many characters
LEFT_OUT_CHARS = 40  # room for `groups_left_out` in the facts


@dataclass
class SummaryStats:
    entries: int = 0
    requests: int = 0
    reused_requests: int = 0  # of these, answered by the log of an earlier evaluation (--resume)
    failed_requests: int = 0
    invalid_answers: int = 0
    duration_seconds: float = 0.0
    prompt_tokens: int = 0
    output_tokens: int = 0
    summary_missing: bool = False
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        return {"entries": self.entries, "requests": self.requests, "reused_requests": self.reused_requests,
                "failed_requests": self.failed_requests, "invalid_answers": self.invalid_answers,
                "duration_seconds": round(self.duration_seconds, 1), "prompt_tokens": self.prompt_tokens,
                "output_tokens": self.output_tokens, "summary_missing": self.summary_missing, "notes": self.notes}


@dataclass
class Draft:
    """A report before its summary: the structure with the texts of the decisions, and the facts to summarize."""

    report: dict
    facts: dict  # what the model sees for the summary
    summary_fields: dict[str, str]  # name -> "text" or "list"; filled into report["texts"]
    entries: list[dict] | None = None  # {{ENTRIES}} of the summary prompt; None: the entries are in the facts


# --- shared helpers ---


def label_rank(label: str) -> int:
    return LABEL_ORDER.index(label) if label in LABEL_ORDER else len(LABEL_ORDER)


def severity_rank(severity: str | None) -> int:
    return SEVERITY_RANK.get(severity or "", 0)


def by_severity(severities: list[str | None]) -> dict[str, int]:
    counts = Counter(severity or "unknown" for severity in severities)
    return dict(sorted(counts.items(), key=lambda entry: (-severity_rank(entry[0]), entry[0])))


def _decision(decisions: dict[str, dict], item_id: str, default: str) -> dict:
    return decisions.get(item_id) or {"label": default, "review": True, "decided_by": "missing"}


def _decision_fields(decision: dict) -> dict:
    """What an entry takes over from its decision, besides the label."""
    return {**{name: decision.get(name) for name in TEXT_FIELDS}, "review": bool(decision.get("review")),
            "decided_by": decision.get("decided_by")}


def _incomplete(entry: dict) -> bool:
    """Without a title and reason (no valid answer: the default label), or without a needed recommendation."""
    return not entry.get("title") or not entry.get("reason") \
        or (entry["label"] in ACTION_LABELS and not entry.get("recommendation"))


def _texts_for_summary(entry: dict) -> dict:
    """Title and shortened reason of an entry, for the summary facts."""
    reason = entry.get("reason") or ""
    if len(reason) > SUMMARY_REASON_CHARS:
        reason = reason[:SUMMARY_REASON_CHARS].rstrip() + " …"
    return {"title": entry.get("title"), "reason": reason or None}


def _without_empty(entry: dict) -> dict:
    return {key: value for key, value in entry.items() if value not in (None, "")}


def _label_counts(labels: list[str]) -> dict[str, int]:
    counts = Counter(labels)
    return dict(sorted(counts.items(), key=lambda entry: label_rank(entry[0])))


def _run_tools(tools: list[dict]) -> list[dict]:
    return [{"name": tool.get("name"), "version": tool.get("version"), "status": tool.get("status"),
             **({"manifest": tool["manifest"]} if tool.get("manifest") else {}),
             **({"language": tool["language"]} if tool.get("language") else {}),
             "notes": tool.get("notes") or []} for tool in tools]


# --- security ---


def _security_entry(item: dict, decision: dict) -> dict:
    """One finding of step 3 or 4 (with its duplicates) as a report entry."""
    data = item["data"]
    static = item["kind"] == "static"
    identifiers = data.get("advisories", [])
    also = data.get("also_reported_as", [])
    return {
        "label": decision["label"],
        "category": "static" if static else "dependency",
        "severity": data.get("severity"),
        "count": 1,
        "source_ids": [item["id"], *item.get("duplicates", [])],
        "tools": sorted({data["tool"], *(other.split(": ", 1)[0] for other in also)}) if static
        else data.get("tools", []),
        "identifiers": {
            "rule_ids": sorted({data.get("rule"), *(other.split(": ", 1)[-1] for other in also)} - {None})
            if static else [],
            "cwe": data.get("cwe", []),
            "cve": [identifier for identifier in identifiers if identifier.upper().startswith("CVE-")],
            "other": [identifier for identifier in identifiers if not identifier.upper().startswith("CVE-")],
        },
        "locations": [{"file": data.get("file"), "line": data.get("line")}] if static and data.get("file") else [],
        "scope": data.get("scope"),
        "package": None if static else {
            "name": data.get("package"), "ecosystem": data.get("ecosystem"),
            "installed_version": data.get("version"), "fixed_versions": data.get("fixed_versions", []),
            "manifests": data.get("manifests", []), "scope": data.get("scope"),
        },
        "message": data.get("message") if static else data.get("summary"),
        "url": data.get("url"),
        **_decision_fields(decision),
    }


def _security_group_key(item: dict, label: str) -> tuple:
    """Findings of the same rule (static analysis) or package (dependencies) with the same label form a group."""
    data = item["data"]
    if item["kind"] == "static":
        return ("static", data.get("tool"), data.get("rule"), label)
    return ("dependency", data.get("ecosystem"), data.get("package"), label)


def _security_group(members: list[tuple[dict, dict]], limits: InputConfig) -> dict:
    """Several findings of one group as one entry, with every finding and its own decision kept."""
    members = sorted(members, key=lambda member: (str(member[0]["data"].get("file") or ""),
                                                  member[0]["data"].get("line") or 0, member[0]["id"]))
    findings = [_security_entry(item, decision) for item, decision in members]
    first = findings[0]
    static = first["category"] == "static"
    severities = [finding["severity"] for finding in findings]
    decided_by = {finding["decided_by"] for finding in findings}
    review = sum(1 for finding in findings if finding["review"])
    messages = list(dict.fromkeys(finding["message"] for finding in findings if finding["message"]))
    locations = [location for finding in findings for location in finding["locations"]]
    # The texts of the most severe finding stand for the group; of several, the first one with texts.
    lead = max(findings, key=lambda finding: (finding["title"] is not None, severity_rank(finding["severity"])))
    return {
        "label": first["label"],
        "category": first["category"],
        "severity": highest(severities),
        "severities": by_severity(severities),
        "count": len(findings),
        "files": len({location["file"] for location in locations}),
        "source_ids": [source for finding in findings for source in finding["source_ids"]],
        "tools": sorted({tool for finding in findings for tool in finding["tools"]}),
        "identifiers": {key: sorted({value for finding in findings for value in finding["identifiers"][key] or []})
                        for key in ("rule_ids", "cwe", "cve", "other")},
        "locations": locations,
        "scope": None,
        "scopes": dict(Counter(finding["scope"] or "unknown" for finding in findings).most_common()),
        "package": None if static else {
            "name": first["package"]["name"], "ecosystem": first["package"]["ecosystem"],
            "installed_versions": sorted({finding["package"]["installed_version"] for finding in findings
                                          if finding["package"]["installed_version"]}),
            "fixed_versions": sorted({version for finding in findings
                                      for version in finding["package"]["fixed_versions"] or []}),
            "manifests": sorted({manifest for finding in findings
                                 for manifest in finding["package"]["manifests"] or []}),
        },
        "message": None,
        "messages": messages[:limits.group_messages],
        "url": None,
        **{name: lead[name] for name in ("title", "reason", "recommendation")},
        "texts_from": lead["source_ids"][0],
        "review": review > 0,
        "review_findings": review,
        "decided_by": decided_by.pop() if len(decided_by) == 1 else "mixed",
        "findings": [{key: value for key, value in finding.items() if key not in ("label", "category", "count")}
                     for finding in findings],
    }


def _prefiltered(dropped: list[tuple[dict, dict]]) -> dict:
    """The findings the pre-filter dropped, grouped by rule (or package): they get no decision and no entry."""
    groups: dict[tuple, list[tuple[dict, dict]]] = defaultdict(list)
    for item, decision in dropped:
        groups[_security_group_key(item, NOISE)].append((item, decision))
    rows = []
    for members in groups.values():
        findings = [(_security_entry(item, decision), decision["prefilter"]) for item, decision in members]
        first = findings[0][0]
        severities = [finding["severity"] for finding, _ in findings]
        rows.append({
            "category": first["category"], **_subject(first), "tools": first["tools"],
            "severity": highest(severities), "severities": by_severity(severities), "count": len(findings),
            "source_ids": [source for finding, _ in findings for source in finding["source_ids"]],
            "findings": [{"id": finding["source_ids"][0], "severity": finding["severity"],
                          "location": (finding["locations"] or [None])[0], "scope": finding["scope"],
                          "version": (finding["package"] or {}).get("installed_version"),
                          "probability": (verdict.get("probabilities") or {}).get(NOISE)}
                         for finding, verdict in findings],
        })
    rows.sort(key=lambda row: (-severity_rank(row["severity"]), -row["count"], row["source_ids"][0]))
    return {"count": len(dropped), "groups": rows}


def build_security(area: AreaItems, decisions: dict[str, dict], run_dir: Path, limits: InputConfig) -> Draft:
    """REAL findings of at least `security_single_severity` get an entry each; the others are grouped."""
    single_rank = severity_rank(limits.security_single_severity)
    entries: list[dict] = []
    labels: list[str] = []
    real_severities: list[str | None] = []
    dropped: list[tuple[dict, dict]] = []
    review = 0
    groups: dict[tuple, list[tuple[dict, dict]]] = defaultdict(list)
    for item in area.items:
        decision = _decision(decisions, item["id"], "REAL")
        labels += ["DUPLICATE"] * len(item.get("duplicates", []))
        if decision.get("decided_by") == PREFILTER:
            dropped.append((item, decision))
            continue
        labels.append(decision["label"])
        review += bool(decision.get("review"))
        if decision["label"] == "REAL":
            real_severities.append(item["data"].get("severity"))
        if decision["label"] in ACTION_LABELS and severity_rank(item["data"].get("severity")) >= single_rank:
            entries.append(_security_entry(item, decision))
        else:
            groups[_security_group_key(item, decision["label"])].append((item, decision))
    for members in groups.values():  # a group of one is an entry like any single finding
        entries.append(_security_entry(*members[0]) if len(members) == 1 else _security_group(members, limits))
    entries.sort(key=lambda entry: (label_rank(entry["label"]), -severity_rank(entry["severity"]), -entry["count"],
                                    entry["source_ids"][0]))
    report_entries = [{"entry_id": f"E-{number:03d}", **entry} for number, entry in enumerate(entries, start=1)]
    prefiltered = _prefiltered(dropped)
    statistics = {
        "input_findings": len(labels) + len(dropped),
        "prefiltered": len(dropped),  # dropped by the pre-filter (decision model); not in by_label
        "by_label": _label_counts(labels),
        "report_entries": len(report_entries),
        "groups": sum(1 for entry in report_entries if entry["count"] > 1),
        "single_severity": limits.security_single_severity,
        "real_by_severity": by_severity(real_severities),
        "review": review,
        # Findings of step 3 with another category than security, correctness or reliability: in code quality.
        "static_findings_in_code_quality": area.facts.get("static_in_code_quality", 0),
    }
    report = {
        "area": "security",
        "run": {
            "output_dir": str(run_dir),
            "scanned_target": area.facts.get("project"),
            "tools": _run_tools(area.facts.get("static_tools", []) + area.facts.get("dependency_tools", [])),
            "rulesets": area.facts.get("rulesets", []),
            "dependency_coverage": area.facts.get("coverage", []),
            "step_notes": area.notes,
        },
        "statistics": statistics,
        "entries": report_entries,
        "prefiltered": prefiltered,
    }
    facts = {
        "statistics": statistics,
        "tools": report["run"]["tools"],
        "dependency_coverage": area.facts.get("coverage", []),
        "notes": area.notes,
        "real_entries": [{"id": entry["entry_id"], "severity": entry["severity"], "category": entry["category"],
                          "count": entry["count"], **_subject(entry), **_texts_for_summary(entry)}
                         for entry in report_entries if entry["label"] == "REAL"],
        "filtered_entries": [{"id": entry["entry_id"], "label": entry["label"], "count": entry["count"],
                              **_subject(entry), **_texts_for_summary(entry)}
                             for entry in report_entries if entry["label"] != "REAL"],
    }
    if dropped:
        facts["dropped_by_prefilter"] = [{"count": row["count"], **_subject_of_row(row)}
                                         for row in prefiltered["groups"]]
    return Draft(report, facts, {"summary_text": "text", "run_notes": "text"})


def _subject(entry: dict) -> dict:
    """What a security entry is about, for the summary facts: its rules or its package."""
    if entry["package"]:
        return {"package": entry["package"]["name"]}
    return {"rules": entry["identifiers"]["rule_ids"]}


def _subject_of_row(row: dict) -> dict:
    return {key: row[key] for key in ("package", "rules") if key in row}


# --- code quality ---


def patch_stats(patch: str) -> dict:
    """Files, added and removed lines of a unified diff (only lines inside hunks count)."""
    files: list[str] = []
    added = removed = 0
    in_hunk = False
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            in_hunk = False
            match = re.match(r"diff --git a/(.*) b/(.*)$", line)
            files.append(match.group(2) if match else line[len("diff --git "):])
        elif line.startswith("@@"):
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            added += 1
        elif in_hunk and line.startswith("-"):
            removed += 1
    return {"files_changed": len(dict.fromkeys(files)), "lines_added": added, "lines_removed": removed}


def _hunks(patch: str) -> list[tuple[str, list[str]]]:
    """(file, lines of one hunk including its @@ header), in patch order."""
    hunks: list[tuple[str, list[str]]] = []
    file = None
    current: list[str] | None = None
    for line in patch.splitlines():
        if line.startswith("diff --git "):
            match = re.match(r"diff --git a/(.*) b/(.*)$", line)
            file = match.group(2) if match else None
            current = None
        elif line.startswith("@@") and file is not None:
            current = [line]
            hunks.append((file, current))
        elif current is not None and line[:1] in ("+", "-", " ", "\\"):
            current.append(line)
        elif current is not None and line == "":
            current.append(line)
    return hunks


def patch_example(patch: str, limit: int = InputConfig.diff_example_lines) -> dict | None:
    """The first hunk, at most `limit` lines, copied verbatim."""
    hunks = _hunks(patch)
    if not hunks:
        return None
    file, lines = hunks[0]
    return {"file": file, "diff": "\n".join(lines[:limit])}


def patch_sample(patch: str, limit: int) -> str:
    """The first hunk of as many files as fit `limit` bytes, for the kinds of change."""
    parts: list[str] = []
    size = 0
    seen: set[str] = set()
    for file, lines in _hunks(patch):
        if file in seen:
            continue
        seen.add(file)
        part = f"--- {file}\n" + "\n".join(lines[:PATCH_SAMPLE_LINES_PER_FILE])
        if size + len(part.encode()) > limit:
            break
        parts.append(part)
        size += len(part.encode()) + 1
    return "\n".join(parts)


def locations_by_file(locations: list[dict]) -> list[dict]:
    """[{"file", "line"}, ...] as [{"file", "lines": [...]}, ...], in the order of the files."""
    by_file: dict[str | None, list[int]] = {}
    for location in locations:
        lines = by_file.setdefault(location.get("file"), [])
        if location.get("line") is not None:
            lines.append(location["line"])
    return [{"file": file, "lines": lines} for file, lines in by_file.items()]


def excluded_groups(excluded: list[dict]) -> list[dict]:
    groups: dict[str, list[str]] = defaultdict(list)
    for entry in excluded:
        if isinstance(entry, dict):
            groups[str(entry.get("reason") or "no reason given")].append(str(entry.get("file")))
    return [{"reason_or_pattern": reason, "count": len(files), "examples": files[:EXCLUDED_EXAMPLES]}
            for reason, files in sorted(groups.items(), key=lambda entry: (-len(entry[1]), entry[0]))]


def build_quality(area: AreaItems, decisions: dict[str, dict], run_dir: Path, limits: InputConfig) -> Draft:
    groups = []
    for item in area.items:
        decision = _decision(decisions, item["id"], "REAL")
        data = item["data"]
        groups.append({
            "label": decision["label"],
            "tool": data.get("tool"),
            "rule_id": data.get("rule"),
            "category": data.get("category"),  # static analysis only: the tool's classification
            "language": data.get("language"),
            "scope": data.get("scope"),
            "severity": data.get("severity"),
            "count": data.get("count", 0),
            "files": data.get("files", 0),
            "fixed_by_the_tool": data.get("fixed_by_the_tool", 0),
            "source_ids": [item["id"]],
            "sample_locations": [{"file": sample.get("file"), "line": sample.get("line")}
                                 for sample in data.get("samples", [])][:SAMPLE_LOCATIONS],
            "locations": locations_by_file(item.get("locations", [])),
            "messages": data.get("messages", []),
            **_decision_fields(decision),
        })
    groups.sort(key=lambda group: (label_rank(group["label"]), -severity_rank(group["severity"]), -group["count"],
                                   group["source_ids"][0]))
    report_groups = [{"group_id": f"G-{number:03d}", **group} for number, group in enumerate(groups, start=1)]

    patch_path = run_dir / LINT_DIR / "changes.patch"
    patch = patch_path.read_text(encoding="utf-8", errors="replace") if patch_path.is_file() else ""
    step_summary = read_json(run_dir / LINT_DIR / "summary.json", {})
    changed_by = sorted({str(tool.get("tool")) for tool in step_summary.get("tools", []) if tool.get("changed_files")})
    excluded = read_json(run_dir / LINT_DIR / "excluded-files.json", [])
    findings_by_label: Counter = Counter()
    real_by_severity: Counter = Counter()
    for group in report_groups:
        findings_by_label[group["label"]] += group["count"]
        if group["label"] == "REAL":
            real_by_severity[group["severity"] or "unknown"] += group["count"]
    statistics = {
        "input_findings": area.facts.get("input_findings", 0),
        "lint_findings": area.facts.get("lint_findings", 0),
        "static_findings": area.facts.get("static_findings", 0),
        "exact_duplicates": area.facts.get("exact_duplicates", 0),
        "groups": len(report_groups),
        "groups_by_label": _label_counts([group["label"] for group in report_groups]),
        "findings_by_label": dict(sorted(findings_by_label.items(), key=lambda entry: label_rank(entry[0]))),
        "real_findings_by_severity": dict(sorted(real_by_severity.items(),
                                                 key=lambda entry: (-severity_rank(entry[0]), entry[0]))),
        "review": sum(1 for group in report_groups if group["review"]),
    }
    report = {
        "area": "code_quality",
        "run": {
            "output_dir": str(run_dir),
            "scanned_target": area.facts.get("project"),
            "tools": _run_tools(area.facts.get("tools", [])),
            "step_notes": area.notes,
        },
        "statistics": statistics,
        "groups": report_groups,
        "formatter_changes": {
            "tools": changed_by,
            **patch_stats(patch),
            "files_changed_by_the_tools": len(area.facts.get("changed_files", [])),
            "files_created_by_the_tools": len(area.facts.get("created_files", [])),
            "example": patch_example(patch, limits.diff_example_lines),
        },
        "excluded_files": {"total": len(excluded), "groups": excluded_groups(excluded)},
    }
    facts = {
        "statistics": statistics,
        "tools": report["run"]["tools"],
        "notes": area.notes,
        "formatter_changes": {key: value for key, value in report["formatter_changes"].items() if key != "example"},
        "excluded_files": report["excluded_files"],
        "patch_sample": patch_sample(patch, limits.patch_sample_kib * 1024),
    }
    # What the summary sees of each group: its facts, its title and its shortened reason.
    entries = [_without_empty({"id": group["group_id"], "label": group["label"], "tool": group["tool"],
                               "rule": group["rule_id"], "category": group["category"], "scope": group["scope"],
                               "severity": group["severity"], "count": group["count"], "files": group["files"],
                               **_texts_for_summary(group)}) for group in report_groups]
    return Draft(report, facts, {"summary_text": "text", "run_notes": "text", "change_types": "list",
                                 "excluded_notes": "text"}, entries)


# --- test quality ---

TEST_KINDS = {"test_failure": "failed_tests", "weak_file": "weakly_tested_file", "mutant": "surviving_mutant"}
TEST_KIND_ORDER = ("failed_tests", "weakly_tested_file", "surviving_mutant")


def build_tests(area: AreaItems, decisions: dict[str, dict], run_dir: Path, limits: InputConfig) -> Draft:
    defaults = {"test_failure": "PROJECT", "weak_file": "CRITICAL", "mutant": "TEST_GAP"}
    rows = []
    for item in area.items:
        decision = _decision(decisions, item["id"], defaults[item["kind"]])
        data = {key: value for key, value in item["data"].items() if key not in ("kind", "declarations")}
        rows.append({
            "label": decision["label"],
            "kind": TEST_KINDS[item["kind"]],
            "suite": data.get("suite"),
            "file": data.get("file"),
            "source_ids": [item["id"]],
            "details": {key: value for key, value in data.items() if key not in ("suite", "file")},
            **_decision_fields(decision),
        })
    rows.sort(key=lambda row: (TEST_KIND_ORDER.index(row["kind"]), label_rank(row["label"]), row["source_ids"][0]))
    entries = [{"entry_id": f"E-{number:03d}", **row} for number, row in enumerate(rows, start=1)]

    facts_in = area.facts
    runs = facts_in.get("runs", [])
    totals = Counter()
    for run in runs:
        totals.update(run.get("counts") or {})
    statistics = {
        "suites": len(facts_in.get("suites", [])),
        "suites_with_tests": sum(1 for suite in facts_in.get("suites", []) if suite.get("tests_found")),
        "tests": dict(totals),
        "failed_test_groups": _label_counts([entry["label"] for entry in entries if entry["kind"] == "failed_tests"]),
        "weakly_tested_files": _label_counts([entry["label"] for entry in entries
                                              if entry["kind"] == "weakly_tested_file"]),
        "surviving_mutants": _label_counts([entry["label"] for entry in entries
                                            if entry["kind"] == "surviving_mutant"]),
        "coverage": [{key: run.get(key) for key in ("suite", "tool", "status", "line_rate", "branch_rate",
                                                     "files", "files_not_loaded")}
                     for run in facts_in.get("coverage", [])],
        "mutation": [{key: run.get(key) for key in ("suite", "tool", "status", "score", "counts", "sampled", "files",
                                                     "candidate_files")}
                     for run in (facts_in.get("mutation") or {}).get("runs", [])],
        "review": sum(1 for entry in entries if entry["review"]),
    }
    report = {
        "area": "test_quality",
        "run": {
            "output_dir": str(run_dir),
            "scanned_target": facts_in.get("project"),
            "suites": facts_in.get("suites", []),
            "network": facts_in.get("network"),
            "runs": runs,
            "differences_to_head": facts_in.get("differences_to_head", []),
            "coverage": facts_in.get("coverage", []),
            "mutation": facts_in.get("mutation"),
            "errors": facts_in.get("errors", []),
            "step_notes": area.notes,
        },
        "statistics": statistics,
        "entries": entries,
    }
    facts = {
        "statistics": statistics,
        "suites": facts_in.get("suites", []),
        "detection": facts_in.get("detection", {}),
        "tests_ran_with_network": facts_in.get("network"),
        "runs": [{key: run.get(key) for key in ("suite", "tool", "status", "counts", "notes")} for run in runs],
        "differences_to_head": [{key: value for key, value in difference.items() if key != "tests"}
                                | {"tests": len(difference.get("tests") or [])}
                                for difference in facts_in.get("differences_to_head", [])],
        "mutation_settings": {key: value for key, value in (facts_in.get("mutation") or {}).items() if key != "runs"},
        "errors": facts_in.get("errors", []),
        "notes": area.notes,
        "entries": [{"id": entry["entry_id"], "kind": entry["kind"], "label": entry["label"],
                     "file": entry.get("file"), **_texts_for_summary(entry)} for entry in entries],
    }
    return Draft(report, facts, {"summary_text": "text", "run_notes": "text", "tests_assessment": "text",
                                 "coverage_assessment": "text", "mutation_assessment": "text"})


BUILDERS: dict[str, Callable[[AreaItems, dict, Path, InputConfig], Draft]] = {
    "security": build_security, "code_quality": build_quality, "test_quality": build_tests}


def build_report(area: AreaItems, decisions: dict[str, dict], run_dir: Path,
                 limits: InputConfig = InputConfig()) -> Draft:
    """The report without its summary."""
    draft = BUILDERS[area.area](area, decisions, run_dir, limits)
    draft.report["texts_missing"] = sum(1 for entry in entry_list(draft.report) if _incomplete(entry))
    draft.report["texts"] = {name: None for name in draft.summary_fields}
    return draft


def entry_list(report: dict) -> list[dict]:
    return report.get("entries") if "entries" in report else report.get("groups", [])


# --- the summary by the reasoning model ---


def write_summary(client: OllamaClient, config: ReasoningConfig, draft: Draft, *, language: str,
                  stats: SummaryStats, threat_model: str = "",
                  log: Callable[[Exchange], None] = lambda exchange: None) -> None:
    """Fills the report's `texts` and `stats`, also as far as it got when Ollama stops answering."""
    stats.entries = len(entry_list(draft.report))
    stats.summary_missing = True
    prompt = report_prompt(PROMPTS[draft.report["area"]])
    # {{THREAT_MODEL}}: only the security prompt has it.
    system = render(prompt["System"], REPORT_LANGUAGE=language, THREAT_MODEL=threat_model or NO_THREAT_MODEL)
    facts, entries = draft.facts, {}
    if draft.entries is not None:
        entries = {"ENTRIES": ""}
    budget = config.input_chars() - len(system) - len(render(prompt["Summary"], FACTS="", **entries))
    if draft.entries is not None:
        other = {**facts, "patch_sample": (facts.get("patch_sample") or "")[:PATCH_SAMPLE_MIN]}
        shown, left_out = _fit_entries(draft.entries, budget - len(_json(other)) - LEFT_OUT_CHARS)
        entries = {"ENTRIES": _entries_text(shown)}
        budget -= len(entries["ENTRIES"])
        if left_out:
            facts = {**facts, "groups_left_out": left_out}
    user = render(prompt["Summary"], FACTS=_json(_fit(facts, budget, stats)), **entries)
    schema = {"type": "object",
              "properties": {name: ({"type": "array", "items": {"type": "string"}} if kind == "list"
                                    else {"type": "string"}) for name, kind in draft.summary_fields.items()},
              "required": list(draft.summary_fields)}
    for attempt in range(config.retries + 1):
        exchange = ask(client, config, system, user, schema, attempt)
        log(exchange)
        record_exchange(stats, exchange)
        if exchange.response is None:
            continue
        texts = validate_summary(answer_json(exchange), draft.summary_fields)
        if texts is not None:
            draft.report["texts"] = texts
            stats.summary_missing = False
            return
        stats.invalid_answers += 1  # no JSON (e.g. cut off at num_predict), or an empty summary


def _json(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, indent=1)


def _entries_text(entries: list[dict]) -> str:
    """One entry per line: shorter than indented JSON."""
    return "[\n" + ",\n".join(json.dumps(entry, ensure_ascii=False) for entry in entries) + "\n]"


def _fit_entries(entries: list[dict], budget: int) -> tuple[list[dict], int]:
    """The entries (title and shortened reason) as far as they fit, and how many had to be left out.

    Every entry gets at least its title. The rest of the budget goes to the reasons of the entries in their order, the
    most important first. If not even the titles fit, the last entries (lowest severity, fewest findings) of the more
    numerous kind (REAL or filtered) are left out.
    """
    shown = [_without_empty({**entry, "reason": None}) for entry in entries]
    size = len(_entries_text(shown))
    if size <= budget:
        for index, entry in enumerate(entries):
            more = len(_entries_text([entry])) - len(_entries_text([shown[index]]))
            if size + more > budget:
                break
            shown[index], size = entry, size + more
        return shown, 0
    real = [entry for entry in shown if entry["label"] == "REAL"]
    filtered = [entry for entry in shown if entry["label"] != "REAL"]
    while len(_entries_text(real + filtered)) > budget:
        longer = max(real, filtered, key=len)
        if len(longer) <= SUMMARY_LIST_MIN:
            break
        del longer[-max(1, len(longer) // 10):]
    return real + filtered, len(entries) - len(real) - len(filtered)


def _fit(facts: dict, budget: int, stats: SummaryStats) -> dict:
    """Shorten the longest lists (and the patch sample) until the summary request fits the context window."""
    facts = json.loads(json.dumps(facts))
    while len(_json(facts)) > budget:
        sample = facts.get("patch_sample") or ""
        lists = [(len(value), key) for key, value in facts.items()
                 if isinstance(value, list) and len(value) > SUMMARY_LIST_MIN]
        if len(sample) > PATCH_SAMPLE_MIN:
            facts["patch_sample"] = sample[: len(sample) // 2]
        elif lists:
            _, key = max(lists)
            kept = len(facts[key]) // 2
            facts[f"{key}_left_out"] = facts.get(f"{key}_left_out", 0) + len(facts[key]) - kept
            facts[key] = facts[key][:kept]
        else:
            stats.notes.append("the summary facts do not fit the context window; sent anyway")
            break
    return facts


def validate_summary(answer: dict | None, fields: dict[str, str]) -> dict | None:
    if answer is None:
        return None
    texts: dict[str, object] = {}
    for name, kind in fields.items():
        if kind == "list":
            value = answer.get(name)
            texts[name] = [text for text in (clean_text(entry) for entry in value) if text] \
                if isinstance(value, list) else []
        else:
            texts[name] = clean_text(answer.get(name))
    return texts if texts.get("summary_text") else None
