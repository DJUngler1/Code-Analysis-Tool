"""The final audit: audit.md and audit.json in the run folder.

Built by Python alone from run.json, the summary.json of steps 2 to 6 and the
report.json of each area of step 6. Tables, numbers and order come from the
reports; the texts the reasoning model wrote are used as written. Headings
are German when [llm] report_language is German, English otherwise. Findings
the pre-filter dropped are listed on their own (security). The review list has
every decision the reasoning model gave a review hint for, and those without a
valid answer (default label).

The audit is the part of the results that may be passed on. It names the
findings of OpenGrep by CWE and OWASP, without the id and message of their
rule: the rule sets may not be passed on, not even in part (Semgrep Rules
License v1.0: "including any portion of those rules"). Ids and messages stay in
step3-static-analysis/findings.json and the reports of step 6. The texts of the
reasoning model are used as written; its prompts must keep them free of rule
ids and messages (TODO in the prompts).

Runs at the end of step 6, and on its own for an evaluated run folder:
    python -m scheduler.evaluation.audit <run folder>
Evaluations of earlier versions of the tool (with a re-check or labels by the
decision model) are refused: their audit would be overwritten with one that
lacks their texts.
"""

from __future__ import annotations

import copy
import json
import re
import sys
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from scheduler.evaluation.items import DEPENDENCIES_DIR, EVALUATION_DIR, LINT_DIR, STATIC_DIR, TESTS_DIR, read_json
from scheduler.evaluation.report import locations_by_file
from scheduler.evaluation.threat import run_threat_model

STEP_DIR = EVALUATION_DIR
AREAS = ("security", "code_quality", "test_quality")
STEPS = ((2, LINT_DIR), (3, STATIC_DIR), (4, DEPENDENCIES_DIR), (5, TESTS_DIR), (6, STEP_DIR))
MODEL_ROLES = ("prefilter", "reasoning")
AUDIT_MD = "audit.md"
AUDIT_JSON = "audit.json"
# Tools whose rules the audit names only by CWE and OWASP (see the module docstring).
UNNAMED_RULE_TOOLS = frozenset({"opengrep"})

TEXTS = {
    "en": {
        "title": "Code analysis audit", "overview": "1. Overview", "key_figures": "2. Key figures",
        "security": "3. Security", "code_quality": "4. Code quality", "test_quality": "5. Test quality",
        "review": "6. Review list", "method": "7. Method and limits",
        "project": "Project", "commit": "Commit", "analysed": "Analysed", "languages": "Languages",
        "models": "Models", "step": "Step", "status": "Status", "complete": "complete", "incomplete": "incomplete",
        "not_run": "not run", "steps": {2: "2 – linters and formatters", 3: "3 – static code analysis",
                                        4: "4 – dependencies", 5: "5 – tests", 6: "6 – LLM evaluation"},
        "prefilter_model": "pre-filter", "reasoning_model": "decisions and summaries",
        "not_evaluated": "Not evaluated.", "limits": "Limits of this run", "id": "Id", "severity": "Severity",
        "title_col": "Title", "location": "Location / package", "recommendation": "Recommendation",
        "label": "Label", "reason": "Reason", "real_findings": "REAL findings", "filtered": "Filtered",
        "real_groups": "REAL groups", "tool_rule": "Tool / rule", "scope": "Scope", "findings": "Findings",
        "where": "Where", "more": "more",
        "group_locations": "{id} – {rule}: {count} {findings_word} in {files} {files_word}",
        "finding_words": ("finding", "findings"), "file_words": ("file", "files"),
        "locations_of_real_groups": "Locations of the REAL groups",
        "locations_of_filtered_groups": "Locations of the filtered groups",
        "group_findings": "{id} – {subject}: {count} {findings_word}",
        "formatter_changes": "Formatter changes", "excluded": "Excluded files", "tools": "Tools",
        "files_changed": "files changed", "kinds": "Kinds of change", "example": "Example",
        "count": "Count", "examples": "Examples", "suite": "Suite", "tool": "Tool",
        "tests": "Test runs", "coverage": "Coverage", "mutation": "Mutation testing", "lines": "Lines",
        "branches": "Branches", "score": "Score", "files": "Files", "sample": "sample", "all_files": "all files",
        "critical_files": "Critical files with little or no test coverage", "file": "File",
        "project_failures": "Failed tests, cause in the project", "test_gaps": "Changes no test detects, TEST_GAP",
        "other_entries": "Other entries", "area": "Area", "hint": "Review hint",
        "no_answer": "No valid answer of the reasoning model; the label is the default.",
        "no_review": "Nothing to review.",
        "example_of_group": "{location}: {reason}",
        "prefiltered": "Dropped by the pre-filter",
        "prefiltered_intro": "The decision model ({model}) was sure that these findings are noise according to the "
                             "threat model (probability of at least {probability}). The reasoning model did not "
                             "see them.",
        "rule_package": "Rule / package", "prefiltered_findings": "{subject}: {count} {findings_word}",
        "probability": "Probability of NOISE",
        "security_line": "Security: {real} REAL findings{severity} of {total} findings; {filtered} filtered"
                         "{prefiltered}, {duplicates} duplicates merged.",
        "security_prefiltered": ", {count} dropped by the pre-filter",
        "security_moved": " {moved} findings of the static code analysis are in code quality (category neither "
                          "security, correctness nor reliability).",
        "quality_line": "Code quality: {real_groups} REAL groups with {real} findings of {total} findings "
                     "({groups} groups{static}); the formatters changed {files} files (+{added} / −{removed} lines).",
        "quality_static": "; {count} findings from the static code analysis",
        "tests_line": "Tests: {counts}.",
        "coverage_line": "Line coverage: {values}.", "mutation_line": "Mutation score: {values}.",
        "review_line": "To review: {hints} decisions with a review hint, {defaults} without a valid answer.",
        "no_tests": "no test ran",
        "method_labels": "The labels and their reasons come from local language models and can be wrong. Decisions "
                         "with a review hint or without a valid answer are in the review list.",
        "prefilter_line": "Pre-filter ([llm.prefilter]): the decision model judged the security findings by the "
                          "threat model alone, without their code; dropped from a probability of {probability} for "
                          "NOISE.",
        "prefilter_off": "Pre-filter ([llm.prefilter]): off; the reasoning model decided every finding.",
        "prefilter_skipped": "Pre-filter ([llm.prefilter]): skipped, there was no threat model to judge by.",
        "texts_missing": "{count} entries have no reason, title or recommendation (the reasoning model gave no "
                         "valid answer).",
        "excerpt_calls": "Code of the security findings: the function with the finding (up to 3 lines after it) and "
                         "the functions called there, also in other files, {depth} levels deep; at most {chars} "
                         "characters{comments}.",
        "excerpt_lines": "Code of the security findings: {lines} lines before and after the finding; at most "
                         "{chars} characters{comments}.",
        "excerpt_no_comments": ", without comments",
        "skipped": "skipped", "settings": "Settings",
        "requests_reused": "{reused} of {requests} requests were answered by the log of an earlier evaluation "
                           "(--resume): the same request to the same model.",
        "threat_model_line": "Threat model ({source}, SHA-256 {sha}): used for the security decisions"
                             "{shortened}.",
        "threat_model_sources": {"project": "committed to the project", "results": "confirmed in the tool"},
        "threat_model_confirmed": " on {date}",
        "threat_model_shortened": " (shortened to {limit} of {chars} characters)",
        "threat_model_missing": "No threat model: the security decisions were made without one.",
        "threat_model_text": "Threat model",
        "weakness": "CWE / OWASP",
        "rules_unnamed": "Findings of {tools} are named by CWE and OWASP, without the id and message of their rule: "
                         "rule sets may not be passed on, not even in part. Ids and messages are in "
                         "step3-static-analysis/findings.json and the reports of step 6.",
    },
    "de": {
        "title": "Code-Analyse-Audit", "overview": "1. Überblick", "key_figures": "2. Kennzahlen",
        "security": "3. Sicherheit", "code_quality": "4. Codequalität", "test_quality": "5. Testqualität",
        "review": "6. Zu prüfen", "method": "7. Methode und Grenzen",
        "project": "Projekt", "commit": "Commit", "analysed": "Analysiert", "languages": "Sprachen",
        "models": "Modelle", "step": "Schritt", "status": "Status", "complete": "vollständig",
        "incomplete": "unvollständig", "not_run": "nicht gelaufen",
        "steps": {2: "2 – Linter und Formatter", 3: "3 – statische Codeanalyse", 4: "4 – Abhängigkeiten",
                  5: "5 – Tests", 6: "6 – LLM-Auswertung"},
        "prefilter_model": "Vorfilter", "reasoning_model": "Entscheidungen und Zusammenfassungen",
        "not_evaluated": "Nicht ausgewertet.", "limits": "Grenzen dieses Laufs", "id": "Id",
        "severity": "Schwere", "title_col": "Titel", "location": "Ort / Paket", "recommendation": "Empfehlung",
        "label": "Label", "reason": "Begründung", "real_findings": "REAL-Befunde", "filtered": "Herausgefiltert",
        "real_groups": "REAL-Gruppen", "tool_rule": "Werkzeug / Regel", "scope": "Bereich", "findings": "Befunde",
        "where": "Wo", "more": "weitere",
        "group_locations": "{id} – {rule}: {count} {findings_word} in {files} {files_word}",
        "finding_words": ("Befund", "Befunde"), "file_words": ("Datei", "Dateien"),
        "locations_of_real_groups": "Fundstellen der REAL-Gruppen",
        "locations_of_filtered_groups": "Fundstellen der herausgefilterten Gruppen",
        "group_findings": "{id} – {subject}: {count} {findings_word}",
        "formatter_changes": "Änderungen der Formatter", "excluded": "Ausgeschlossene Dateien",
        "tools": "Werkzeuge", "files_changed": "Dateien geändert", "kinds": "Art der Änderungen",
        "example": "Beispiel", "count": "Anzahl", "examples": "Beispiele", "suite": "Suite", "tool": "Werkzeug",
        "tests": "Testläufe", "coverage": "Testabdeckung", "mutation": "Mutationstests", "lines": "Zeilen",
        "branches": "Zweige", "score": "Score", "files": "Dateien", "sample": "Stichprobe",
        "all_files": "alle Dateien",
        "critical_files": "Kritische Dateien mit wenig oder keiner Testabdeckung", "file": "Datei",
        "project_failures": "Fehlgeschlagene Tests, Ursache im Projekt",
        "test_gaps": "Änderungen, die kein Test erkennt, TEST_GAP", "other_entries": "Weitere Einträge",
        "area": "Bereich", "hint": "Prüfhinweis",
        "no_answer": "Keine gültige Antwort des Reasoning-Modells; das Label ist der Standard.",
        "no_review": "Nichts zu prüfen.",
        "example_of_group": "{location}: {reason}",
        "prefiltered": "Vom Vorfilter verworfen",
        "prefiltered_intro": "Das Entscheidungsmodell ({model}) war sich sicher, dass diese Befunde laut "
                             "Bedrohungsmodell Rauschen sind (Wahrscheinlichkeit mindestens {probability}). Das "
                             "Reasoning-Modell hat sie nicht gesehen.",
        "rule_package": "Regel / Paket", "prefiltered_findings": "{subject}: {count} {findings_word}",
        "probability": "Wahrscheinlichkeit für NOISE",
        "security_line": "Sicherheit: {real} REAL-Befunde{severity} von {total} Befunden; {filtered} "
                         "herausgefiltert{prefiltered}, {duplicates} Duplikate zusammengeführt.",
        "security_prefiltered": ", {count} vom Vorfilter verworfen",
        "security_moved": " {moved} Befunde der statischen Codeanalyse stehen unter Codequalität (Kategorie "
                          "weder security noch correctness noch reliability).",
        "quality_line": "Codequalität: {real_groups} REAL-Gruppen mit {real} von {total} Befunden ({groups} Gruppen"
                     "{static}); die Formatter änderten {files} Dateien (+{added} / −{removed} Zeilen).",
        "quality_static": "; {count} Befunde aus der statischen Codeanalyse",
        "tests_line": "Tests: {counts}.",
        "coverage_line": "Zeilenabdeckung: {values}.", "mutation_line": "Mutations-Score: {values}.",
        "review_line": "Zu prüfen: {hints} Entscheidungen mit Prüfhinweis, {defaults} ohne gültige Antwort.",
        "no_tests": "kein Test lief",
        "method_labels": "Die Labels und ihre Begründungen stammen von lokalen Sprachmodellen und können falsch "
                         "sein. Entscheidungen mit Prüfhinweis oder ohne gültige Antwort stehen in der Liste "
                         "„Zu prüfen“.",
        "prefilter_line": "Vorfilter ([llm.prefilter]): Das Entscheidungsmodell beurteilte die Sicherheitsbefunde "
                          "nur anhand des Bedrohungsmodells, ohne ihren Code; verworfen ab einer Wahrscheinlichkeit "
                          "von {probability} für NOISE.",
        "prefilter_off": "Vorfilter ([llm.prefilter]): aus; das Reasoning-Modell hat jeden Befund entschieden.",
        "prefilter_skipped": "Vorfilter ([llm.prefilter]): übersprungen, es gab kein Bedrohungsmodell als Maßstab.",
        "texts_missing": "Bei {count} Einträgen fehlt Begründung, Titel oder Empfehlung (das Reasoning-Modell gab "
                         "keine gültige Antwort).",
        "excerpt_calls": "Code der Sicherheitsbefunde: die Funktion mit dem Fund (bis 3 Zeilen danach) und die dort "
                         "aufgerufenen Funktionen, auch in anderen Dateien, {depth} Ebenen tief; höchstens "
                         "{chars} Zeichen{comments}.",
        "excerpt_lines": "Code der Sicherheitsbefunde: {lines} Zeilen vor und nach dem Fund; höchstens {chars} "
                         "Zeichen{comments}.",
        "excerpt_no_comments": ", ohne Kommentare",
        "skipped": "übersprungen", "settings": "Einstellungen",
        "requests_reused": "{reused} von {requests} Anfragen beantwortete das Protokoll einer früheren Auswertung "
                           "(--resume): dieselbe Anfrage an dasselbe Modell.",
        "threat_model_line": "Bedrohungsmodell ({source}, SHA-256 {sha}): genutzt für die Entscheidungen im Bereich "
                             "Sicherheit{shortened}.",
        "threat_model_sources": {"project": "im Projekt committet", "results": "im Tool bestätigt"},
        "threat_model_confirmed": " am {date}",
        "threat_model_shortened": " (gekürzt auf {limit} von {chars} Zeichen)",
        "threat_model_missing": "Kein Bedrohungsmodell: Die Entscheidungen im Bereich Sicherheit entstanden "
                                "ohne.",
        "threat_model_text": "Bedrohungsmodell",
        "weakness": "CWE / OWASP",
        "rules_unnamed": "Befunde von {tools} stehen mit CWE und OWASP, ohne ID und Meldung ihrer Regel: "
                         "Regelsammlungen dürfen nicht weitergegeben werden, auch nicht in Teilen. IDs und "
                         "Meldungen stehen in step3-static-analysis/findings.json und den Berichten von Schritt 6.",
    },
}


def language_of(report_language: str | None) -> str:
    name = (report_language or "").strip().lower()
    return "de" if name.startswith(("german", "deutsch")) or name in ("de", "de-de") else "en"


def write_audit(run_dir: Path, evaluation: dict | None = None) -> Path:
    """Write audit.md and audit.json; returns the path of audit.md."""
    evaluation = evaluation if evaluation is not None else read_json(run_dir / STEP_DIR / "summary.json", {})
    audit = build_audit(run_dir, evaluation)
    (run_dir / AUDIT_JSON).write_text(json.dumps(audit, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (run_dir / AUDIT_MD).write_text(render_markdown(audit), encoding="utf-8")
    return run_dir / AUDIT_MD


# --- data ---


def build_audit(run_dir: Path, evaluation: dict) -> dict:
    run = read_json(run_dir / "run.json", {})
    settings = evaluation.get("settings") or {}
    weaknesses = Weaknesses.of_run(run_dir)
    reports = {area: shareable(area, read_json(run_dir / STEP_DIR / area / "report.json", None), weaknesses)
               for area in AREAS}
    status = {area["area"]: area for area in evaluation.get("areas", [])}
    steps = []
    for number, folder in STEPS:
        summary = evaluation if number == 6 and evaluation else read_json(run_dir / folder / "summary.json", None)
        state = "not_run" if summary is None else ("complete" if summary.get("complete") else "incomplete")
        steps.append({"step": number, "status": state, "errors": (summary or {}).get("errors", [])})
    return {
        "project": run.get("project") or evaluation.get("project"),
        "commit": run.get("commit"),
        "started": run.get("started"),
        "languages": (run.get("languages") or {}).get("shares", {}),
        "language": language_of(settings.get("report_language")),
        "steps": steps,
        "models": evaluation.get("models", {}),
        "key_figures": key_figures(reports),
        "areas": {area: {"status": (status.get(area) or {}).get("status", "skipped"),
                         "notes": (status.get(area) or {}).get("notes", []),
                         "report": reports[area]} for area in AREAS},
        "review": review_list(reports),
        "threat_model": {"info": evaluation.get("threat_model"), "used": reports.get("security") is not None,
                         "text": run_threat_model(run_dir, 10**9)[0]},
        "method": {
            "settings": {key: settings.get(key) for key in ("report_language", "areas")} if settings else {},
            "prefilter": settings.get("prefilter"),
            "prefilter_ran": bool((status.get("security") or {}).get("prefilter")),
            "reasoning": settings.get("reasoning"),
            "reasoning_overrides": settings.get("reasoning_overrides") or {},
            "input": settings.get("input") or {},
            "requests": _requests(evaluation),
            "errors": evaluation.get("errors", []),
            "rules_unnamed": sorted(UNNAMED_RULE_TOOLS),
        },
    }


class Weaknesses:
    """CWE and OWASP of the findings of step 3 (findings.json), by finding id (S-0001) and by tool and rule."""

    def __init__(self, findings: list[dict]):
        self.by_id: dict[str, tuple[set[str], set[str]]] = {}
        self.by_rule: dict[tuple, tuple[set[str], set[str]]] = defaultdict(lambda: (set(), set()))
        for index, finding in enumerate(findings):
            cwe, owasp = cwe_ids(finding.get("cwe")), owasp_ids(finding.get("owasp"))
            self.by_id[f"S-{index + 1:04d}"] = (cwe, owasp)
            rule = self.by_rule[(finding.get("tool"), finding.get("rule"))]
            rule[0].update(cwe)
            rule[1].update(owasp)

    @classmethod
    def of_run(cls, run_dir: Path) -> "Weaknesses":
        findings = read_json(run_dir / STATIC_DIR / "findings.json", [])
        return cls(findings if isinstance(findings, list) else [])

    @staticmethod
    def _names(pairs: Iterable[tuple[set[str], set[str]]]) -> dict[str, list[str]]:
        pairs = list(pairs)
        return {"cwe": sorted({cwe for pair in pairs for cwe in pair[0]}, key=_number_order),
                "owasp": sorted({owasp for pair in pairs for owasp in pair[1]})}

    def of_ids(self, ids: Iterable[str]) -> dict[str, list[str]]:
        return self._names(self.by_id[source] for source in ids if source in self.by_id)

    def of_rule(self, tool: str | None, rule: str | None) -> dict[str, list[str]]:
        return self._names([self.by_rule[(tool, rule)]] if (tool, rule) in self.by_rule else [])


def cwe_ids(values: Iterable[str] | None) -> set[str]:
    """CWE-89 of "CWE-89: Improper Neutralization ..."; the names of CWE come from MITRE, not from a rule."""
    return _ids(values, r"CWE-\d+")


def owasp_ids(values: Iterable[str] | None) -> set[str]:
    """A03:2021 of "A03:2021 - Injection"."""
    return _ids(values, r"A\d{1,2}:\d{4}")


def _ids(values: Iterable[str] | None, pattern: str) -> set[str]:
    matches = (re.match(pattern, str(value), re.IGNORECASE) for value in values or [])
    return {match.group(0).upper() for match in matches if match}


def _number_order(cwe: str) -> tuple[int, str]:
    digits = re.sub(r"\D", "", cwe)
    return (int(digits) if digits else 0, cwe)


def unnamed(tools: Iterable[str] | None) -> bool:
    """Whether the audit leaves out the rule of a finding of these tools (a duplicate may come from several)."""
    return any(tool in UNNAMED_RULE_TOOLS for tool in tools or [])


def shareable(area: str, report: dict | None, weaknesses: Weaknesses) -> dict | None:
    """A copy of a report without the ids and messages of the rules of UNNAMED_RULE_TOOLS, with CWE and OWASP of
    every finding of step 3."""
    if not report:
        return report
    report = copy.deepcopy(report)
    if area == "security":
        for entry in report.get("entries", []):
            for finding in [entry, *(entry.get("findings") or [])]:
                if not finding.get("package"):  # a finding of step 3, not of a package
                    _shareable_static(finding, weaknesses)
        for group in (report.get("prefiltered") or {}).get("groups", []):
            if not group.get("package"):
                group.update(weaknesses.of_ids(group.get("source_ids") or []))
                if unnamed(group.get("tools")):
                    group["rules"] = []
    elif area == "code_quality":
        for group in report.get("groups", []):
            if unnamed([group.get("tool")]):
                group.update(weaknesses.of_rule(group.get("tool"), group.get("rule_id")))
                group["rule_id"] = None
                group["messages"] = []
    return report


def _shareable_static(finding: dict, weaknesses: Weaknesses) -> None:
    identifiers = finding.setdefault("identifiers", {})
    names = weaknesses.of_ids(finding.get("source_ids") or [])
    identifiers["cwe"] = sorted({*(identifiers.get("cwe") or []), *names["cwe"]}, key=_number_order)
    identifiers["owasp"] = names["owasp"]
    if unnamed(finding.get("tools")):
        identifiers["rule_ids"] = []
        finding["message"] = None
        if "messages" in finding:
            finding["messages"] = []


def _requests(evaluation: dict) -> dict[str, int]:
    """All requests of the evaluation, and how many of them an earlier evaluation had answered (--resume)."""
    phases = [area[name] for area in evaluation.get("areas", []) for name in ("prefilter", "decisions", "report")
              if area.get(name)]
    return {key: sum(phase.get(key, 0) for phase in phases) for key in ("requests", "reused_requests")}


def key_figures(reports: dict[str, dict | None]) -> dict:
    figures: dict[str, object] = {}
    security = reports.get("security")
    if security:
        stats = security["statistics"]
        labels = stats.get("by_label", {})
        figures["security"] = {
            "findings": stats.get("input_findings", 0),
            "real": labels.get("REAL", 0),
            "real_by_severity": stats.get("real_by_severity", {}),
            "filtered": labels.get("FALSE_POSITIVE", 0) + labels.get("NOISE", 0),
            "prefiltered": stats.get("prefiltered", 0),
            "duplicates": labels.get("DUPLICATE", 0),
            "static_in_code_quality": stats.get("static_findings_in_code_quality", 0),
        }
    quality = reports.get("code_quality")
    if quality:
        stats = quality["statistics"]
        changes = quality.get("formatter_changes", {})
        figures["code_quality"] = {
            "findings": stats.get("input_findings", 0),
            "static_findings": stats.get("static_findings", 0),
            "groups": stats.get("groups", 0),
            "real_groups": stats.get("groups_by_label", {}).get("REAL", 0),
            "real_findings": stats.get("findings_by_label", {}).get("REAL", 0),
            "files_changed": changes.get("files_changed", 0),
            "lines_added": changes.get("lines_added", 0),
            "lines_removed": changes.get("lines_removed", 0),
        }
    tests = reports.get("test_quality")
    if tests:
        stats = tests["statistics"]
        figures["test_quality"] = {
            "tests": stats.get("tests", {}),
            "coverage": {run["suite"]: run.get("line_rate") for run in stats.get("coverage", [])},
            "mutation_score": {run["suite"]: run.get("score") for run in stats.get("mutation", [])},
        }
    review = review_list(reports)
    figures["review"] = {"review_hints": sum(1 for entry in review if entry["review_hint"]),
                         "without_answer": sum(1 for entry in review if entry["without_answer"])}
    return figures


def entries_of(report: dict | None) -> list[dict]:
    if not report:
        return []
    return report.get("entries") if "entries" in report else report.get("groups", [])


def entry_id(entry: dict) -> str:
    return entry.get("entry_id") or entry.get("group_id") or "?"


def review_list(reports: dict[str, dict | None]) -> list[dict]:
    """The decisions to look at: with a review hint, or without a valid answer (default label)."""
    review = []
    for area in AREAS:
        for entry in entries_of(reports.get(area)):
            for finding in entry.get("findings") or [entry]:  # a security group keeps each finding's own decision
                if not finding.get("review"):
                    continue
                review.append({"area": area, "id": entry_id(entry), "finding": (finding.get("source_ids") or ["?"])[0],
                               "label": entry.get("label"), "title": finding.get("title"),
                               "location": _review_location(finding),
                               "without_answer": finding.get("decided_by") in ("default", "missing"),
                               "review_hint": finding.get("review_hint")})
    return review


# --- Markdown ---


def cell(value: object) -> str:
    if value is None or value == "":
        return "–"
    text = str(value).replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    return text


def table(headers: list[str], rows: list[list[object]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    lines += ["| " + " | ".join(cell(value) for value in row) + " |" for row in rows]
    return lines


def details(summary: str, lines: list[str]) -> list[str]:
    return ["<details>", f"<summary>{summary}</summary>", "", *lines, "", "</details>"]


def percent(value: float | None) -> str:
    return "–" if value is None else f"{value:.1%}"


def location(entry: dict) -> str:
    package = entry.get("package")
    if package:
        version = package.get("installed_version")
        return f"{package.get('name')}@{version}" if version else str(package.get("name"))
    locations = entry.get("locations") or ([{"file": entry.get("file")}] if entry.get("file") else [])
    if not locations:
        return "–"
    first = locations[0]
    return f"{first.get('file')}:{first['line']}" if first.get("line") else str(first.get("file"))


def weakness(names: dict) -> str:
    """CWE and OWASP of a finding or group, e.g. "CWE-89, A03:2021"; empty without them."""
    return ", ".join([*(names.get("cwe") or []), *(names.get("owasp") or [])])


def rule_text(tools: list[str], rules: list[str], names: dict) -> str:
    """Tools and rules; CWE and OWASP in place of the rules the audit leaves out."""
    named = ", ".join(rules) or weakness(names)
    return f"{', '.join(tools)} / {named}" if named else ", ".join(tools)


def tool_rule(group: dict) -> str:
    """Tool and rule of a code quality group; for static analysis also the tool's category."""
    text = rule_text([str(group.get("tool"))], [group["rule_id"]] if group.get("rule_id") else [], group)
    return f"{text} ({group['category']})" if group.get("category") else text


def where(group: dict, t: dict) -> str:
    """The first location of a code quality group and how many more there are."""
    locations = [{"file": entry.get("file"), "line": line} for entry in group.get("locations") or []
                 for line in (entry.get("lines") or [None])]
    locations = locations or group.get("sample_locations") or []  # reports written before the full list
    if not locations:
        return "–"
    first = locations[0]
    text = f"{first['file']}:{first['line']}" if first.get("line") else str(first.get("file") or "–")
    rest = max((group.get("count") or 0) - 1, len(locations) - 1)
    return f"{text} (+{rest} {t['more']})" if rest else text


def location_line(entry: dict) -> str:
    """One file of a group with its lines, for the list of locations."""
    lines = ", ".join(str(line) for line in entry.get("lines") or [])
    return f"- `{entry.get('file') or '–'}`" + (f": {lines}" if lines else "")


def render_markdown(audit: dict) -> str:
    t = TEXTS[audit["language"]]
    project = audit.get("project") or "?"
    lines = [f"# {t['title']}: {Path(project).name}", ""]
    lines += _overview(audit, t)
    lines += _key_figures(audit, t)
    lines += _security(audit, t)
    lines += _code_quality(audit["areas"]["code_quality"], t)
    lines += _test_quality(audit["areas"]["test_quality"], t)
    lines += _review(audit, t)
    lines += _method(audit, t)
    return "\n".join(lines).rstrip() + "\n"


def _overview(audit: dict, t: dict) -> list[str]:
    models = audit.get("models", {})
    model_text = ", ".join(f"{t[role + '_model']}: {models[role]['name']}" for role in MODEL_ROLES if role in models)
    languages = ", ".join(f"{language} {share:.0%}" for language, share in audit.get("languages", {}).items())
    lines = [f"## {t['overview']}", ""]
    lines += table(["", ""], [[t["project"], audit.get("project")], [t["commit"], (audit.get("commit") or "")[:12]],
                              [t["analysed"], audit.get("started")], [t["languages"], languages],
                              [t["models"], model_text]])
    lines.append("")
    lines += table([t["step"], t["status"]], [[t["steps"][step["step"]], t[step["status"]]]
                                              for step in audit["steps"]])
    return lines + [""]


def _key_figures(audit: dict, t: dict) -> list[str]:
    figures = audit["key_figures"]
    lines = [f"## {t['key_figures']}", ""]
    security = figures.get("security")
    if security:
        severity = ", ".join(f"{count} {name}" for name, count in security["real_by_severity"].items())
        lines.append("- " + t["security_line"].format(real=security["real"], total=security["findings"],
                                                      severity=f" ({severity})" if severity else "",
                                                      filtered=security["filtered"],
                                                      prefiltered=t["security_prefiltered"].format(
                                                          count=security["prefiltered"])
                                                      if security.get("prefiltered") else "",
                                                      duplicates=security["duplicates"])
                     + (t["security_moved"].format(moved=security["static_in_code_quality"])
                        if security.get("static_in_code_quality") else ""))
    quality = figures.get("code_quality")
    if quality:
        lines.append("- " + t["quality_line"].format(
            real_groups=quality["real_groups"], real=quality["real_findings"], total=quality["findings"],
            groups=quality["groups"], static=t["quality_static"].format(count=quality["static_findings"])
            if quality.get("static_findings") else "", files=quality["files_changed"],
            added=quality["lines_added"], removed=quality["lines_removed"]))
    tests = figures.get("test_quality")
    if tests:
        counts = ", ".join(f"{count} {outcome}" for outcome, count in tests["tests"].items() if count)
        lines.append("- " + t["tests_line"].format(counts=counts or t["no_tests"]))
        if tests["coverage"]:
            values = ", ".join(f"{suite} {percent(rate)}" for suite, rate in tests["coverage"].items())
            lines.append("- " + t["coverage_line"].format(values=values))
        if tests["mutation_score"]:
            values = ", ".join(f"{suite} {percent(score)}" for suite, score in tests["mutation_score"].items())
            lines.append("- " + t["mutation_line"].format(values=values))
    review = figures["review"]
    lines.append("- " + t["review_line"].format(hints=review["review_hints"], defaults=review["without_answer"]))
    return lines + [""]


def _area_intro(area: dict, t: dict, heading: str) -> tuple[list[str], dict | None]:
    lines = [f"## {heading}", ""]
    report = area.get("report")
    if not report:
        notes = " ".join(area.get("notes") or [])
        return lines + [f"{t['not_evaluated']} {notes}".strip(), ""], None
    texts = report.get("texts") or {}
    if texts.get("summary_text"):
        lines += [texts["summary_text"], ""]
    if texts.get("run_notes"):
        lines += [f"**{t['limits']}:** {texts['run_notes']}", ""]
    if report.get("texts_missing"):
        lines += [f"_{t['texts_missing'].format(count=report['texts_missing'])}_", ""]
    return lines, report


def _security(audit: dict, t: dict) -> list[str]:
    lines, report = _area_intro(audit["areas"]["security"], t, t["security"])
    if report is None:
        return lines
    entries = report.get("entries", [])
    real = [entry for entry in entries if entry["label"] == "REAL"]
    other = [entry for entry in entries if entry["label"] != "REAL"]
    lines += [f"### {t['real_findings']} ({_finding_count(real)})", ""]
    if real:
        lines += table([t["id"], t["severity"], t["findings"], t["weakness"], t["title_col"], t["location"],
                        t["reason"], t["recommendation"]],
                       [[entry["entry_id"], entry.get("severity"), entry.get("count") or 1,
                         weakness(entry.get("identifiers") or {}), entry.get("title"), security_where(entry, t),
                         _security_reason(entry, t), entry.get("recommendation")] for entry in real])
        lines.append("")
        lines += _security_locations(real, t["locations_of_real_groups"], t)
    if other:
        filtered = table([t["id"], t["label"], t["findings"], t["weakness"], t["title_col"], t["location"],
                          t["reason"]],
                         [[entry["entry_id"], entry["label"], entry.get("count") or 1,
                           weakness(entry.get("identifiers") or {}), entry.get("title"), security_where(entry, t),
                           _security_reason(entry, t)] for entry in other])
        lines += details(f"{t['filtered']} ({_finding_count(other)})",
                         filtered + [""] + _security_locations(other, t["locations_of_filtered_groups"], t))
        lines.append("")
    return lines + _prefiltered(report.get("prefiltered") or {}, audit, t)


def _security_reason(entry: dict, t: dict) -> str | None:
    """The reason of an entry; that of a group belongs to one of its findings, so its location comes first."""
    lead = next((finding for finding in entry.get("findings") or []
                 if entry.get("texts_from") in (finding.get("source_ids") or [])[:1]), None)
    if lead is None or not entry.get("reason"):
        return entry.get("reason")
    return t["example_of_group"].format(location=location(lead), reason=entry["reason"])


def _prefiltered(prefiltered: dict, audit: dict, t: dict) -> list[str]:
    """The findings the pre-filter dropped: one line per rule or package, and every finding as a list below."""
    if not prefiltered.get("count"):
        return []
    rows, lists = [], []
    for group in prefiltered["groups"]:
        findings, count = group["findings"], group["count"]
        subject = group.get("package") or rule_text(group["tools"], group.get("rules") or [], group)
        first = _prefiltered_place(findings[0])
        values = [finding["probability"] for finding in findings if finding["probability"] is not None]
        span = f"{min(values):.2f}" + (f"–{max(values):.2f}" if min(values) != max(values) else "") if values else None
        rows.append([subject, group.get("severity"), count,
                     f"{first} (+{count - 1} {t['more']})" if count > 1 else first, span])
        if count > 1:
            files = locations_by_file([finding["location"] for finding in findings if finding.get("location")])
            listed = [location_line(file) for file in files] or [f"- {_prefiltered_place(finding)} ({finding['id']})"
                                                                 for finding in findings]
            lists += details(t["prefiltered_findings"].format(subject=subject, count=count,
                                                              findings_word=t["finding_words"][1]), listed) + [""]
    intro = t["prefiltered_intro"].format(
        model=(audit["models"].get("prefilter") or {}).get("name", "?"),
        probability=(audit["method"].get("prefilter") or {}).get("min_probability", "?"))
    overview = table([t["rule_package"], t["severity"], t["findings"], t["where"], t["probability"]], rows)
    return details(f"{t['prefiltered']} ({prefiltered['count']})", [intro, "", *overview, "", *lists]) + [""]


def _prefiltered_place(finding: dict) -> str:
    place = finding.get("location") or {}
    if place.get("file"):
        return f"{place['file']}:{place['line']}" if place.get("line") else place["file"]
    return str(finding.get("version") or finding["id"])


def _finding_count(entries: list[dict]) -> int:
    return sum(entry.get("count") or 1 for entry in entries)


def security_where(entry: dict, t: dict) -> str:
    """The location or package of a security entry; for a group the first location and how many more."""
    package = entry.get("package")
    if package and "installed_versions" in package:  # a group of findings of one package
        versions = ", ".join(package["installed_versions"])
        return f"{package.get('name')}@{versions}" if versions else str(package.get("name"))
    text = location(entry)
    rest = (entry.get("count") or 1) - 1
    return f"{text} (+{rest} {t['more']})" if rest and not package else text


def _security_locations(entries: list[dict], heading: str, t: dict) -> list[str]:
    """Every finding of the security groups, as a collapsible list per group."""
    groups = [entry for entry in entries if (entry.get("count") or 1) > 1]
    if not groups:
        return []
    lines = [f"#### {heading}", ""]
    for entry in groups:
        count = entry["count"]
        if entry.get("package"):
            summary = t["group_findings"].format(id=entry["entry_id"], subject=entry["package"].get("name"),
                                                 count=count, findings_word=t["finding_words"][count != 1])
            listed = [advisory_line(finding) for finding in entry.get("findings") or []]
        else:
            files = locations_by_file(entry.get("locations") or [])
            identifiers = entry.get("identifiers") or {}
            summary = t["group_locations"].format(
                id=entry["entry_id"], rule=rule_text(entry.get("tools") or [], identifiers.get("rule_ids") or [],
                                                     identifiers), count=count,
                files=len(files), findings_word=t["finding_words"][count != 1],
                files_word=t["file_words"][len(files) != 1])
            listed = [location_line(file) for file in files]
        lines += details(summary, listed) + [""]
    return lines


def advisory_line(finding: dict) -> str:
    """One finding of a dependency group: its advisories, severity, installed and fixed versions."""
    identifiers = finding.get("identifiers") or {}
    names = ", ".join([*identifiers.get("other", []), *identifiers.get("cve", [])]) or finding["source_ids"][0]
    package = finding.get("package") or {}
    fixed = ", ".join(package.get("fixed_versions") or []) or "–"
    return f"- {names} ({finding.get('severity') or '–'}): {package.get('installed_version') or '?'} → {fixed}"


def _code_quality(area: dict, t: dict) -> list[str]:
    lines, report = _area_intro(area, t, t["code_quality"])
    if report is None:
        return lines
    groups = report.get("groups", [])
    real = [group for group in groups if group["label"] == "REAL"]
    other = [group for group in groups if group["label"] != "REAL"]
    lines += [f"### {t['real_groups']} ({len(real)})", ""]
    if real:
        lines += table([t["id"], t["severity"], t["tool_rule"], t["scope"], t["findings"], t["where"], t["title_col"],
                        t["reason"], t["recommendation"]],
                       [[group["group_id"], group.get("severity"), tool_rule(group), group.get("scope"),
                         group.get("count"), where(group, t), group.get("title"), group.get("reason"),
                         group.get("recommendation")] for group in real])
        lines.append("")
        listed = [group for group in real if group.get("locations")]
        if listed:
            lines += [f"#### {t['locations_of_real_groups']}", ""]
            for group in listed:
                count, files = group.get("count") or 0, len(group["locations"])
                summary = t["group_locations"].format(
                    id=group["group_id"], rule=tool_rule(group), count=count, files=files,
                    findings_word=t["finding_words"][count != 1], files_word=t["file_words"][files != 1])
                lines += details(summary, [location_line(entry) for entry in group["locations"]]) + [""]
    if other:
        lines += details(f"{t['filtered']} ({len(other)})",
                         table([t["id"], t["label"], t["tool_rule"], t["scope"], t["findings"], t["where"],
                                t["reason"]],
                               [[group["group_id"], group["label"], tool_rule(group), group.get("scope"),
                                 group.get("count"), where(group, t), group.get("reason")] for group in other]))
        lines.append("")
    changes = report.get("formatter_changes") or {}
    texts = report.get("texts") or {}
    lines += [f"### {t['formatter_changes']}", ""]
    lines.append(f"- {t['tools']}: {', '.join(changes.get('tools') or []) or '–'}; "
                 f"{changes.get('files_changed', 0)} {t['files_changed']} "
                 f"(+{changes.get('lines_added', 0)} / −{changes.get('lines_removed', 0)})")
    if texts.get("change_types"):
        lines.append(f"- {t['kinds']}: {', '.join(texts['change_types'])}")
    example = changes.get("example")
    if example:
        lines += ["", f"{t['example']} (`{example['file']}`):", "", "```diff", example["diff"], "```"]
    lines.append("")
    excluded = report.get("excluded_files") or {}
    if excluded.get("total"):
        lines += [f"### {t['excluded']} ({excluded['total']})", ""]
        lines += table([t["reason"], t["count"], t["examples"]],
                       [[group["reason_or_pattern"], group["count"], ", ".join(group["examples"])]
                        for group in excluded.get("groups", [])])
        lines.append("")
        if texts.get("excluded_notes"):
            lines += [texts["excluded_notes"], ""]
    return lines


def _test_quality(area: dict, t: dict) -> list[str]:
    lines, report = _area_intro(area, t, t["test_quality"])
    if report is None:
        return lines
    texts = report.get("texts") or {}
    run = report.get("run", {})
    lines += [f"### {t['tests']}", ""]
    if texts.get("tests_assessment"):
        lines += [texts["tests_assessment"], ""]
    if run.get("runs"):
        lines += table([t["suite"], t["tool"], t["status"], "passed", "failed", "error", "skipped"],
                       [[entry.get("suite"), entry.get("tool"), entry.get("status"),
                         *((entry.get("counts") or {}).get(outcome, 0)
                           for outcome in ("passed", "failed", "error", "skipped"))] for entry in run["runs"]])
        lines.append("")
    if run.get("coverage"):
        lines += [f"### {t['coverage']}", ""]
        if texts.get("coverage_assessment"):
            lines += [texts["coverage_assessment"], ""]
        lines += table([t["suite"], t["tool"], t["status"], t["lines"], t["branches"]],
                       [[entry.get("suite"), entry.get("tool"), entry.get("status"), percent(entry.get("line_rate")),
                         percent(entry.get("branch_rate"))] for entry in run["coverage"]])
        lines.append("")
    mutation = run.get("mutation") or {}
    if mutation.get("runs"):
        lines += [f"### {t['mutation']}", ""]
        if texts.get("mutation_assessment"):
            lines += [texts["mutation_assessment"], ""]
        lines += table([t["suite"], t["tool"], t["status"], t["score"], t["files"]],
                       [[entry.get("suite"), entry.get("tool"), entry.get("status"), percent(entry.get("score")),
                         f"{entry.get('files', 0)} ({t['sample'] if entry.get('sampled') else t['all_files']})"]
                        for entry in mutation["runs"]])
        lines.append("")
    entries = report.get("entries", [])
    sections = (("project_failures", "failed_tests", "PROJECT"), ("critical_files", "weakly_tested_file", "CRITICAL"),
                ("test_gaps", "surviving_mutant", "TEST_GAP"))
    shown = set()
    for heading, kind, label in sections:
        chosen = [entry for entry in entries if entry["kind"] == kind and entry["label"] == label]
        if not chosen:
            continue
        shown |= {entry["entry_id"] for entry in chosen}
        lines += [f"### {t[heading]} ({len(chosen)})", ""]
        lines += table([t["id"], t["file"] if kind != "failed_tests" else t["suite"], t["title_col"], t["reason"],
                        t["recommendation"]],
                       [[entry["entry_id"], _test_location(entry), entry.get("title"), entry.get("reason"),
                         entry.get("recommendation")] for entry in chosen])
        lines.append("")
    other = [entry for entry in entries if entry["entry_id"] not in shown]
    if other:
        lines += details(f"{t['other_entries']} ({len(other)})",
                         table([t["id"], t["label"], t["file"], t["title_col"], t["reason"]],
                               [[entry["entry_id"], entry["label"], _test_location(entry), entry.get("title"),
                                 entry.get("reason")] for entry in other]))
        lines.append("")
    return lines


def _test_location(entry: dict) -> str:
    if entry.get("file"):
        line = (entry.get("details") or {}).get("line")
        return f"{entry['file']}:{line}" if line else entry["file"]
    return str(entry.get("suite") or "–")


def _review_location(finding: dict) -> str:
    """Where a decision to review is: a location or package (security), the first location (code quality), a file
    or suite (tests)."""
    if finding.get("sample_locations"):
        return location({"locations": finding["sample_locations"]})
    return _test_location(finding) if finding.get("kind") else location(finding)


def _review(audit: dict, t: dict) -> list[str]:
    lines = [f"## {t['review']}", ""]
    review = audit["review"]
    if not review:
        return lines + [t["no_review"], ""]
    lines += table([t["area"], t["id"], t["label"], t["title_col"], t["where"], t["hint"]],
                   [[t[entry["area"]].split(". ", 1)[-1], entry["id"], entry["label"], entry.get("title"),
                     entry["location"], t["no_answer"] if entry["without_answer"] else entry.get("review_hint")]
                    for entry in review])
    return lines + [""]


def _threat_model(data: dict, t: dict) -> list[str]:
    """The threat model the security area used: one line, and its text as a collapsible block."""
    if not data.get("used"):
        return []
    info = data.get("info")
    if not info:
        return [f"- {t['threat_model_missing']}"]
    source = t["threat_model_sources"].get(info.get("source"), str(info.get("source") or "?"))
    if info.get("confirmed_at"):
        source += t["threat_model_confirmed"].format(date=info["confirmed_at"])
    shortened = (t["threat_model_shortened"].format(limit=info.get("limit"), chars=info.get("chars"))
                 if info.get("shortened") else "")
    line = t["threat_model_line"].format(source=source, sha=str(info.get("sha256") or "?")[:12], shortened=shortened)
    lines = [f"- {line}"]
    if data.get("text"):  # its headings as bold text, so they do not enter the audit's outline
        text = [re.sub(r"^#+\s*(.+)$", r"**\1**", line) for line in data["text"].splitlines()]
        lines += ["", *details(t["threat_model_text"], text), ""]
    return lines


def _excerpt(inputs: dict, audit: dict, t: dict) -> list[str]:
    """How the code of the security findings was chosen ([llm.input] security_excerpt)."""
    if not inputs or audit["areas"]["security"]["report"] is None:
        return []
    values = {"depth": inputs.get("call_depth"), "chars": inputs.get("code_chars"),
              "lines": inputs.get("code_context_lines"),
              "comments": t["excerpt_no_comments"] if inputs.get("strip_comments") else ""}
    key = "excerpt_calls" if inputs.get("security_excerpt") == "calls" else "excerpt_lines"
    return [f"- {t[key].format(**values)}"]


def _method(audit: dict, t: dict) -> list[str]:
    lines = [f"## {t['method']}", ""]
    for area in AREAS:
        report = audit["areas"][area]["report"]
        name = t[area].split(". ", 1)[-1]
        if report is None:
            lines.append(f"- {name}: {t['skipped']}. {' '.join(audit['areas'][area]['notes'])}".rstrip())
            continue
        tools = [f"{tool['name']} {tool.get('version') or ''}".strip() + (f" ({tool['status']})"
                                                                          if tool.get("status") != "ok" else "")
                 for tool in report.get("run", {}).get("tools", [])]
        if area == "test_quality":
            runs = report.get("run", {})
            tools = sorted({f"{entry.get('tool')}" for key in ("runs", "coverage") for entry in runs.get(key) or []}
                           | {f"{entry.get('tool')}" for entry in (runs.get("mutation") or {}).get("runs", [])})
        lines.append(f"- {name}: {', '.join(dict.fromkeys(tools)) or '–'}")
    models = audit.get("models", {})
    method = audit.get("method", {})
    for role in MODEL_ROLES:
        if role in models:
            settings = method.get(role) or {}
            options = ", ".join(f"{key} {value}" for key, value in settings.items()
                                if key not in ("model", "enabled") and value is not None)
            digest = (models[role].get("digest") or "").split(":")[-1][:12]
            lines.append(f"- {t['models']} ({t[role + '_model']}): {models[role]['name']}"
                         + (f" ({digest})" if digest else "") + (f"; {options}" if options else ""))
    if "reasoning" in models:
        for area, overrides in (method.get("reasoning_overrides") or {}).items():
            options = ", ".join(f"{key} {value}" for key, value in overrides.items())
            lines.append(f"- {t['models']} ({t['reasoning_model']}, {t[area].split('. ', 1)[-1]}): {options}")
    prefilter = method.get("prefilter")
    if prefilter and audit["areas"]["security"]["report"] is not None:
        lines.append("- " + (t["prefilter_off"] if not prefilter.get("enabled")
                             else t["prefilter_line"].format(probability=prefilter.get("min_probability"))
                             if method.get("prefilter_ran") else t["prefilter_skipped"]))
    requests = method.get("requests") or {}
    if requests.get("reused_requests"):
        lines.append("- " + t["requests_reused"].format(reused=requests["reused_requests"],
                                                         requests=requests["requests"]))
    lines += _excerpt(method.get("input") or {}, audit, t)
    lines += _threat_model(audit.get("threat_model") or {}, t)
    if method.get("rules_unnamed"):
        lines.append(f"- {t['rules_unnamed'].format(tools=', '.join(method['rules_unnamed']))}")
    lines.append(f"- {t['method_labels']}")
    for error in method.get("errors", []):
        lines.append(f"- {error}")
    return lines + [""]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m scheduler.evaluation.audit <run folder>")
        return 2
    run_dir = Path(args[0]).expanduser().resolve()
    if not (run_dir / STEP_DIR / "summary.json").is_file():
        print(f"{run_dir} has no {STEP_DIR}/summary.json: step 6 did not run there.")
        return 1
    settings = read_json(run_dir / STEP_DIR / "summary.json", {}).get("settings")
    if settings and "reasoning" not in settings:
        print(f"{run_dir} was evaluated by an earlier version of the tool, whose reports have another format; its "
              "audit stays as it is. Evaluate the run again with `code-analysis --evaluate` (that replaces its "
              "step 6 results; copy the folder first to keep them).")
        return 1
    print(write_audit(run_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
