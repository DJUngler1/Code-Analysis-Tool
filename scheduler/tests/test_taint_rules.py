"""Taint rules of step 3c: what the labels turn into."""

from __future__ import annotations

import json

from scheduler.taint.config import cwe_specs
from scheduler.taint.rules import Patterns, arguments, build, split_owner, write
from scheduler.taint.specify import Label


def label(language, cwe, owner, method, count, kind, args=()):
    return Label(language, cwe, owner, method, count, kind, tuple(args), "reason", 2, "a:1")


def patterns_of(entry) -> str:
    return json.dumps(entry)


def test_one_rule_per_language_and_cwe_with_the_sources_of_all_cwes():
    labels = [label("Java", "CWE-79", "javax.servlet.http.HttpServletRequest", "getParameter", 1, "source"),
              label("Java", "CWE-89", "java.sql.Statement", "executeQuery", 1, "sink", [0]),
              label("Java", "CWE-79", "java.io.PrintWriter", "println", 1, "sink", [0]),
              label("Java", "CWE-79", "org.owasp.encoder.Encode", "forHtml", 1, "sanitizer")]
    (rules,) = build(labels, cwe_specs(), interfile=True).values()
    assert [rule["id"] for rule in rules.taint] == ["java.cwe-79", "java.cwe-89"]
    sql = rules.taint[1]
    assert sql["mode"] == "taint" and sql["languages"] == ["java"] and sql["options"] == {"taint_interfile": True}
    assert sql["metadata"]["category"] == "security"
    assert sql["metadata"]["cwe"] == ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"]
    # The source was labelled for CWE-79 only, and is a source of CWE-89 too.
    assert "HttpServletRequest $RECV).getParameter(...)" in patterns_of(sql["pattern-sources"])
    (sink,) = sql["pattern-sinks"]
    assert sink["patterns"][-1] == {"focus-metavariable": "$A0"}
    assert "(java.sql.Statement $RECV).executeQuery($A0)" in patterns_of(sink)
    assert "pattern-sanitizers" not in sql and "Encode.forHtml" in patterns_of(rules.taint[0]["pattern-sanitizers"])
    assert sorted(rules.check_apis.values()) == sorted(item.signature for item in labels)
    assert all(rule["id"].startswith("check.java.") and "mode" not in rule for rule in rules.checks)


def test_no_rule_without_source_or_sink():
    labels = [label("Python", "CWE-78", "os", "system", 1, "sink", [0]),
              label("Rust", "CWE-78", "std::env", "var", 1, "source")]
    rule_sets = build(labels, cwe_specs(), interfile=False)
    assert rule_sets["Python"].taint == [] and rule_sets["Python"].notes == [
        "CWE-78: no source labelled for Python, no rule"]
    assert rule_sets["Rust"].taint == [] and rule_sets["Rust"].checks  # the check rule is still there


def test_without_interfile_the_option_is_left_out():
    labels = [label("Python", "CWE-78", "flask.request.args", "get", 1, "source"),
              label("Python", "CWE-78", "os", "system", 1, "sink", [0])]
    (rules,) = build(labels, cwe_specs(), interfile=False).values()
    assert "options" not in rules.taint[0]


def test_sink_arguments():
    assert arguments(2, ()) == ("...", [])
    assert arguments(3, (1,)) == ("$A0, $A1, ...", ["$A1"])
    assert arguments(1, (0,)) == ("$A0", ["$A0"])
    labels = [label("C#", "CWE-78", "System.Diagnostics.Process", "Start", 2, "sink", [0, 1]),
              label("C#", "CWE-78", "System.Console", "ReadLine", 0, "source"),
              label("C#", "CWE-89", "SqlCommand", "ExecuteReader", 0, "sink", ["this"])]
    (rules,) = build(labels, cwe_specs(), interfile=True).values()
    by_id = {rule["id"]: rule for rule in rules.taint}
    assert by_id["csharp.cwe-78"]["pattern-sinks"][0]["patterns"][-1] == {"focus-metavariable": ["$A0", "$A1"]}
    receiver = by_id["csharp.cwe-89"]["pattern-sinks"][0]["patterns"]
    assert receiver[-1] == {"focus-metavariable": "$RECV"}
    assert "Process.Start($A0, $A1)" in patterns_of(by_id["csharp.cwe-78"])  # simple name next to the full one


def test_patterns_per_language():
    python = Patterns("Python").forms("((sqlite3.connect()).cursor())", "execute", "$A0")
    text = patterns_of(python)
    assert "sqlite3.connect(...).cursor(...).execute($A0)" in text
    assert "$RECV_IN = sqlite3.connect(...)" in text and "$RECV = $RECV_IN.cursor(...)" in text
    assert {"pattern": "eval($A0)"} in Patterns("Python").forms("builtins", "eval", "$A0")
    js = patterns_of(Patterns("JavaScript").forms("js-yaml", "load", "$A0"))
    assert "$MOD = require('js-yaml');" in js and "$MOD.load($A0)" in js
    assert {"pattern": "express(...)"} in Patterns("JavaScript").forms("express", "default", "...")
    ts = patterns_of(Patterns("TypeScript").forms("pg.Pool", "query", "$A0"))
    assert "($RECV: pg.Pool).query($A0)" in ts and "$RECV = new pg.Pool(...);" in ts
    rust = patterns_of(Patterns("Rust").forms("std::process::Command", "arg", "$A0"))
    assert "let $RECV = std::process::Command::$CTOR(...);" in rust
    assert "fn $F(..., $RECV: &std::process::Command, ...)" in rust
    assert {"pattern": "std::fs::read_to_string($A0)"} in Patterns("Rust").forms("std::fs", "read_to_string", "$A0")
    assert split_owner("(a.b.f())") == ("a.b", "f") and split_owner("a.b") is None


def test_written_files_are_json(tmp_path):
    labels = [label("Python", "CWE-78", "flask.request.args", "get", 1, "source"),
              label("Python", "CWE-78", "os", "system", 1, "sink", [0])]
    (path,) = write(build(labels, cwe_specs(), interfile=True), tmp_path / "rules")
    assert path.name == "llm-taint-python.yaml"
    data = json.loads(path.read_text())
    assert [rule["id"] for rule in data["rules"]] == ["python.cwe-78", "check.python.1", "check.python.2"]
