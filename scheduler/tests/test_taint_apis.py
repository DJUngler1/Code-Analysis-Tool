"""API extraction of step 3a, on a recorded OpenGrep report of tests/data/taint/project.

The report (tests/fixtures/taint/extraction.json) was made with the extraction
patterns of all languages and OpenGrep 2.2.0; test_taint_docker.py checks that
the image still gives it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from scheduler.taint.apis import MODULES, rules_for, slug
from scheduler.taint.apis.core import Call, apis, chain, count_arguments, summary

PROJECT = Path(__file__).parent / "data" / "taint" / "project"
REPORT = Path(__file__).parent / "fixtures" / "taint" / "extraction.json"


@pytest.fixture(scope="module")
def calls() -> dict[str, list[Call]]:
    data = json.loads(REPORT.read_text())
    result: dict[str, list[Call]] = {}
    for module in dict.fromkeys(MODULES.values()):
        for call in module.extract(PROJECT, data):
            result.setdefault(module.language_of(call.file), []).append(call)
    return result


def find(calls: list[Call], line: int, method: str) -> Call:
    (call,) = [call for call in calls if call.line == line and call.method == method]
    return call


def test_every_language_has_extraction_rules():
    assert set(MODULES) == {"C#", "Java", "JavaScript", "TypeScript", "Python", "Rust"}
    rules = rules_for(list(MODULES))
    assert rules.startswith("rules:\n")
    for key in ("java", "csharp", "python", "javascript", "rust"):
        assert f"- id: {key}-call\n" in rules
    assert rules_for(["Python"]).count("- id: ") == rules_for(["Python", "Python"]).count("- id: ")
    assert slug("C#") == "csharp" and slug("TypeScript") == "typescript"


def test_java(calls):
    java = calls["Java"]
    query = find(java, 13, "executeQuery")
    assert (query.type, query.resolution, query.origin) == ("java.sql.Statement", "declaration (local)", "external")
    created = find(java, 12, "createStatement")
    assert (created.type, created.origin) == ("java.sql.Connection", "external")
    parameter = find(java, 11, "getParameter")
    assert parameter.type == "javax.servlet.http.HttpServletRequest" and parameter.arguments == 1
    constructor = find(java, 12, "<init>")  # new Repo(conn) in Web.java
    assert (constructor.kind, constructor.type, constructor.origin) == ("constructor", "app.Repo", "internal")
    chained = find(java, 12, "find")  # new Repo(conn).find(name)
    assert (chained.type, chained.origin) == ("app.Repo", "internal")


def test_csharp(calls):
    cs = calls["C#"]
    assert find(cs, 16, "ExecuteReader").type == "SqlCommand"  # var cmd = new SqlCommand(...)
    assert find(cs, 16, "ExecuteReader").resolution == "declaration (local)"
    assert find(cs, 19, "Start").type == "System.Diagnostics.Process"  # using alias
    assert find(cs, 18, "Start").resolution == "simple name"  # several usings: the namespace stays open
    assert find(cs, 22, "Trim").type == "System.String"  # foreach (string s in ...)
    assert find(cs, 23, "ToString").type == "Exception"  # catch
    assert find(cs, 25, "ReadAllText").type == "System.IO.File"
    own = find(cs, 21, "Helper")
    assert (own.type, own.origin) == ("App.Web.Handler", "internal")


def test_python(calls):
    py = calls["Python"]
    assert find(py, 12, "system").type == "os" and find(py, 12, "system").origin == "external"
    assert find(py, 13, "Popen").type == "subprocess"  # import subprocess as sp
    assert find(py, 14, "join").type == "os.path"  # import os.path as osp
    assert find(py, 11, "get").type == "flask.request.args"  # from flask import request
    connect = find(py, 15, "connect")  # from sqlite3 import connect as sqlconnect
    assert (connect.kind, connect.type) == ("function", "sqlite3")
    cursor = find(py, 16, "cursor")
    assert (cursor.type, cursor.returned_by) == ("", "sqlite3.connect")
    execute = find(py, 17, "execute")  # cur = db.cursor(): through the variable db
    assert execute.returned_by == "(sqlite3.connect()).cursor"
    assert find(py, 19, "eval").type == "builtins"
    assert find(py, 18, "query").origin == "internal"  # from .db import query
    assert find(py, 21, "helper").origin == "internal"
    assert find(py, 28, "read").returned_by == "builtins.open"  # with open(n) as fh


def test_javascript_and_typescript(calls):
    js, ts = calls["JavaScript"], calls["TypeScript"]
    assert {call.file for call in ts} == {"web/typed.ts"}
    exec_ = find(js, 9, "exec")  # const { exec } = require('child_process')
    assert (exec_.type, exec_.origin) == ("child_process", "external")
    assert find(js, 10, "execSync").type == "child_process"  # const cp = require(...)
    assert find(js, 11, "join").type == "path"  # import * as pathlib from 'path'
    assert find(js, 7, "default").type == "express"  # express()
    assert find(js, 8, "get").returned_by == "express.default"  # app.get(...)
    assert find(js, 13, "eval").type == "global"
    assert find(js, 14, "write").type == "document"
    assert find(js, 15, "query").origin == "internal"  # import { query as q } from './db'
    assert find(js, 12, "send").origin == "unknown"  # res of an untyped callback
    assert find(ts, 5, "query").type == "pg.Pool"  # const pool: Pool = new Pool()
    assert find(ts, 6, "send").type == "express.Response"  # res: Response


def test_rust(calls):
    rs = [call for call in calls["Rust"] if call.file == "src/rs/main.rs"]
    new = find(rs, 11, "new")
    assert (new.type, new.kind, new.origin) == ("std::process::Command", "function", "external")
    assert find(rs, 12, "arg").type == "std::process::Command"  # let mut cmd = Command::new("ls")
    assert find(rs, 9, "read_to_string").type == "std::fs"
    assert find(rs, 14, "execute").type == "rusqlite::Connection"  # parameter conn: &rusqlite::Connection
    output = find(rs, 8, "output")
    assert output.returned_by == "((std::process::Command.new()).arg()).arg"
    assert find(rs, 15, "query").origin == "internal"  # use crate::db::query
    assert find(rs, 16, "helper").origin == "internal"


def test_external_apis_are_the_candidates(calls):
    candidates = apis("Python", calls["Python"], excluded_owners=MODULES["Python"].EXCLUDED_OWNERS)
    owners = {(api.owner, api.method) for api in candidates}
    assert ("os", "system") in owners and ("(sqlite3.connect())", "cursor") in owners
    assert ("((sqlite3.connect()).cursor())", "execute") in owners
    assert not any(api.owner.startswith(".") or api.owner == "src.app.views" for api in candidates)  # internal
    assert candidates == sorted(candidates, key=lambda api: (-api.calls, api.owner, api.method, api.arguments))
    numbers = summary(calls["Python"], candidates)
    assert numbers["external_apis"] == len(candidates) and numbers["calls"] == len(calls["Python"])


def test_test_libraries_are_left_out():
    call = Call("a.py", 1, "method", "x", "fixture", 0, "pytest", "", "import", "external")
    assert apis("Python", [call], excluded_owners=("pytest",)) == []


def test_count_arguments_and_chain():
    assert count_arguments("") == 0
    assert count_arguments('a, f(b, c), "x,y", [1, 2]') == 4
    calls = [Call("f", 1, "method", "a", "b", 0, "T"), Call("f", 1, "method", "a.b()", "c", 0)]
    chain(calls, [(0, 5, 1), (0, 9, 5)])
    assert calls[1].returned_by == "T.b"
