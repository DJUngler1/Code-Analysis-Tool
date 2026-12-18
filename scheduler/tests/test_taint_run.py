"""The OpenGrep thread of step 3 with the taint analysis: extraction, specification, rules, scan."""

from __future__ import annotations

import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from conftest import commit_all, opengrep_config, requires_git
from scheduler.acceptance import run_acceptance
from scheduler.config import Settings
from scheduler.linting.docker import CommandResult
from scheduler.linting.model import Status
from scheduler.static_analysis import run_static_analysis
from taint_data import MODEL, FakeTaintClient, FakeTaintOllama

DATA = Path(__file__).parent / "data" / "taint" / "project"
EXTRACTION = Path(__file__).parent / "fixtures" / "taint" / "extraction.json"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
VERSIONS = {"opengrep": "2.2.0", "ruleset:opengrep-rules": "f1d2b562b414783763fd02a6ed2736eaed622efa",
            "ruleset:semgrep-rules": "a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2"}
LABELS = {"flask.request.args.get": ("source", []), "os.system": ("sink", [0]),
          "child_process.exec": ("sink", [0]), "URLSearchParams.get": ("source", [])}


class TaintRunner:
    """Writes the recorded extraction report for the extraction, and a scan report with a finding of a generated
    rule and a match of a check rule."""

    def __init__(self):
        self.calls = []

    def check_available(self):
        pass

    def ensure_image(self, image):
        pass

    def image_versions(self, image):
        return VERSIONS

    def run(self, image, command, *, workdir, mounts, env=None, timeout, read_only=(), network=None):
        command = list(command)
        self.calls.append(command)
        output = Path(next(arg for arg in command if arg.startswith("--json-output=")).split("=", 1)[1])
        if any(arg.endswith("extraction-rules.yaml") for arg in command):
            output.write_text(EXTRACTION.read_text())
        else:
            prefix = "Users.someone.results.step3-static-analysis.taint.rules."
            results = [_result(prefix + "python.cwe-78", "src/app/flow.py", 7),
                       _result(prefix + "check.python.1", "src/app/flow.py", 6),
                       _result("opt.code-analysis.opengrep.rulesets.opengrep-rules.python.x.y", "src/app/views.py", 12)]
            output.write_text(json.dumps({"results": results, "errors": [], "paths": {"scanned": ["src/app/flow.py"]}}))
        return CommandResult(tuple(command), 0, "", "4 files · 12 rules", 1.0)


def _result(check_id, path, line):
    return {"check_id": check_id, "path": path, "start": {"line": line, "col": 1}, "end": {"line": line, "col": 9},
            "extra": {"message": "m", "severity": "ERROR", "metadata": {"category": "security",
                                                                        "cwe": ["CWE-78: OS Command Injection"]}}}


def project(make_project) -> Path:
    root = make_project({})
    shutil.copytree(DATA, root, dirs_exist_ok=True)
    commit_all(root)
    return root


def analyse(root: Path, tmp_path: Path, fake: FakeTaintOllama, *, taint=True, reachable=True):
    settings = Settings(projects_dir=None, host_home=None, ollama_base_url="http://ollama.invalid",
                        output_dir=tmp_path / "results", config_file=opengrep_config(tmp_path / "config", taint=taint))
    runner = TaintRunner()
    result = run_static_analysis(run_acceptance(root), settings, tmp_path / "run", runner=runner, now=lambda: NOW,
                                 out=lambda _: None, tools=["OpenGrep"],
                                 ollama=lambda url: FakeTaintClient(fake, reachable=reachable))
    return result, runner


@requires_git
def test_extraction_specification_rules_and_scan(make_project, tmp_path):
    fake = FakeTaintOllama(LABELS)
    result, runner = analyse(project(make_project), tmp_path, fake)
    assert [run.tool for run in result.tool_runs] == ["api-extraction", "taint-specification", "opengrep"]
    extraction, specification, scan = result.tool_runs
    assert extraction.status is Status.OK and specification.status is Status.OK and result.complete
    assert set(extraction.details["languages"]) == {"C#", "Java", "Python", "JavaScript", "TypeScript", "Rust"}

    # One request per language, CWE of that language and batch; the model is unloaded afterwards.
    assert fake.requests and fake.unloaded == [MODEL]
    assert specification.details["labels"]["Python CWE-78"] == {"source": 1, "sink": 1}

    command = runner.calls[1]
    rules_dir = tmp_path / "run" / "step3-static-analysis" / "taint" / "rules"
    assert str(rules_dir) in command and "--enable-interfile" in command
    rules = json.loads((rules_dir / "llm-taint-python.yaml").read_text())["rules"]
    assert "python.cwe-78" in [rule["id"] for rule in rules]

    # The finding of the generated rule belongs to llm-taint; the match of the check rule is no finding.
    assert sorted((finding.ruleset or "-", finding.rule) for finding in scan.findings) == [
        ("llm-taint", "python.cwe-78"), ("opengrep-rules", "python.x.y")]
    assert scan.rules_run == 12
    summary = json.loads((tmp_path / "run" / "step3-static-analysis" / "taint" / "summary.json").read_text())
    control = summary["control"]["Python"]
    assert control["matches"] == 1 and control["apis"] == 2
    assert summary["findings"] == {"python.cwe-78": 1}
    step = json.loads((tmp_path / "run" / "step3-static-analysis" / "summary.json").read_text())
    assert [tool["tool"] for tool in step["tools"]] == ["api-extraction", "taint-specification", "opengrep"]
    assert (tmp_path / "run" / "step3-static-analysis" / "taint" / "specs" / "requests" / "001.json").is_file()
    assert (tmp_path / "run" / "step3-static-analysis" / "taint" / "apis" / "python" / "calls.csv").is_file()


@requires_git
def test_without_ollama_the_scan_uses_the_rule_sets_only(make_project, tmp_path):
    result, runner = analyse(project(make_project), tmp_path, FakeTaintOllama(LABELS), reachable=False)
    extraction, specification, scan = result.tool_runs
    assert specification.status is Status.FAILED and "not reachable" in specification.notes[0]
    assert not result.complete and scan.status is Status.OK
    assert not any("taint/rules" in arg for arg in runner.calls[1]) and "--enable-interfile" not in runner.calls[1]


@requires_git
def test_missing_model(make_project, tmp_path):
    result, _ = analyse(project(make_project), tmp_path, FakeTaintOllama(LABELS, installed=("other:latest",)))
    specification = result.tool_runs[1]
    assert specification.status is Status.FAILED and f"ollama pull {MODEL}" in specification.notes[0]


@requires_git
def test_taint_off(make_project, tmp_path):
    fake = FakeTaintOllama(LABELS)
    result, runner = analyse(project(make_project), tmp_path, fake, taint=False)
    assert [run.tool for run in result.tool_runs] == ["opengrep"] and len(runner.calls) == 1
    assert fake.requests == []
