"""The taint analysis of step 3 with the real OpenGrep image (`pytest -m docker`); Ollama is faked.

Needs Docker and the OpenGrep image, and a folder Docker can mount
(CODE_ANALYSIS_DOCKER_TEST_DIR, see test_opengrep_docker.py).
"""

import json
import shutil
from pathlib import Path

import pytest
from conftest import commit_all, opengrep_config
from test_opengrep_docker import runner, workspace  # noqa: F401 (fixtures)

from scheduler.acceptance import run_acceptance
from scheduler.config import Settings
from scheduler.linting.model import Status
from scheduler.static_analysis import run_static_analysis
from taint_data import FakeTaintClient, FakeTaintOllama

pytestmark = pytest.mark.docker

DATA = Path(__file__).parent / "data" / "taint" / "project"
EXTRACTION = Path(__file__).parent / "fixtures" / "taint" / "extraction.json"
LABELS = {
    "javax.servlet.http.HttpServletRequest.getParameter": ("source", []),
    "java.sql.Statement.executeQuery": ("sink", [0], {"CWE-89"}),
    "flask.request.args.get": ("source", []),
    "os.system": ("sink", [0], {"CWE-78"}),
    "((sqlite3.connect()).cursor()).execute": ("sink", [0], {"CWE-89"}),
    "URLSearchParams.get": ("source", []),
    "child_process.exec": ("sink", [0], {"CWE-78"}),
    "std::env.var": ("source", []),
    "(std::process::Command.new()).arg": ("sink", [0], {"CWE-78"}),
}


def analyse(workspace, runner):
    root = workspace / "project"
    shutil.copytree(DATA, root)
    commit_all(root)
    settings = Settings(projects_dir=None, host_home=None, ollama_base_url="http://ollama.invalid",
                        output_dir=workspace / "results",
                        config_file=opengrep_config(workspace / "config", ("semgrep-rules",), taint=True))
    fake = FakeTaintOllama(LABELS)
    result = run_static_analysis(run_acceptance(root), settings, workspace / "run", runner=runner,
                                 out=lambda _: None, tools=["OpenGrep"], ollama=lambda url: FakeTaintClient(fake))
    return result, workspace / "run" / "step3-static-analysis" / "taint"


def test_generated_rules_find_flows_also_across_files(workspace, runner):
    result, taint = analyse(workspace, runner)
    extraction, specification, scan = result.tool_runs
    assert extraction.status is Status.OK and specification.status is Status.OK
    assert scan.status in (Status.OK, Status.PARTIAL), scan.notes  # PARTIAL: files OpenGrep could not parse
    found = sorted((finding.rule, finding.file, finding.line) for finding in result.findings
                   if finding.ruleset == "llm-taint")
    assert ("java.cwe-89", "src/main/java/app/Repo.java", 13) in found  # source in Web.java: across files
    assert ("python.cwe-78", "src/app/flow.py", 7) in found
    assert ("python.cwe-89", "src/app/flow.py", 10) in found  # db = connect(); cur = db.cursor()
    assert ("javascript.cwe-78", "web/flow.js", 6) in found
    assert ("rust.cwe-78", "src/rs/flow.rs", 4) in found
    assert not any(finding.rule.startswith("check.") for finding in result.findings)
    assert {rule for rule, _, _ in found} == {"java.cwe-89", "python.cwe-78", "python.cwe-89", "javascript.cwe-78",
                                               "rust.cwe-78"}
    control = json.loads((taint / "summary.json").read_text())["control"]
    assert all(entry["matches"] >= 1 for language in control.values() for entry in language["per_api"]), control


def test_the_image_gives_the_recorded_extraction(workspace, runner):
    _, taint = analyse(workspace, runner)
    recorded = json.loads(EXTRACTION.read_text())
    current = json.loads((taint / "apis" / "opengrep-apis.json").read_text())

    def matches(data):
        return sorted((result["check_id"].rsplit(".", 1)[-1], result["path"], result["start"]["offset"],
                       result["end"]["offset"]) for result in data["results"])

    assert matches(current) == matches(recorded)  # else: record tests/fixtures/taint/extraction.json again
