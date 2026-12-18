"""[taint] and [llm.reasoning.taint] of code-analysis.toml."""

from __future__ import annotations

import pytest

from conftest import REPOSITORY
from scheduler.evaluation.config import ConfigError, load_config as load_llm_config
from scheduler.taint.config import TaintConfig, TaintConfigError, load_config


def write(tmp_path, text):
    path = tmp_path / "code-analysis.toml"
    path.write_text(text)
    return path


def test_repository_config_and_defaults(tmp_path):
    config = load_config(REPOSITORY / "code-analysis.toml")
    assert config.apis_per_request == 30 and config.interfile
    assert config.cwes == ("CWE-79", "CWE-78", "CWE-89", "CWE-94", "CWE-22", "CWE-502", "CWE-918")
    assert config.benchmark_cwes == ("CWE-90", "CWE-643", "CWE-501")
    assert load_config(None) == TaintConfig() and load_config(write(tmp_path, "")) == TaintConfig()
    assert load_config(write(tmp_path, "[taint]\nbenchmark_cwes = []\n")).all_cwes == TaintConfig().cwes


@pytest.mark.parametrize("text, message", [
    ("[taint]\nbatch = 30\n", "taint.batch is not a setting"),
    ('[taint]\ncwes = ["89"]\n', 'list of CWE ids such as "CWE-89"'),
    ('[taint]\ncwes = ["CWE-787"]\n', "CWE-787 not described in scheduler/taint/cwes.toml"),
    ("[taint]\napis_per_request = 0\n", "taint.apis_per_request must be a whole number of at least 1"),
    ('[taint]\ninterfile = "yes"\n', "taint.interfile must be true or false"),
])
def test_invalid_values(tmp_path, text, message):
    with pytest.raises(TaintConfigError, match=message):
        load_config(write(tmp_path, text))


def test_reasoning_settings_of_the_taint_specification(tmp_path):
    config = load_llm_config(write(tmp_path, "[llm.reasoning]\nnum_ctx = 32768\n[llm.reasoning.taint]\nthink = false\n"))
    taint = config.reasoning_for("taint")
    assert taint.think is False and taint.num_ctx == 32768
    assert config.reasoning_for("security").think is True
    with pytest.raises(ConfigError, match="not an area"):
        load_llm_config(write(tmp_path, "[llm.reasoning.other]\nthink = false\n"))
