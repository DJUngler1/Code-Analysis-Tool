"""[taint] of code-analysis.toml: the taint analysis after IRIS in step 3.

Every key has a default; unknown keys are errors, as in [llm]. The model and its
settings are those of [llm.reasoning], with the values of
[llm.reasoning.taint] (scheduler.evaluation.config).
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, fields
from importlib import resources
from pathlib import Path

from scheduler.tool_config import ConfigFileError, flag, read_config, section, whole_number

CWE = re.compile(r"^CWE-[1-9]\d*$")


class TaintConfigError(Exception):
    """[taint] in code-analysis.toml is invalid."""


@dataclass(frozen=True)
class TaintConfig:
    enabled: bool = True
    cwes: tuple[str, ...] = ("CWE-79", "CWE-78", "CWE-89", "CWE-94", "CWE-22", "CWE-502", "CWE-918")
    benchmark_cwes: tuple[str, ...] = ("CWE-90", "CWE-643", "CWE-501")
    apis_per_request: int = 30
    interfile: bool = True

    @property
    def all_cwes(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(self.cwes + self.benchmark_cwes))


@dataclass(frozen=True)
class CweSpec:
    """A CWE of cwes.toml: what the prompt tells the reasoning model about it."""

    id: str
    name: str
    description: str
    group: str  # "top25" or "benchmark"
    languages: tuple[str, ...]  # tool languages it is checked in
    examples: dict[str, dict[str, str]]  # tool language -> {"source", "sink", "sanitizer", "none"}: examples


def load_config(path: Path | None) -> TaintConfig:
    try:
        table = section(read_config(path), path, "taint")
        defaults = TaintConfig()
        allowed = tuple(item.name for item in fields(TaintConfig))
        for key in table:
            if key not in allowed:
                raise ConfigFileError(f"{path}: taint.{key} is not a setting; known: {', '.join(allowed)}.")
        known = cwe_specs()
        lists = {}
        for key in ("cwes", "benchmark_cwes"):
            value = table.get(key, list(getattr(defaults, key)))
            if not isinstance(value, list) or any(not isinstance(item, str) or not CWE.match(item) for item in value):
                raise ConfigFileError(f'{path}: taint.{key} must be a list of CWE ids such as "CWE-89".')
            unknown = [item for item in value if item not in known]
            if unknown:
                raise ConfigFileError(f"{path}: taint.{key}: {', '.join(unknown)} not described in "
                                      f"scheduler/taint/cwes.toml (known: {', '.join(known)}).")
            lists[key] = tuple(dict.fromkeys(value))
        return TaintConfig(
            enabled=flag(table, "enabled", defaults.enabled, path, "taint"),
            cwes=lists["cwes"],
            benchmark_cwes=lists["benchmark_cwes"],
            apis_per_request=whole_number(table, "apis_per_request", defaults.apis_per_request, path, "taint",
                                          minimum=1),
            interfile=flag(table, "interfile", defaults.interfile, path, "taint"),
        )
    except ConfigFileError as exc:
        raise TaintConfigError(str(exc)) from exc


def cwe_specs() -> dict[str, CweSpec]:
    """The CWEs of cwes.toml, by id."""
    data = tomllib.loads(resources.files("scheduler.taint").joinpath("cwes.toml").read_text(encoding="utf-8"))
    specs = {}
    for entry in data.get("cwe", []):
        specs[entry["id"]] = CweSpec(entry["id"], entry["name"], " ".join(entry["description"].split()),
                                     entry["group"], tuple(entry["languages"]),
                                     {language: dict(examples) for language, examples in entry["examples"].items()})
    return specs
