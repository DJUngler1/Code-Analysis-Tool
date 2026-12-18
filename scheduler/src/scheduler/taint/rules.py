"""Taint rules (step 3c): OpenGrep rules from the labels of the reasoning model.

One taint rule per language and CWE (rule set "llm-taint", id "<language>.<cwe>"):
- pattern-sources: the sources of the language, of every CWE (an API that
  returns attacker data does so for every vulnerability class; the model does
  not name it in every prompt);
- pattern-sinks: the sinks of the CWE, with focus-metavariable on the named
  arguments ("this": the receiver; none: the whole call);
- pattern-sanitizers: the sanitizers of the CWE.
A rule needs at least one source and one sink. With [taint] interfile the rules
carry `taint_interfile: true`, so OpenGrep follows them across files.

Besides, one search rule per labelled API ("check.<language>.<n>", not reported
as findings): how many calls the patterns of an API match in the scan, against
the calls the extraction counted for it (the control count of summary.json).

How a call of an API is matched depends on the language: typed metavariables
in Java and C# (`(java.sql.Statement $RECV).executeQuery(...)`) and TypeScript
(`($RECV: pg.Pool).query(...)`), module paths as OpenGrep resolves the imports
(`os.system(...)`, `child_process.exec(...)`, `std::fs::read_to_string(...)`),
static calls through the owner, and the variable a constructor or a returning
call was assigned to (`pattern-inside`). The rule files are JSON, which YAML
parsers (and so OpenGrep) read.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict
from dataclasses import dataclass, field, replace
from pathlib import Path

from scheduler.taint.apis import slug
from scheduler.taint.config import CweSpec
from scheduler.taint.specify import Label

RULESET = "llm-taint"
OPENGREP_LANGUAGES = {"Java": "java", "C#": "csharp", "JavaScript": "javascript", "TypeScript": "typescript",
                      "Python": "python", "Rust": "rust"}
IDENTIFIER_PATH = re.compile(r"^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$")
RUST_PATH = re.compile(r"^[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*$")
CSHARP_KEYWORDS = {"System.String": "string", "System.Object": "object", "System.Int32": "int",
                   "System.Int64": "long", "System.Boolean": "bool"}


@dataclass
class RuleSet:
    """The generated rules of one language."""

    language: str
    taint: list[dict] = field(default_factory=list)
    checks: list[dict] = field(default_factory=list)
    check_apis: dict[str, str] = field(default_factory=dict)  # check rule id -> API signature
    notes: list[str] = field(default_factory=list)


def split_owner(owner: str) -> tuple[str, str] | None:
    """"(X.f())" -> ("X", "f"): the call whose return value the receiver is; None for a type or module."""
    if not (owner.startswith("(") and owner.endswith("())")):
        return None
    inner = owner[1:-3]
    head, _, method = inner.rpartition(".")
    return (head, method) if head and method else None


def arguments(count: int, sink_args: tuple[int | str, ...]) -> tuple[str, list[str]]:
    """The argument pattern of a call and the metavariables to focus on (sinks)."""
    positions = [item for item in sink_args if isinstance(item, int)]
    if not positions:
        return "...", []
    last = max(positions)
    names = [f"$A{index}" for index in range(last + 1)]
    pattern = ", ".join(names) + (", ..." if count > last + 1 or count == 0 else "")
    return pattern, [f"$A{index}" for index in positions]


class Patterns:
    """The patterns that match a call of an API, per language."""

    def __init__(self, language: str):
        self.language = language

    # --- expressions (usable inside other patterns) ---

    def expressions(self, owner: str, method: str, args: str, receiver: str | None = None) -> list[str]:
        """Expressions that are a call of owner.method; `receiver`: metavariable for the receiver, if typed."""
        returned = split_owner(owner)
        if returned:  # the receivers of the inner calls get metavariables of their own
            inner = self.expressions(returned[0], returned[1], "...", receiver=(receiver or "$RECV") + "_IN")
            return [f"{expression}.{method}({args})" for expression in inner]
        language = self.language
        receiver = receiver or "$RECV"
        if language == "Rust":
            if not RUST_PATH.match(owner):
                return []
            result = [f"{owner}::{method}({args})"]
            if owner.rsplit("::", 1)[-1][:1].isupper():
                result.append(f"{owner}::$CTOR(...).{method}({args})")
            return result
        if not IDENTIFIER_PATH.match(owner):
            return []
        names = self._names(owner)
        result: list[str] = []
        for name in names:
            if method == "<init>":
                result.append(f"new {name}({args})" if language != "Python" else f"{name}({args})")
                continue
            if method == "default" and language in ("JavaScript", "TypeScript"):
                result.append(f"{name}({args})")
                continue
            if owner == "builtins" and language == "Python":
                result.append(f"{method}({args})")
                continue
            if owner == "global" and language in ("JavaScript", "TypeScript"):
                result.append(f"{method}({args})")
                continue
            if language in ("Java", "C#"):
                result.append(f"({name} {receiver}).{method}({args})")
            elif language == "TypeScript" and name.rsplit(".", 1)[-1][:1].isupper():
                result.append(f"({receiver}: {name}).{method}({args})")
            result.append(f"{name}.{method}({args})")
            if language in ("Python", "JavaScript", "TypeScript") and name.rsplit(".", 1)[-1][:1].isupper():
                construct = f"{name}(...)" if language == "Python" else f"new {name}(...)"
                result.append(f"{construct}.{method}({args})")
        return list(dict.fromkeys(result))

    def _names(self, owner: str) -> list[str]:
        """The owner as the code may write it."""
        names = [owner]
        if self.language == "C#":
            if owner in CSHARP_KEYWORDS:
                names.append(CSHARP_KEYWORDS[owner])
            if "." in owner:
                names.append(owner.rsplit(".", 1)[1])  # simple name: often the only one resolved
        if self.language == "Java" and owner.startswith("java.lang.") and owner.count(".") == 2:
            names.append(owner.rsplit(".", 1)[1])
        return list(dict.fromkeys(names))

    # --- whole patterns (with pattern-inside) ---

    def forms(self, owner: str, method: str, args: str) -> list[dict]:
        """Semgrep patterns for the calls of owner.method (alternatives of a pattern-either)."""
        result: list[dict] = [{"pattern": expression} for expression in self.expressions(owner, method, args)]
        if method in ("<init>", "default") or owner in ("builtins", "global"):
            return result + self._module_bindings(owner, method, args)
        for insides in self.bindings(owner, "$RECV"):
            result.append({"patterns": [*({"pattern-inside": inside} for inside in insides),
                                        {"pattern": f"$RECV.{method}({args})"}]})
        return result + self._module_bindings(owner, method, args)

    def bindings(self, owner: str, variable: str, depth: int = 0) -> list[list[str]]:
        """Ways the code binds `variable` to a value of `owner`: each a list of pattern-inside, outermost first.

        A returned value binds through an assignment of the call (`cur = db.cursor()`), also when the call's
        receiver is bound in turn (`db = sqlite3.connect(...)`, up to three levels)."""
        language = self.language
        result: list[list[str]] = []
        returned = split_owner(owner)
        inner = f"{variable}_IN"
        if returned:
            for value in self.expressions(returned[0], returned[1], "...", receiver=inner):
                result += [[inside] for inside in self._assigned(value, variable)]
                if language == "Python":
                    result.append([f"with {value} as {variable}:\n  ..."])
            if depth < 2:
                for outer in self.bindings(returned[0], inner, depth + 1):
                    call = f"{inner}.{returned[1]}(...)"
                    result += [[*outer, inside] for inside in self._assigned(call, variable)]
        elif language == "Rust" and RUST_PATH.match(owner) and owner.rsplit("::", 1)[-1][:1].isupper():
            result += [[f"let {variable}: {owner} = $E;\n..."], [f"let {variable}: &{owner} = $E;\n..."],
                       [f"let {variable} = {owner}::$CTOR(...);\n..."],
                       [f"fn $F(..., {variable}: {owner}, ...) {{ ... }}"],
                       [f"fn $F(..., {variable}: &{owner}, ...) {{ ... }}"],
                       [f"fn $F(..., {variable}: &mut {owner}, ...) {{ ... }}"]]
        elif language in ("Python", "JavaScript", "TypeScript") and IDENTIFIER_PATH.match(owner) \
                and owner.rsplit(".", 1)[-1][:1].isupper():
            construct = f"{owner}(...)" if language == "Python" else f"new {owner}(...)"
            result += [[inside] for inside in self._assigned(construct, variable)]
            if language == "Python":
                result.append([f"def $F(..., {variable}: {owner}, ...):\n  ..."])
        unique: dict[tuple[str, ...], list[str]] = {tuple(item): item for item in result}
        return list(unique.values())

    def _assigned(self, value: str, variable: str) -> list[str]:
        """pattern-inside that assign `value` to `variable`."""
        if self.language == "Python":
            return [f"{variable} = {value}\n..."]
        if self.language in ("JavaScript", "TypeScript"):
            return [f"{variable} = {value};\n..."]
        if self.language in ("Java", "C#"):
            return [f"$TYPE{variable[1:]} {variable} = {value};\n...", f"{variable} = {value};\n..."]
        if self.language == "Rust":
            return [f"let {variable} = {value};\n..."]
        return []

    def _module_bindings(self, owner: str, method: str, args: str) -> list[dict]:
        """JavaScript modules whose name is no identifier (`js-yaml`, `@scope/x`): through the binding."""
        if self.language not in ("JavaScript", "TypeScript") or IDENTIFIER_PATH.match(owner) or split_owner(owner) \
                or owner in ("global",) or owner.startswith("."):
            return []
        module, members = _module_and_members(owner)
        if module is None:
            return []
        access = ".".join(["$MOD", *members])
        call = f"{access}({args})" if method == "default" else f"{access}.{method}({args})"
        insides = [f"$MOD = require('{module}');\n...", f"import $MOD from '{module}';\n...",
                   f"import * as $MOD from '{module}';\n..."]
        result = [{"patterns": [{"pattern-inside": inside}, {"pattern": call}]} for inside in insides]
        if not members and method not in ("default", "<init>"):
            result.append({"patterns": [{"pattern-inside": f"import {{ {method} as $FN }} from '{module}';\n..."},
                                        {"pattern": f"$FN({args})"}]})
        return result


def _module_and_members(owner: str) -> tuple[str | None, list[str]]:
    """"@aws-sdk/client-s3.S3Client" -> ("@aws-sdk/client-s3", ["S3Client"]); the module part is no identifier."""
    parts = owner.split(".")
    for index in range(len(parts), 0, -1):
        module = ".".join(parts[:index])
        if re.match(r"^[@\w][\w@/\-.]*$", module) and all(IDENTIFIER_PATH.match(part) for part in parts[index:]):
            if not IDENTIFIER_PATH.match(module):
                return module, parts[index:]
    return None, []


def build(labels: list[Label], cwes: dict[str, CweSpec], *, interfile: bool) -> dict[str, RuleSet]:
    """The rules per language."""
    by_language: dict[str, list[Label]] = defaultdict(list)
    for label in labels:
        by_language[label.language].append(label)
    result: dict[str, RuleSet] = {}
    for language, items in by_language.items():
        patterns = Patterns(language)
        rules = RuleSet(language)
        sources = _unique([item for item in items if item.label == "source"])
        source_patterns = [form for item in sources for form in patterns.forms(item.owner, item.method, "...")]
        for cwe_id in dict.fromkeys(item.cwe for item in items):
            sinks = _unique([item for item in items if item.cwe == cwe_id and item.label == "sink"], with_args=True)
            sanitizers = _unique([item for item in items if item.cwe == cwe_id and item.label == "sanitizer"])
            if not sinks:
                continue
            if not source_patterns:
                rules.notes.append(f"{cwe_id}: no source labelled for {language}, no rule")
                continue
            sink_entries = []
            for item in sinks:
                args, focus = arguments(item.arguments, item.sink_args)
                forms = patterns.forms(item.owner, item.method, args)
                if not forms:
                    rules.notes.append(f"{cwe_id}: no pattern for the sink {item.signature}")
                    continue
                if "this" in item.sink_args and not focus:  # the receiver: only the forms that bind it
                    typed = [form for form in forms if re.search(r"\$RECV\b", json.dumps(form))]
                    forms, focus = (typed, ["$RECV"]) if typed else (forms, [])
                entry: dict = {"patterns": [{"pattern-either": forms}]}
                if focus:
                    entry["patterns"].append({"focus-metavariable": focus if len(focus) > 1 else focus[0]})
                sink_entries.append(entry)
            if not sink_entries:
                continue
            cwe = cwes[cwe_id]
            rule = {
                "id": f"{slug(language)}.{cwe_id.lower()}",
                "languages": [OPENGREP_LANGUAGES[language]],
                "severity": "ERROR",
                "message": (f"Data from a source reaches a sink of {cwe_id} ({cwe.name}) without a sanitizer. "
                            "Sources, sinks and sanitizers were labelled by the reasoning model "
                            "(step 3, taint specification)."),
                "mode": "taint",
                "metadata": {
                    "category": "security",
                    "subcategory": ["vuln"],
                    "cwe": [f"{cwe_id}: {cwe.name}"],
                    "confidence": "MEDIUM",
                    "references": ["docs/taintAnalysis/README.md"],
                    "generated_by": "code-analysis taint specification",
                    "sources": [item.signature for item in sources],
                    "sinks": [f"{item.signature} {list(item.sink_args)}" for item in sinks],
                    "sanitizers": [item.signature for item in sanitizers],
                },
                "pattern-sources": [{"patterns": [{"pattern-either": source_patterns}]}],
                "pattern-sinks": sink_entries,
            }
            if interfile:
                rule["options"] = {"taint_interfile": True}
            sanitizer_patterns = [form for item in sanitizers for form in patterns.forms(item.owner, item.method, "...")]
            if sanitizer_patterns:
                rule["pattern-sanitizers"] = [{"patterns": [{"pattern-either": sanitizer_patterns}]}]
            rules.taint.append(rule)
        for number, item in enumerate(_unique(items), start=1):
            forms = patterns.forms(item.owner, item.method, "...")
            if not forms:
                continue
            rule_id = f"check.{slug(language)}.{number}"
            rules.check_apis[rule_id] = item.signature
            rules.checks.append({"id": rule_id, "languages": [OPENGREP_LANGUAGES[language]], "severity": "INFO",
                                 "message": f"call of {item.signature}", "pattern-either": forms})
        result[language] = rules
    return result


def _unique(items: list[Label], *, with_args: bool = False) -> list[Label]:
    """One label per API (the first; for sinks the union of the sink arguments)."""
    result: dict[tuple, Label] = {}
    for item in items:
        key = (item.owner, item.method, item.arguments)
        if key in result and with_args:
            merged = tuple(dict.fromkeys(result[key].sink_args + item.sink_args))
            if not result[key].sink_args or not item.sink_args:
                merged = ()  # one of them takes any argument
            result[key] = replace(result[key], sink_args=merged)
        result.setdefault(key, item)
    return list(result.values())


def write(rule_sets: dict[str, RuleSet], folder: Path) -> list[Path]:
    """One file per language (taint rules and check rules); returns the files written."""
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for language, rules in rule_sets.items():
        if not rules.taint and not rules.checks:
            continue
        path = folder / f"{RULESET}-{slug(language)}.yaml"
        path.write_text(json.dumps({"rules": rules.taint + rules.checks}, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8")
        written.append(path)
    return written
