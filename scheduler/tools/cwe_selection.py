# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Reproduces the CWE selection of the taint analysis (docs/taintAnalysis/README.md).

Not part of a run. Usage, from the repository root:

    uv run scheduler/tools/cwe_selection.py [--benchmark <expectedresults-1.2.csv>] [--check]

Criteria:
- K1 relevance: the CWE is in the current CWE Top 25 (MITRE).
- K2 taint: at least one established tool has a taint rule for this CWE id whose
  source is input an attacker controls:
  - CodeQL (pinned commit): queries in a folder CWE-<id> below the security
    queries, `@kind path-problem`, `@precision high` or `very-high`, and a
    description that names user-controlled / untrusted / remote input;
  - semgrep-rules and opengrep-rules (commits from code-analysis.toml): rules
    with `mode: taint`, `category: security`, this CWE in `metadata.cwe` and a
    message or id that names such input (UNTRUSTED).
  MITRE's mapping usage must not be "Discouraged" (such CWEs are too abstract
  to name one kind of sink).
- K3 language: a rule of K2 exists for one of the tool's languages. The CWE
  applies to exactly these languages.
- K4 evaluation: a CWE of an OWASP Benchmark category that meets K2 and K3, not
  necessarily K1. Kept in its own group (`benchmark_cwes`).

Downloads go to ~/.cache/code-analysis/cwe-selection. GITHUB_TOKEN is used for
the one GitHub API call if it is set.
"""

import argparse
import concurrent.futures
import csv
import html
import io
import json
import os
import re
import tarfile
import tomllib
import urllib.parse
import urllib.request
from collections import defaultdict
from pathlib import Path

import yaml

REPOSITORY = Path(__file__).resolve().parents[2]
CACHE = Path.home() / ".cache" / "code-analysis" / "cwe-selection"

TOP25_URL = "https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html"
TOP25_NAME = "CWE Top 25 2026"
CWE_API = "https://cwe-api.mitre.org/api/v1/cwe/weakness/"
CODEQL = ("github/codeql", "1489a32c3fe5bac7c8a8e62c21b557c56ae38a59")  # main on 2026-12-18
RULESETS = ("semgrep-rules", "opengrep-rules")  # commits come from code-analysis.toml

# Languages of the tool, as CodeQL and the Semgrep rule folders name them.
CODEQL_LANGUAGES = {"csharp": "C#", "java": "Java", "javascript": "JavaScript/TypeScript",
                    "python": "Python", "rust": "Rust"}
SEMGREP_FOLDERS = {"csharp": "C#", "java": "Java", "javascript": "JavaScript/TypeScript",
                   "typescript": "JavaScript/TypeScript", "python": "Python", "rust": "Rust"}
LANGUAGES = ("C#", "Java", "JavaScript/TypeScript", "Python", "Rust")
QUERY_PATH = re.compile(r"^(csharp|java|javascript|python|rust)/ql/src/"
                        r"(?:Security Features|Security|queries/security)/(?:CWE/)?CWE-0*(\d+)/[^/]+\.ql$")
# Wording for input an attacker controls: in a CodeQL query's @description, in
# a Semgrep rule's message or id.
UNTRUSTED = re.compile(r"user[- ]?(?:controlled|provided|supplied|input|data)|influenced by (?:a )?users?"
                       r"|untrusted|remote (?:user|source|input)|external(?:ly)?[- ](?:user|controlled|input)"
                       r"|uncontrolled data|from (?:the |a )?user|attacker[- ]controlled|depends on a user"
                       r"|tainted|request|parameter", re.I)

# OWASP Benchmark (Java) 1.2: categories whose test cases are a flow from the
# request to a sink. crypto, hash, weakrand and securecookie are API misuse
# without a flow from input and are checked by K2 like the others.
BENCHMARK_CATEGORIES = {"cmdi": 78, "crypto": 327, "hash": 328, "ldapi": 90, "pathtraver": 22,
                        "securecookie": 614, "sqli": 89, "trustbound": 501, "weakrand": 330,
                        "xpathi": 643, "xss": 79}


def fetch(url: str, target: Path, headers: dict | None = None) -> Path:
    if target.exists() and target.stat().st_size:
        return target
    target.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "code-analysis-cwe-selection", **(headers or {})})
    with urllib.request.urlopen(request, timeout=120) as response:
        target.write_bytes(response.read())
    return target


def top25() -> list[tuple[int, int, str]]:
    """(rank, CWE id, name) from MITRE's list page."""
    page = fetch(TOP25_URL, CACHE / "top25.html").read_text(encoding="utf-8", errors="replace")
    text = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))
    rows = [(int(rank), int(cwe), name.strip()) for rank, cwe, name
            in re.findall(r"Rank: (\d+) ID: CWE-(\d+) Name: (.*?) Score:", text)]
    if len(rows) != 25:
        raise SystemExit(f"expected 25 entries in {TOP25_URL}, found {len(rows)}")
    return rows


def weaknesses(ids) -> dict[int, dict]:
    """Name, abstraction, mapping usage and description per CWE (MITRE's REST API)."""
    ids = sorted(set(ids))
    target = CACHE / f"cwe-api-{'-'.join(map(str, ids))}.json"
    data = json.loads(fetch(CWE_API + ",".join(map(str, ids)), target).read_text())
    return {int(entry["ID"]): {"name": entry["Name"], "abstraction": entry["Abstraction"],
                               "usage": (entry.get("MappingNotes") or {}).get("Usage"),
                               "description": entry["Description"]}
            for entry in data["Weaknesses"]}


def codeql() -> dict[int, dict[str, list[str]]]:
    """CWE -> language -> taint queries with an untrusted source."""
    repo, commit = CODEQL
    headers = {"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"} if os.environ.get("GITHUB_TOKEN") else {}

    def tree(sha: str, recursive: bool = False) -> list[dict]:
        url = f"https://api.github.com/repos/{repo}/git/trees/{sha}" + ("?recursive=1" if recursive else "")
        data = json.loads(fetch(url, CACHE / "codeql-trees" / f"{sha}{'-r' if recursive else ''}.json",
                                headers).read_text())
        if data.get("truncated"):
            raise SystemExit(f"GitHub truncated the tree {sha} of {repo}")
        return data["tree"]

    # The whole repository is too large for one recursive tree: walk to <language>/ql/src.
    paths = []
    root = {entry["path"]: entry["sha"] for entry in tree(commit)}
    for language in CODEQL_LANGUAGES:
        sha = root[language]
        for part in ("ql", "src"):
            sha = next(entry["sha"] for entry in tree(sha) if entry["path"] == part)
        paths += [f"{language}/ql/src/{entry['path']}" for entry in tree(sha, recursive=True)
                  if QUERY_PATH.match(f"{language}/ql/src/{entry['path']}")]

    def download(path: str) -> Path:
        url = f"https://raw.githubusercontent.com/{repo}/{commit}/{urllib.parse.quote(path)}"
        return fetch(url, CACHE / f"codeql-{commit}" / path)

    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        files = dict(zip(paths, pool.map(download, paths)))
    result: dict[int, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    for path, file in files.items():
        language, cwe = QUERY_PATH.match(path).groups()
        text = file.read_text(errors="replace")
        kind = re.search(r"@kind\s+(\S+)", text)
        precision = re.search(r"@precision\s+(\S+)", text)
        description = re.search(r"@description\s+(.*?)\n\s*\*\s*@", text, re.S)
        query_id = re.search(r"@id\s+(\S+)", text)
        if (kind and kind.group(1) == "path-problem" and precision and precision.group(1) in ("high", "very-high")
                and description and UNTRUSTED.search(description.group(1))):
            result[int(cwe)][CODEQL_LANGUAGES[language]].append(query_id.group(1) if query_id else path)
    return result


def ruleset_commits() -> dict[str, tuple[str, str]]:
    config = tomllib.loads((REPOSITORY / "code-analysis.toml").read_text())["opengrep"]["rulesets"]
    return {name: (config[name]["repository"], config[name]["commit"]) for name in RULESETS}


def semgrep(name: str, repository: str, commit: str) -> dict[int, dict[str, list[str]]]:
    """CWE -> language -> taint rules of a Semgrep rule repository."""
    owner_repo = repository.removeprefix("https://github.com/").removesuffix(".git")
    archive = fetch(f"https://codeload.github.com/{owner_repo}/tar.gz/{commit}", CACHE / f"{name}-{commit}.tar.gz")
    result: dict[int, dict[str, list[str]]] = defaultdict(lambda: defaultdict(list))
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            parts = member.name.split("/")
            if (not member.isfile() or len(parts) < 3 or parts[1] not in SEMGREP_FOLDERS
                    or not member.name.endswith((".yaml", ".yml"))
                    or member.name.endswith((".test.yaml", ".test.yml", ".fixed.yaml"))):
                continue
            try:
                data = yaml.safe_load(io.TextIOWrapper(tar.extractfile(member), encoding="utf-8"))
            except yaml.YAMLError:
                continue
            for rule in (data or {}).get("rules") or [] if isinstance(data, dict) else []:
                metadata = rule.get("metadata") or {}
                if (rule.get("mode") != "taint" or metadata.get("category") != "security"
                        or not UNTRUSTED.search(f"{rule.get('message', '')} {rule['id']}")):
                    continue
                cwes = metadata.get("cwe") or []
                for cwe in [cwes] if isinstance(cwes, str) else cwes:
                    if match := re.match(r"CWE-0*(\d+)", str(cwe)):
                        result[int(match.group(1))][SEMGREP_FOLDERS[parts[1]]].append(rule["id"])
    return result


def benchmark_cwes(path: Path | None) -> dict[int, str]:
    if path is None:
        return {cwe: category for category, cwe in BENCHMARK_CATEGORIES.items()}
    with path.open(newline="") as file:
        rows = [row for row in csv.reader(file) if row and not row[0].startswith("#")]
    found = {int(row[3]): row[1] for row in rows}
    if found != {cwe: category for category, cwe in BENCHMARK_CATEGORIES.items()}:
        raise SystemExit(f"{path}: categories differ from BENCHMARK_CATEGORIES: {found}")
    return found


def evidence(cwe: int, sources: dict[str, dict]) -> dict[str, dict[str, list[str]]]:
    """Tool -> language -> rules for one CWE."""
    return {tool: dict(rules[cwe]) for tool, rules in sources.items() if rules.get(cwe)}


def languages_of(found: dict[str, dict[str, list[str]]]) -> list[str]:
    covered = {language for per_language in found.values() for language in per_language}
    return [language for language in LANGUAGES if language in covered]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--benchmark", type=Path, help="expectedresults-1.2.csv of the OWASP Benchmark")
    parser.add_argument("--check", action="store_true", help="compare with [taint] in code-analysis.toml")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args()

    top = top25()
    benchmark = benchmark_cwes(args.benchmark)
    info = weaknesses([cwe for _, cwe, _ in top] + list(benchmark))
    sources = {"CodeQL": codeql()}
    for name, (repository, commit) in ruleset_commits().items():
        sources[name] = semgrep(name, repository, commit)

    selected, excluded, evaluation = [], [], []
    for rank, cwe, name in top:
        found = evidence(cwe, sources)
        languages = languages_of(found)
        if info[cwe]["usage"] == "Discouraged":
            excluded.append((rank, cwe, name, f"MITRE mapping usage: Discouraged ({info[cwe]['abstraction']})"))
        elif not languages:
            excluded.append((rank, cwe, name, "no taint rule with an untrusted source (K2/K3)"))
        else:
            selected.append({"rank": rank, "cwe": cwe, "name": name, "languages": languages, "evidence": found})
    top_ids = {cwe for _, cwe, _ in top}
    for cwe, category in sorted(benchmark.items()):
        if cwe in top_ids:
            continue
        found = evidence(cwe, sources)
        languages = languages_of(found)
        entry = {"cwe": cwe, "name": info[cwe]["name"], "category": category, "languages": languages,
                 "evidence": found}
        (evaluation if languages and info[cwe]["usage"] != "Discouraged" else excluded).append(
            entry if languages else (None, cwe, info[cwe]["name"], f"benchmark ({category}): no taint rule (K2)"))

    if args.json:
        print(json.dumps({"list": TOP25_NAME, "codeql": CODEQL[1], "rulesets": ruleset_commits(),
                          "selected": selected, "benchmark": evaluation,
                          "excluded": [dict(zip(("rank", "cwe", "name", "reason"), row)) for row in excluded]},
                         indent=2))
    else:
        print(f"# CWE selection ({TOP25_NAME}, CodeQL {CODEQL[1][:7]}, "
              + ", ".join(f"{name} {commit[:7]}" for name, (_, commit) in ruleset_commits().items()) + ")\n")
        print("| Group | CWE | Rank | Name | Languages | CodeQL | semgrep-rules | opengrep-rules |")
        print("|---|---|---|---|---|---|---|---|")
        for group, rows in (("K1-K3", selected), ("K4", evaluation)):
            for row in rows:
                counts = [sum(map(len, row["evidence"].get(tool, {}).values())) for tool in sources]
                print(f"| {group} | {row['cwe']} | {row.get('rank', '-')} | {row['name']} | "
                      f"{', '.join(row['languages'])} | " + " | ".join(map(str, counts)) + " |")
        print("\n## Excluded\n")
        for rank, cwe, name, reason in excluded:
            print(f"- CWE-{cwe} ({'rank ' + str(rank) if rank else 'benchmark'}) {name}: {reason}")
        print("\n## CodeQL queries per CWE\n")
        for row in selected + evaluation:
            print(f"- CWE-{row['cwe']}: " + "; ".join(
                f"{language}: {', '.join(sorted(set(queries)))}"
                for language, queries in row["evidence"].get("CodeQL", {}).items()))

    if args.check:
        taint = tomllib.loads((REPOSITORY / "code-analysis.toml").read_text()).get("taint", {})
        expected = {"cwes": [f"CWE-{row['cwe']}" for row in selected],
                    "benchmark_cwes": [f"CWE-{row['cwe']}" for row in evaluation]}
        differences = {key: (taint.get(key), value) for key, value in expected.items()
                       if sorted(taint.get(key) or []) != sorted(value)}
        if differences:
            print(f"\n[taint] in code-analysis.toml differs (configured, selected): {differences}")
            return 1
        print("\n[taint] in code-analysis.toml matches the selection.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
