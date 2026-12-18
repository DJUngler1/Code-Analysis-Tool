# Static code analysis

This document defines step 3 of the workflow, "Static code analysis" (see `docs/toolflow_en.png`): [OpenGrep](#opengrep), with the taint analysis after IRIS.

SonarQube Community Build ran in parallel until 2026-12-18 and was then removed. On the OWASP Benchmark it added 3 true positives and 70 false positives to those of OpenGrep: score 0.633 for both together, 0.684 for OpenGrep alone. Its results there were cut off, so the values for SonarQube are lower bounds. Its other findings were mostly code smells, which the linters of step 2 cover. Its definition is in the git history of this file. Step 6 still evaluates the SonarQube findings of earlier runs.

As in step 2, the tools run with fixed settings and ignore the analysed project's own configuration, so that results of different projects are comparable. The analysis reads the working tree as step 2 left it (formatted, uncommitted), so line numbers match `git diff` and the findings of step 2.

## OpenGrep

OpenGrep matches rules (Semgrep rule format) against the code, including taint rules that follow data from a source (e.g. a request parameter) to a sink (e.g. a shell command). Besides the [rule sets](#rule-sets), it runs the taint rules the tool generates for the project after IRIS (rule set `llm-taint`, defined in [docs/taintAnalysis/README.md](../taintAnalysis/README.md)).

- **Version:** OpenGrep 2.2.0 of 2026-12-16 (release binary `opengrep_linux_x86` / `opengrep_linux_aarch64`, checked against its SHA-256 digest). Until 2026-12-18 the tool used 1.33.1; 2.x brings taint analysis across files (`--enable-interfile`, since 2.0.0) and no longer contains Python.
- **Image:** `code-analysis/opengrep` (`docker/static-analysis/opengrep/Dockerfile`). It contains the binary and the active [rule sets](#rule-sets).
- **Container:** no network, the project mounted read-only, the output folder writable.

### Command

```bash
opengrep scan \
  --config <rule folder> [--config <rule folder> …] \
  [--config <run>/step3-static-analysis/taint/rules --enable-interfile] \
  --taint-intrafile \
  --semgrepignore-filename .code-analysis-no-semgrepignore \
  --disable-version-check \
  --json-output=<output>/opengrep.json \
  --sarif-output=<output>/opengrep.sarif \
  .
```

It runs in the project folder.

| Option | Purpose |
|---|---|
| `--config <rule folder>` | One per rule folder of the active rule sets that covers a language of the project (primary language and every other supported language of step 1) |
| `--config <run>/…/taint/rules` | The generated taint rules (only if the taint analysis labelled a source and a sink) |
| `--enable-interfile` | With the generated rules and `[taint] interfile`: rules with the option `taint_interfile: true` follow taint across files. Only the generated rules have it; the rules of the rule sets stay within files, as before |
| `--taint-intrafile` | Follows taint across functions within a file |
| `--disable-version-check` | No request to the internet |
| `--json-output`, `--sarif-output` | Raw reports; the JSON report is the source of `findings.json` |
| `--semgrepignore-filename .code-analysis-no-semgrepignore` | OpenGrep reads the ignore file of this name at the project root; no project has one, so OpenGrep's built-in default list applies instead of the project's `.semgrepignore`. (OpenGrep 1.x took the list from a file named by `SEMGREP_R2C_INTERNAL_EXPLICIT_SEMGREPIGNORE`; 2.x has no such variable, the default list is built in, `src/targeting/Semgrepignore.ml`.) |

### What is scanned

- **Files known to git.** In a git project OpenGrep scans the files git lists, so files that `.gitignore` excludes are not scanned.
- **Not scanned:** OpenGrep's default ignore list: `build/`, `vendor/`, `dist/`, `*.min.js`, `.env/`, `.tox/`, `node_modules/`, `.npm/`, `.yarn/`, `.venv/`, `_opam/`, `_build/`, `_cargo/`, `test/`, `tests/`, `testsuite/`, `*_test.go`.
- **Generated files:** findings in [generated files](../linterConventions/README.md#generated-files) are dropped, as in step 2.
- **Project configuration is ignored:** the project's `.semgrepignore` and rule files (e.g. `.semgrep.yml`) are not read.
- **Suppressions in the code** (`// nosemgrep`, `# nosem`) are respected.

### Status

| Status | Meaning |
|---|---|
| `ok` | OpenGrep finished and wrote its report |
| `partial` | As `ok`, but some files could not (fully) be analysed, e.g. syntax errors or timeouts (listed in the notes) |
| `failed` | Non-zero exit code or no report, or the image doesn't match `[opengrep]` in `code-analysis.toml` (rebuild the image) |
| `skipped` | No active rule set covers any language of the project |

## Rule sets

OpenGrep ships no rules. The rule sets are defined in `[opengrep.rulesets.<name>]` of [`code-analysis.toml`](../../code-analysis.toml): each is a git repository at a fixed commit, with the rule folders that cover each language of step 1. `active` under `[opengrep]` lists the active ones.

| Rule set | Repository | Languages | License |
|---|---|---|---|
| `opengrep-rules` | [opengrep/opengrep-rules](https://github.com/opengrep/opengrep-rules), fork of semgrep-rules from 2024-12-13 | C#, Java, JavaScript, TypeScript, Python, Rust | LGPL 2.1 with Commons Clause |
| `semgrep-rules` | [semgrep/semgrep-rules](https://github.com/semgrep/semgrep-rules) | C#, Java, JavaScript, TypeScript, Python, Rust | Semgrep Rules License v1.0 |

- **All rules of a folder run,** without a filter on the category. Every finding keeps the rule's category, subcategory, CWE, OWASP, confidence, likelihood and impact. Step 6 uses the category to divide the findings: `security`, `correctness` or none goes to the security evaluation, every other category (e.g. `best-practice`, `portability`, `performance`) to code quality ([LLM evaluation](../LLMAudit/README.md#1-preparing-the-items)).

### Switching and adding rule sets

Only the active rule sets are downloaded into the image, when it is built.

- **Switch:** change `active` under `[opengrep]` in `code-analysis.toml`, then rebuild the image:
  ```bash
  docker compose -f docker/docker-compose.yml --profile tools build opengrep
  ```
- **Add:** add a `[rulesets.<name>]` table (`repository`, `commit`, `license`, `folders` per language, optional `exclude`), activate it and rebuild the image.
- **Build:** it fetches each active repository at its commit, keeps the rule files of the listed folders plus the license and readme files, and fails if OpenGrep rejects a rule. Rejected files can be listed in `exclude`.
- **Mismatch:** if an active rule set is missing in the image or at another commit, OpenGrep stops with a note to rebuild the image.

### Licenses

- The repository contains no rules, only repository URLs and commits. The rules are only in the local Docker image.
- An image built with `semgrep-rules` must not be pushed to a registry or passed on.
- Results contain parts of the rules: the findings carry each rule's message, and `opengrep.sarif` the texts of all loaded rules. Results produced with `semgrep-rules` must not be published or passed on.

## Results

Step 3 writes into the run folder of step 2: `OUTPUT_DIR/<project>/<date_time>Z/step3-static-analysis/`.

| Path | Content |
|---|---|
| `summary.json` | One entry per tool run (OpenGrep, api-extraction, taint-specification): version, commands, exit codes, status, duration, rule sets, findings per severity and category, details, notes |
| `findings.json` | The findings: tool, rule set, rule, severity (`error`/`warning`/`note`) and the tool's severity, message, language, file, start and end position, category, subcategory, CWE, OWASP, confidence, likelihood, impact, fingerprint |
| `opengrep/` | OpenGrep's JSON and SARIF reports, stdout/stderr |
| `taint/` | The taint analysis after IRIS (extracted APIs, labels, generated rules, `summary.json`), see [docs/taintAnalysis/README.md](../taintAnalysis/README.md#results) |

OpenGrep's severities map as `ERROR` → `error`, `WARNING` → `warning`, `INFO` → `note`. Its rule ids are shortened by the image path, e.g. `python.flask.security.injection.subprocess-injection`; the generated taint rules keep their own ids (`<language>.<cwe>`, e.g. `java.cwe-89`) and have the rule set `llm-taint`.
