# LLM evaluation and audit

This document defines step 6 of the workflow, "LLM evaluation" and "Final audit" (see `docs/toolflow_en.png`). It evaluates the results of steps 2 to 5 in three areas:

| Area | Results of | Question |
|---|---|---|
| Security | Step 4 (OSV-Scanner, package manager audits) and the findings of step 3 (OpenGrep; SonarQube in runs before 2026-12-18) that their tool classifies as security issues or bugs (`security`, `correctness`, `reliability`), or not at all | Which findings are real security issues of the shipped product? |
| Code quality | Step 2 (linters and formatters) and the other findings of step 3 (maintainability, best practice, portability, performance, …) | Which findings matter, and what did the formatters change? |
| Test quality | Step 5 (tests, coverage, mutation testing) | Do the tests work, and what do they miss? |

Two local models run through [Ollama](https://ollama.com) on the host:
- a **reasoning model** decides every finding, gives its reasons, and summarizes each area (`qwen3.8:latest` by default);
- a **decision model** is an optional pre-filter before it: it drops security findings that are noise according to the threat model, if it is very sure (`pplx-decider-flash:latest` by default).

Everything that can be computed is done by the tool itself, not by a model: ids, duplicates, groups, counts, sorting, statistics, the example diff, the reports and the final audit.

```
items (tool) → pre-filter (decision model, security only) → decisions (reasoning model)
             → reports (tool) with a summary per area (reasoning model) → audit (tool)
```

Until 14.12.2026 the decision model made the decisions, and the reasoning model re-checked uncertain ones and wrote the texts. On the OWASP Benchmark the decision models discarded too many real vulnerabilities: 110 test cases with pplx-decider-flash, 162 with clef-flash:9b.

## Configuration

The tables below are read from [`code-analysis.toml`](../../code-analysis.toml) at every run. Each key has a comment there. A missing key takes the default below; an unknown key, or an area name that does not exist, is an error (exit code 9), so a typo is not ignored. The earlier tables `[llm.decision]`, `[llm.report]` and `[llm.recheck]` are errors that name their replacement.

**`[llm]`**

| Key | Default | Meaning |
|---|---|---|
| `base_url` | `http://host.docker.internal:11434` | Ollama's address from the container; `OLLAMA_BASE_URL` in `docker/.env` overrides it |
| `report_language` | `English` | Language of the texts the reasoning model writes, and of the audit's headings (`German` gives German headings) |
| `areas` | all three | Areas to evaluate: `security`, `code_quality`, `test_quality` |

**`[llm.input]`**: what the tool prepares for the models, and the excerpts in the reports. Smaller values make requests smaller and faster, but the models see less.

| Key | Default | Meaning |
|---|---|---|
| `message_chars` | 300 | Characters of a finding's message or an advisory's summary |
| `code_chars` | 400 | Characters of the code a model sees per finding (with `security_excerpt = "calls"`: all parts together) |
| `code_context_lines` | 2 | Lines of code before and after the finding (with `"calls"`: only for findings outside a function and for code quality) |
| `strip_comments` | `false` | Leave comments out of the code the models see (`//` and `/* */`, or `#` for Python; strings and line numbers stay). For benchmarks whose comments tell which code is safe; keep `false` for real projects, where comments are context |
| `security_excerpt` | `"lines"` | Code of a security finding: `"lines"` (`code_context_lines` around it) or `"calls"` (its function and the functions called there, also in other files; see [Preparing the items](#1-preparing-the-items)) |
| `call_depth` | 2 | With `"calls"`: levels of called functions (1 = only those called by the finding's function; at most 5) |
| `group_samples` | 5 | Sample locations per group of findings (code quality) |
| `group_samples_with_code` | 3 | How many of these samples include a code excerpt (at most `group_samples`) |
| `group_messages` | 3 | Different messages shown per group (code quality; also in the security groups of the report) |
| `security_single_severity` | `"high"` | `REAL` security findings of this severity or higher get an entry of their own (`"high"`: also `error` and `critical`); the other findings are grouped by rule (or package) and label. One of `critical`, `high`, `error`, `medium`, `warning`, `low`, `note`, `info` |
| `failed_tests_per_group` | 5 | Test names shown per group of failed tests |
| `failure_message_chars` | 600 | Characters of the failure message of a group of failed tests |
| `declaration_chars` | 300 | Characters of the declarations (classes, functions) of a weakly tested file |
| `weak_line_rate` | 0.5 | Source files below this line coverage are weakly tested |
| `diff_example_lines` | 10 | Lines of the formatter example diff in the report |
| `patch_sample_kib` | 32 | KiB of `changes.patch` the reasoning model reads to name the kinds of formatter change |

**`[llm.prefilter]`**: the decision model as a pre-filter ([Pre-filter](#2-pre-filter)).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | `false`: the reasoning model decides every finding; the model below does not have to be installed |
| `model` | `pplx-decider-flash:latest` | The decision model |
| `min_probability` | 0.8 | A finding is dropped if the model gives `NOISE` at least this probability (above 0.5, at most 1) |
| `timeout_seconds` | 300 | Time limit per request, including loading the model |
| `retries` | 2 | Repetitions of a failed request with one item; a request with several items is split in half instead |
| `keep_alive` | `10m` | How long Ollama keeps the model loaded between requests |
| `max_questions` | 8 | Findings per request (the endpoint allows 64) |
| `max_input_kib` | 20 | Text per request: the shared input once per question, plus the questions |

The endpoint has no generation options ("generation controls are not supported").

**`[llm.reasoning]`**: the reasoning model.

| Key | Default | Meaning |
|---|---|---|
| `model` | `qwen3.8:latest` | The reasoning model; it needs a build with structured output (GGUF, not MLX) |
| `timeout_seconds` | 900 | Time limit per request, including loading the model and its reasoning |
| `retries` | 2 | Repetitions of a failed request, and of an answer that is not valid (with another seed) |
| `keep_alive` | `10m` | How long Ollama keeps the model loaded between requests |
| `think` | `true` | Reasoning before the answer: `true`, `false` or a level of the model, e.g. `"low"`, `"medium"`, `"high"` for gpt-oss (the values `/api/show` lists under `thinking.values`). A model that cannot switch reasoning off uses its lowest level for `false`; an unknown level gives the model's default |
| `temperature`, `top_p`, `seed` | 0.6, 0.95, 42 | Generation options; set them to what the model's publisher recommends (e.g. 1.0 and 1.0 for gpt-oss) |
| `top_k`, `min_p` | not set | Only the k most likely tokens / tokens above this probability relative to the most likely one; not set: not sent, Ollama's or the model's default applies (useful when the publisher recommends no value) |
| `presence_penalty` | not set | Lowers the probability of every token that has already appeared, by a fixed amount (-2.0 to 2.0). Reduces endless repetition in the reasoning; not set: not sent, the model's default applies (Qwen3.5 recommends 1.5 for reasoning) |
| `num_ctx`, `num_predict` | 16384, 6144 | Context window and the maximum number of tokens to generate (`num_predict` must be smaller) |
| `findings_per_request` | 1 | Findings (or groups) decided per request, fewer if they do not fit the context window. With 1 the model concentrates on one finding; more is faster |
| `chars_per_token` | 2.5 | Estimate the tool uses to fit findings into `num_ctx − num_predict`; lower is safer |

**`[llm.reasoning.security]`, `[llm.reasoning.code_quality]`, `[llm.reasoning.test_quality]`** (optional): the reasoning model's settings for one area. Every key of `[llm.reasoning]` except `model` is possible; keys that are not set come from `[llm.reasoning]`. Example: `findings_per_request = 5` for code quality. The audit lists these settings under "Method and limits".

**`[llm.threat_model]`**: the project's threat model (see [Threat model](#threat-model); what belongs in it and how to write it: [README](../../README.md#threat-model-before-step-2)). A threat model committed to the project is always used as it is; `create` and `docs_kib` only apply when a project has no confirmed one yet.

| Key | Default | Meaning |
|---|---|---|
| `create` | `"manual"` | `"manual"`: the tool writes a template with a hint per section, the user writes the threat model and confirms it (no model). `"generate"`: three questions in the terminal, the reasoning model (`[llm.reasoning]`) drafts the threat model from them and the documentation (not the code), the user corrects and confirms it. Not the default since its draft for the OWASP Benchmark named sinks as untrusted inputs and folders that are not shipped as shipped |
| `docs_kib` | 24 | KiB of `README*`, `SECURITY*` and `docs/` the reasoning model reads for the draft; less if `num_ctx − num_predict` is smaller |
| `context_chars` | 2500 | Characters of the confirmed threat model the models see; longer texts are cut. Every security request repeats it |

The models must be installed in Ollama (`ollama pull <model>`), the decision model only if the pre-filter is on. The tool checks this at the start and names missing models.

## Threat model

Before step 2 (and before step 6 with `--evaluate`), the tool needs a confirmed threat model of the project, in eight sections: software and use, untrusted inputs (the trust boundaries), data that is not attacker-controlled, security-relevant operations (the sinks, and what cryptography, hashes, random numbers, cookies and the session are used for), security controls, shipped, not shipped, and assumptions to check. It is written by the user (committed to the project as `.code-analysis/threat-model.md`, put into `<OUTPUT_DIR>/<project>/`, or from the tool's template, `create = "manual"`, the default) or drafted by the reasoning model from three questions and the project's documentation (`create = "generate"`) and then corrected and confirmed by the user. What belongs in each section, how to write it and the flow are described in the [README](../../README.md#threat-model-before-step-2); the code is in `scheduler/src/scheduler/threat_model.py`, the prompt of the draft in `threat_model.md`.

In step 6 only the security area uses it: `{{THREAT_MODEL}}` in `security_prefilter.md`, `security_decision.md` (both `## Context`) and `security_report.md` (`## System`). It comes from the run folder (`threat-model.md`), without HTML comments and shortened to `context_chars`. Without a threat model the pre-filter is skipped, the other prompts get "No threat model was provided for this run.", and the notes of the area and the audit say so.

## 1. Preparing the items

The tool reads the results of steps 2 to 5 from the run folder and builds the items the models decide:

| Area | Item | Id | Built from |
|---|---|---|---|
| Security | Static finding with the category `security`, `correctness`, `reliability` or none | `S-0001` | `step3-static-analysis/findings.json` |
| Security | Dependency finding | `D-0001` | `step4-dependencies/findings.json` |
| Code quality | Group of lint findings: same tool, rule and scope | `L-001` | `step2-linting/findings.json` (exact duplicates removed) |
| Code quality | Group of static findings with another category: same tool, rule and scope | `L-001` (numbered together with the lint groups) | `step3-static-analysis/findings.json` (exact duplicates removed) |
| Test quality | Group of failed tests of a suite with the same failure message (numbers, paths and quoted text left out) | `T-001` | `step5-tests/tests.json` |
| Test quality | Source file the tests did not load or cover to less than `weak_line_rate` (half) of its lines | `F-0001` | `step5-tests/coverage.json`, `mutants.json` |
| Test quality | Mutant the tests ran but did not detect (`Survived`) | `M-0001` | `step5-tests/mutants.json` |

**Findings of step 3** are divided by their tool's own classification, the `category` in `findings.json` (see [static analysis](../staticAnalysis/README.md)): OpenGrep takes it from the rule's metadata. In runs before 2026-12-18, SonarQube took it from the software quality of the issue's highest impact (security hotspots are always `security`); step 6 evaluates these runs as before.
- `security`: security.
- `correctness` (OpenGrep) and `reliability` (SonarQube, earlier runs): security as well. Both mean bugs, and bugs can have security consequences; a finding rated too high is better than one overlooked. Examples: OpenGrep's `double_goto` (the pattern of the "goto fail" bug in a TLS check) and `tempfile-insecure` (`tempfile.mktemp`) are `correctness` rules without a CWE; SonarQube's `S8786` (a regular expression with super-linear backtracking) is `reliability`.
- No category: security. Without a category the tool cannot tell, so the finding stays where it is checked more strictly.
- Every other category (`maintainability`, `best-practice`, `portability`, `performance`, …): code quality, grouped like the lint findings.

The ids of static findings count all findings of `findings.json` (`S-0005` is the fifth), so the security items have gaps. The reason for the split: in a run on a TypeScript project, only 15 of the 614 findings in the security area were security findings by their tool's classification. 494 came from one OpenGrep i18n rule. The reasoning model wrote a text for each of them, which took 66 of the 87 minutes of step 6. With the split, that run has 31 security items (12 `security`, 11 `reliability`, 5 `correctness`, 3 dependencies), and the 594 other findings are 31 code quality groups.

**Duplicates** (security only) are merged by the tool, not by a model:
- static findings in the same file at overlapping lines with the same rule or a shared CWE, also across tools;
- dependency findings of the same package and ecosystem with the same advisory (its id or an alias, e.g. a GHSA and its CVE) and the same or an unknown version.

One finding per group is kept: the most precise one (with CWE, smallest range; for dependencies the OSV-Scanner finding with version, CVSS and fixed versions). The others get the label `DUPLICATE`.

**Scope** of a file, from its path: `generated` (left out by step 2), `vendored` (`vendor/`, `third_party/`, `node_modules/`, …), `test` (test folders and test file names), `docs/examples`, `ci`, `scripts` or `main`.

**What a model sees:** the facts of each item in compact form, e.g. tool, rule, severity, CWE, message, file, line, scope and the code of the finding, read from the project as step 2 left it. The limits are set in `[llm.input]`. For weakly tested files, the declarations in the file (classes, functions). Never the complete result files.

**Code of a security finding** (`security_excerpt`):
- `"lines"` (default): `code_context_lines` lines before and after the finding, at most `code_chars` characters.
- `"calls"`: the function the finding is in and the functions it calls, at most `code_chars` characters together. Each part has a title line, e.g. `--- same file: Test.doSomething (lines 132-148), called at line 66 ---`:
  - **The finding's function** from its header to 3 lines after the finding. Code after that cannot change the data that reaches the finding. If that is longer than `code_chars`: the header and as many lines up to the finding as fit.
  - **Called functions,** only for calls in the lines shown, also in other files of the same language family, up to `call_depth` levels deep. Nearer calls come first: level 1 before level 2. A function that does not fit in the rest of `code_chars` is left out, and a smaller one after it can still come in. A function already shown is not shown again (cycles).
  - **Which function a call reaches:**
    - Without a receiver, or with `this`/`self`: a function of that name in the same file, preferably of the same class.
    - With a class name (`Utils.encode(`, `new Test().run(`, also qualified `a.b.Utils.encode(`): the method of that class, preferably in the same file.
    - With a variable: the method of the variable's declared type (`Thing thing` → `thing.run(`). If that type is an interface, the methods of its implementations come too.
    - Python `module.run(`: the function in the file named after the module.
  - **Left out:** calls with more than 3 possible targets, calls whose target the code does not name, and code outside the project (libraries, the JDK).
  - Without a function around the finding, or in another language: the lines as with `"lines"`.
  - **Limits:** The structure comes from heuristics, not from a compiler. Functions are found by braces (in Python by indentation) and calls by `name(`. Overloads, types that only follow from assignments, and callers of the finding's function are not resolved. If an interface has several implementations, the excerpt shows all of them, because only the running program knows which one is used.
  - **Languages:** Java, Kotlin, Scala, Groovy, JavaScript/TypeScript, C#, Rust, Go, Swift and Python. The index of functions is built once per language family when it is first needed. It covers at most 20,000 files and leaves out vendored and build folders.

Measured on the OWASP Benchmark for Java (2,513 security findings in test cases, without comments). In 1,598 of them, the logic that makes a case safe or not is in a helper method below the finding:

| Excerpt | Characters (median / max) | Helper method complete |
|---|---|---|
| `"lines"`, 30 lines, `code_chars = 3000` | 2,066 / 2,893 | 43 % |
| `"lines"`, 60 lines, `code_chars = 5000` | 3,087 / 4,954 | 69 % |
| `"calls"`, `call_depth = 2`, `code_chars = 3000` | 1,691 / 3,000 | 97 % |

## 2. Pre-filter

Optional (`[llm.prefilter]`, `prefilter.py`), security only, because only this area has a threat model. The decision model answers one question per finding: can it matter under the threat model? Whether the finding is right or exploitable is not asked; the model therefore gets the finding without its code.

- **Call:** Ollama's decision endpoint `POST /v1/systemone`, with a shared input (`## Context`) and one `choice` question per finding with the labels `RELEVANT` and `NOISE`. It returns the probability of each label, no text. A request holds at most `max_questions` findings and `max_input_kib` of text: Ollama scores every question with its own copy of the shared input, so the memory a request needs grows with the number of questions.
- **Dropped** is a finding only if the probability of `NOISE` is at least `min_probability`. Everything else goes to the reasoning model, also findings without a valid answer.
- **Traceable:** a dropped finding keeps its record in `decisions.json` (`"label": "NOISE", "decided_by": "prefilter"`) and is listed in the audit. All findings keep the verdict (`prefilter`), so another threshold can be judged without a new run; `--resume` applies it without asking the decision model again.
- **Skipped** without a threat model; the console and the audit say so.

**Why 0.8:** measured on the OWASP Benchmark for Java, in the requests of seven evaluations with three decision models (the one with clef:27b was not finished: 2,574 of 2,786 findings). 1,626 findings belong to real vulnerabilities, and 534 should be `NOISE` (files that are not shipped, rules without security relevance).

| Dropped from a probability of | Real vulnerabilities lost, worst evaluation |
|---|---|
| 0.6 | 188 |
| 0.7 | 25 |
| 0.8 | 0 |
| 0.9 | 0, but at most 79 findings dropped |

At 0.8, pplx-decider-flash dropped 96 to 298 of the 534 findings (depending on the prompt and the excerpt), clef-flash:9b 377, and clef:27b 87 (of the 432 it had seen). These are the probabilities of the earlier prompt with three labels on one project, so measure again with the current prompt.

Whether the pre-filter saves time depends on its model: clef:27b took 9.6 seconds per finding and would have dropped 3 % of them.

## 3. Decisions

The reasoning model is called through `POST /api/chat` with a JSON schema for the answer (`format`), `think` and the generation options of `[llm.reasoning]`, or of the area's own table (`decide.py`).

| Area | Labels (the first is the default) |
|---|---|
| Security | `REAL`, `FALSE_POSITIVE`, `NOISE` |
| Code quality (per group) | `REAL`, `FALSE_POSITIVE`, `NOISE` |
| Failed tests | `PROJECT` (a defect in the code or the tests), `ENVIRONMENT` (no network, a missing service, the time limit, …) |
| Weakly tested files | `CRITICAL` (security, data integrity, money, core logic, public API, parsing, …), `NON_CRITICAL` |
| Surviving mutants | `TEST_GAP`, `LOW_VALUE` (logging, `toString`, defensive code, …), `POSSIBLY_EQUIVALENT` |

- **Request:** the system message is the prompt's `## Context`, the labels with their descriptions and `## Answer`; the user message is `## Question`, once per finding. At most `findings_per_request` findings of the same prompt that fit the context window.
- **Answer** per finding, in this order, so the model gives its reasons before it decides:

  | Field | Content |
  |---|---|
  | `reason` | Why this label |
  | `label` | One of the labels |
  | `title` | Title of the entry in the report |
  | `recommendation` | Only for labels that call for action: `REAL`, `PROJECT`, `CRITICAL`, `TEST_GAP` |
  | `review_hint` | Only if a person should check the decision |

- **Not valid** (no JSON, a finding missing, no valid label, no reason, title or recommendation): the request is split in half and asked again; a single finding is asked again with another seed, `retries` times. After that, a valid label with a reason counts without the missing text; otherwise the finding gets the default label (`decided_by: "default"`). Either way the area is `partial`.
- **To review** are decisions with a `review_hint` and those with the default label. A reasoning model gives no probabilities, so there is no confidence any more.
- `decisions.json` is also written when the evaluation stops in the middle.

```json
{"id": "S-0042", "label": "FALSE_POSITIVE", "title": "…", "reason": "…", "recommendation": null, "review_hint": null,
 "review": false, "decided_by": "model",
 "prefilter": {"label": "RELEVANT", "probabilities": {"RELEVANT": 0.94, "NOISE": 0.06}, "confidence": 0.94, "dropped": false}}
```

**Duration:** every finding is a request with its own reasoning. With gpt-oss:20b on a Mac (17 to 19 tokens per second, measured in earlier runs), 30 to 60 seconds per finding are to be expected (estimated, not measured yet): about one to two days for the 2,786 security findings of the OWASP Benchmark. If it stops, go on with `--resume`.

## 4. Reports

For each area the tool builds the report from the decisions (`report.py`); the texts of the entries are those of the decisions.

- **Security:** `REAL` findings of at least `security_single_severity` (default: `high`, `error`, `critical`) get one entry each (`E-001`), with all merged ids in `source_ids`, tools, rule ids, CWE/CVE/other identifiers, location or package with the fixed versions, severity as the tools report it and the decision. All other findings are grouped: static findings by tool, rule and label, dependency findings by package and label; a group of one is an entry like a single finding. A group has `count`, `files`, `severities`, `scopes` and every location (`locations`), and shows the texts of its most severe finding (`texts_from`); every finding keeps its own decision and reason (`findings`). Sorted: `REAL` first (by severity, then size), then `FALSE_POSITIVE`, then `NOISE`. The findings the pre-filter dropped are listed apart (`prefiltered`, by rule or package). Every input id is in exactly one place. Also: the number of findings of step 3 that are in the code quality report.
- **Code quality:** one group per lint or static analysis group (`G-001`) with tool, rule, the tool's category (static analysis only), count, files, severity, every location (file and lines; the models only see the samples), sample locations and messages; the findings of step 2 and of step 3 counted separately; formatter changes from `changes.patch` (tools that changed files, files, added and removed lines, the first hunk as an example, at most 10 lines copied verbatim); excluded files grouped by reason.
- **Test quality:** one entry per item (`E-001`): failed tests, weakly tested files, surviving mutants; the test runs, coverage and mutation results of step 5.

**Summary:** one request per area to the reasoning model, with the statistics and the entries with their titles and (shortened) reasons; the longest lists are cut if they do not fit the context window. The complete answers of the decisions (recommendation, review hint, full reason) are in the report and the audit, not in this request. For code quality the groups come separately (`{{ENTRIES}}`), with the same title and shortened reason. If they do not fit, every group keeps at least its title, and the most important ones (`REAL`, highest severity, most findings) keep their reason longest; only if not even the titles fit are the least important ones left out (`groups_left_out` in the facts). It writes `summary_text` and `run_notes`; code quality also the kinds of formatter change and notes on unusual exclusions; test quality also assessments of the test runs, the coverage and the mutation testing. An answer that is not valid is asked again with another seed, `retries` times; then the summary stays empty and the area is `partial`.

## 5. Audit

The tool writes the final audit into the run folder, from the reports alone (no model):

- **`audit.md`:**
  1. Overview: project, commit, date, languages, models, the status of steps 2 to 6.
  2. Key figures: `REAL` security findings by severity, findings the pre-filter dropped, `REAL` code quality groups, test results, coverage, mutation score, decisions to review.
  3. Security: summary, the `REAL` entries with their number of findings, CWE and OWASP, location, reason and recommendation, the filtered ones with their reason; every finding of a group in a collapsible list per group (files with their lines, or the advisories of a package with installed and fixed versions). The reason of a group belongs to one of its findings, whose location is named. Below, the findings the pre-filter dropped, with the probability.
  4. Code quality: summary, the `REAL` groups with reason, recommendation and where they are (the first location and how many more in the table, every file with its lines in a collapsible list per group), the filtered groups with their first location, the formatter changes with the example, the excluded files.
  5. Test quality: summary, test runs, coverage, mutation testing, failed tests caused by the project, critical files with little coverage, test gaps.
  6. Review list: every decision with a review hint, and those without a valid answer (default label).
  7. Method and limits: the tools and versions of each area, the models with their settings, whether the pre-filter ran and from which probability it dropped, how many answers came from an earlier evaluation (`--resume`), the threat model (source, confirmation, SHA-256, and its text in a collapsible block; or a note that there was none), and that rules of OpenGrep are named by CWE and OWASP.
- **`audit.json`:** the same content as data, with the reports of step 6 except the rules of OpenGrep (below).

**The audit may be passed on, the other results may not.** The rule sets of OpenGrep may not be passed on, not even in part (Semgrep Rules License v1.0: "This license does not allow you to distribute the rules", "including any portion of those rules"), and the results of steps 3 and 6 contain their ids, messages and, in `opengrep.sarif`, their descriptions. The audit therefore names the findings of OpenGrep (`UNNAMED_RULE_TOOLS` in `evaluation/audit.py`) by CWE and OWASP only, from the rule's metadata in `step3-static-analysis/findings.json`: in the tables of security (column "CWE / OWASP"), in the lists of a group's findings, in the findings the pre-filter dropped and in code quality ("opengrep (best-practice)" in place of the rule). A finding without CWE and OWASP is named by its tool alone. The rules of the other tools (SonarQube, the linters) stay named. The reports of step 6 (`report.json`) keep the ids and messages, for checking the run.

Not covered: the texts of the reasoning model are used as written, and it sees the rule id and message of every finding. Its title, reason, recommendation and summary may therefore name a rule or repeat its message. The prompts of step 6 have a TODO for this (`security_decision.md`, `quality_decision.md`, `security_report.md`, `quality_report.md`); until it is done, read the texts before passing the audit on.

The texts of the reasoning model are used as written. Headings are German when `report_language` is German, English otherwise. The audit can be written again from the reports with `python -m scheduler.evaluation.audit <run folder>`; evaluations of earlier versions are refused, so their audit stays as it is.

## Models and memory

- The two models are **never loaded at the same time**. Before the pre-filter, a loaded reasoning model is unloaded; after it, the decision model is unloaded, and the decisions only start once it is gone; at the end, the reasoning model is unloaded.
- After **3 failed requests in a row** (Ollama unreachable, or a server error such as a crashed model runner), step 6 stops instead of sending more requests. Requests Ollama rejects (4xx) do not count.

## Running

Step 6 runs after step 5 with every `bin/code-analysis` run. To run only step 6 and the audit on the results of an earlier run, e.g. after changing a prompt or a model:

```sh
bin/code-analysis --evaluate ~/code-analysis-results/<project>/<date_time>Z
```

The folder must be below `OUTPUT_DIR`. An earlier `step6-llm-evaluation/` folder and audit are **replaced**; copy the run folder first to keep them. Exit code 9 means step 6 is incomplete: `[llm]` invalid, Ollama unreachable or a model missing, findings without a valid decision, or an area without its summary.

To go on where an evaluation stopped, add `--resume`:

```sh
bin/code-analysis --evaluate ~/code-analysis-results/<project>/<date_time>Z --resume
```

One rule decides what is reused: a request that is exactly the same as a logged one (model with its digest, prompts, finding, options, schema) is answered from the log in `requests/`, every other request is asked. So:
- a stopped evaluation goes on with the first finding without an answer;
- after a change, only what it affects is asked again: the threat model only security, `think` only the reasoning model, another `min_probability` only the findings that are no longer dropped and the summary;
- failed requests are asked again. An answer that was not valid is reused, because the same request with the same seed gives it again; a higher `retries` asks with further seeds.

New requests are numbered after the kept ones; when an area is finished, the logs it no longer needs are removed. `reused_requests` in `summary.json` and the audit's method section say how many answers came from the log; durations and tokens include them. Evaluations of earlier versions of the tool cannot be continued (exit code 1, nothing is changed).

## Results

| Path | Content |
|---|---|
| `audit.md`, `audit.json` | The final audit |
| `threat-model.md`, `threat-model.json` | The threat model the run used (written before step 2; `--evaluate` writes the project's current one): text, source (project or results folder), confirmation time, SHA-256 |
| `step6-llm-evaluation/summary.json` | Models (name, digest), the threat model (source, confirmation, SHA-256, characters, shortened or not), the settings of `[llm]`, per area: status (`ok`, `partial`, `failed`, `skipped`), items, duplicates, and for the pre-filter (security), the decisions and the report: requests, durations, tokens, labels, decisions to review; notes |
| `step6-llm-evaluation/<area>/items.json` | The prepared items: ids, facts, duplicates, code context; for code quality groups every location |
| `step6-llm-evaluation/<area>/decisions.json` | Per item: label, title, reason, recommendation, review hint and flag, who decided (`decided_by`: model, default, tool, prefilter); with the pre-filter its verdict (`prefilter`); duplicates with `duplicate_of` |
| `step6-llm-evaluation/<area>/decisions_info.json` | The evaluation that made the decisions: start, reasoning model (name, digest), settings, statistics, the pre-filter with its model and settings, the `[llm.input]` settings and (security) the threat model's source and SHA-256 |
| `step6-llm-evaluation/<area>/report.json` | The area's report: structure by the tool, texts from the decisions, summary by the reasoning model |
| `step6-llm-evaluation/<area>/requests/` | Every request and answer (`NNN-prefilter.json`, `NNN-decision.json`, `NNN-report.json`) with the digest of the model, including the reasoning of the reasoning model; used by `--resume` |

## Prompts

The prompts are Markdown files in [`scheduler/src/scheduler/evaluation/prompts/`](../../scheduler/src/scheduler/evaluation/prompts/), part of the scheduler image (changes need `up -d --build`):

| File | Model | Used for |
|---|---|---|
| `security_prefilter.md` | decision | Pre-filter of the security findings |
| `security_decision.md`, `quality_decision.md`, `test_failure_decision.md`, `test_file_decision.md`, `test_mutant_decision.md` | reasoning | Decisions |
| `security_report.md`, `quality_report.md`, `test_report.md` | reasoning | Summary of an area |
| `threat_model.md` | reasoning | Draft of the threat model with `create = "generate"` (before step 2; `## System`, `## Request`) |

Each file starts with an introduction for humans that is not sent. The `## ` sections below it are the parts the tool uses:
- `## Context` (rules, facts of the run, threat model), `## Question` (per finding) and `## Labels` with one `### LABEL` section per label, the first one being the default;
- decisions also `## Answer`: what to write into the fields of the answer;
- reports: `## System` and `## Summary` with `{{FACTS}}`, in `quality_report.md` also `{{ENTRIES}}` (the groups with title and shortened reason). `## Entries` is no longer sent.

### Adapting the prompts

The rules in the decision prompts were written for a decision model that only chose a label. For a model that reasons:

**Decisions (`*_decision.md`)**
1. **Say how to check, not only what to choose.** For findings about data reaching a sink, in this order: where does the data come from (name the line), is it replaced, validated or encoded on the way, does it reach the flagged call, is the code shipped? For dependencies: installed version, fixed version, scope.
2. **Separate the finding types.** Findings that do not depend on input (weak hash, weak random numbers, weak cryptography, cookie flags) need their own question: what is the value used for? They made up 147 of the 162 real vulnerabilities clef-flash:9b discarded.
3. **Define the evidence for `FALSE_POSITIVE`.** Only if the code shown proves it, and the reason has to name the line.
4. **Remove "you may guess"** (rule 1 of `security_decision.md`). What is missing belongs in `review_hint`, and the rule has to say which label applies then (`REAL`).
5. **Keep `REAL` for "cannot be excluded", use `review_hint` for "I am not sure".** Say when a hint is wanted; otherwise the model writes one for every finding or for none.
6. **No "think step by step".** `think` controls the reasoning. Each rule once: repetitions cost reasoning tokens in every request.

**Pre-filter (`security_prefilter.md`)**
- One question, judged only by the threat model; no rule about right or wrong, exploitability or severity.
- "When in doubt `RELEVANT`". Name the typical noise (files that are not shipped, rules without security relevance), and say that weak cryptography, hashes and random numbers are never noise because of missing input data.
- As short as possible: the model reads it once per finding. Measure the threshold again after every change.

**Reports (`*_report.md`)**
- Only `## System` and `## Summary`. Remove the sentences about a classification model, final decisions, `low_confidence` and `review_hint`, and the section `## Entries`.
- "Summarize the decisions, claim nothing that is not in the facts." Explain `dropped_by_prefilter` if the summary should mention it.
- Say which numbers count entries or groups and which count findings, and that a group's `count` is its number of findings; otherwise the model mixes them up.

**All prompts:** the data first (`{{ITEM}}`, `{{ENTRIES}}`, `{{FACTS}}`), the task after it. With a long input, a model follows the instruction at the end more reliably.

The security and code quality prompts are based on the first prompts of this step (`docs/LLMAudit/prompts/`, in the git history up to commit `911ecab`); counting and grouping were moved from the prompts into the tool.

