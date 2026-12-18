# Taint analysis after IRIS

This document defines the taint analysis of step 3 (see `docs/toolflow_en.png`). It follows IRIS (Li et al., "IRIS: LLM-Assisted Static Analysis for Detecting Security Vulnerabilities", ICLR 2025): the APIs a project calls are extracted, a language model labels them as taint sources and sinks for one CWE at a time, and the static analysis runs with these specifications. Rule sets know only the sources and sinks their authors wrote down; the generated rules cover the libraries the project actually uses.

It runs in step 3, before the OpenGrep scan. Since 2026-12-18 (SonarQube, which ran in parallel, was removed the same day).

```
Step 3 ── OpenGrep: 3a API extraction → 3b taint specification (Ollama) → 3c rules → scan (rule sets + llm-taint)
```

| Part | `summary.json` entry | What happens |
|---|---|---|
| 3a | `api-extraction` | OpenGrep with extraction patterns finds every call; the tool resolves the type or module of its receiver |
| 3b | `taint-specification` | The reasoning model labels the external APIs per CWE: source, sink or sanitizer |
| 3c | (in `opengrep`) | One taint rule per language and CWE, run with the rule sets in the same scan |

If Ollama is not reachable, the model is not installed or 3b fails otherwise, OpenGrep scans with the rule sets only; `taint-specification` is `failed` and step 3 is incomplete. If the project has no language with an extractor, 3a and 3b are `skipped`. `[taint] enabled = false` turns the whole part off. After 3b the model is unloaded, so the memory is free for step 6.

## Configuration

`[taint]` in `code-analysis.toml` (outside `[opengrep]`, so a change needs no image rebuild):

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Taint analysis on or off |
| `cwes` | the seven of the [selection](#cwe-selection) | CWEs of the CWE Top 25 group |
| `benchmark_cwes` | `CWE-90`, `CWE-643`, `CWE-501` | CWEs of the benchmark group; `[]` turns them off |
| `apis_per_request` | `30` | APIs per request (IRIS: 30 for external APIs) |
| `interfile` | `true` | The generated rules follow taint across files |

The model is the reasoning model of `[llm.reasoning]`; `[llm.reasoning.taint]` can set other values for 3b (e.g. `think`, `num_ctx`), like `[llm.reasoning.<area>]` for step 6. Every CWE must be described in `scheduler/src/scheduler/taint/cwes.toml`; an unknown key or CWE is an error.

## 3a: API extraction

The extraction is a port of `Auswertung/apis_extrahieren.py` of the thesis (Java) to all languages of the tool. OpenGrep runs once with the extraction patterns of the project's languages (`--json`, no network, project read-only); the tool then reads the matches with their byte offsets and resolves each call.

For every call the tool records the file, line, kind (method, function, constructor), receiver, method, number of arguments, the type or module of the receiver, how it was resolved, the call whose return value the receiver is (`returned_by`, for chains and for variables assigned from a call), and the origin: `external` (a library), `internal` (the project's own code) or `unknown`.

| Language | Type or module of the receiver from |
|---|---|
| Java | Declarations (local variables, parameters, fields, lambda and for-each variables, catch clauses), imports, the package, `java.lang`, the project's classes, own methods and superclasses. Ported 1:1; on the OWASP Benchmark it gives the same 82,081 calls as the thesis script, with the same fields |
| C# | As Java; `using` directives work like wildcard imports: a class of the project, else the single external namespace (assumed, resolution `using (assumed)`), else only the simple name. `using X = …` aliases, `var x = new T()` |
| Python | `import` and `from … import … as` give the module path (`os.system`, `flask.request.args.get`); builtins have the owner `builtins`. Variables assigned from a class call get the class, from other calls `returned_by` (also through variables: `cur = db.cursor()` after `db = sqlite3.connect()`) |
| JavaScript, TypeScript | `require` (also destructured) and `import` (default, star, named) give the module; calling the module itself is the method `default` (`express()`). Browser and Node globals have the owner `global`. TypeScript: type annotations as in Java (`pool: Pool`) |
| Rust | `use` paths (also nested and with `as`), `Type::function(...)` path calls, variables from `let x: T`, `let x = T::new(...)` and parameters; constructors such as `new` are assumed to return `Self`. Calls of `crate::`, `self::`, `super::` and the project's modules are internal |

**Candidates for 3b** are the external calls with a type or module and the calls with a `returned_by` (owner `(X.f())`: "the value that X.f returns"), grouped by owner, method and number of arguments. Test libraries are left out (JUnit, Mockito, AssertJ, Hamcrest, TestNG, Spring Test; xUnit, NUnit, MSTest, Moq, FluentAssertions, NSubstitute; pytest, unittest, mock, hypothesis; jest, mocha, chai, sinon, vitest, Testing Library, supertest, jasmine; mockall, proptest, quickcheck, rstest), as are files that steps 1 and 2 leave out (generated code, vendored folders). This follows IRIS (A.1, p. 14): external APIs only.

**Limits:**
- Without a type checker the resolution is syntactic. A call on a value of unknown type (e.g. the parameter of an untyped callback, `res.send` in Express) is `unknown` and no candidate.
- Field accesses are no calls: sources such as `req.query` or `request.args` (Python: the call `request.args.get` is a candidate) are not labelled. The rule sets still cover them.
- C#: with several external `using` namespaces, a type keeps its simple name.
- Parameters as sources are missing: in some frameworks the attacker's input is a parameter of the project's own function (Spring `@RequestParam`, `@PathVariable`; ASP.NET Core `[FromQuery]`; Flask routes `def view(name)`). Only calls are labelled, so these are not; the rule sets cover part of them. Fixed patterns per framework could add them, without the model.

## 3b: Taint specification

For every language and every CWE that applies to it (column "Languages" of the [selection](#cwe-selection)), the tool asks the reasoning model about the candidates in batches of 30. The prompt (`scheduler/src/scheduler/taint/prompts/taint_specification.md`) follows IRIS Listing 1 (p. 15):

- **System message:** the task, the three labels, the answer format, and of the run's threat model (`threat-model.md` of the run folder, confirmed before step 2) only the section "Not shipped" (about 200 characters on the OWASP Benchmark instead of about 2,300 for the whole text). A threat model without this section (e.g. one the project wrote itself) is given whole, shortened to `[llm.threat_model] context_chars`; without a threat model the model is told to treat every folder as shipped. `summary.json` of step 3 records which case it was (`threat_model.given`: `section`, `whole`, `none`). An API whose calls are all in parts that are not shipped (tests, build scripts, …) is not relevant.
- **User message:** the CWE's name and description (MITRE), few-shot examples for this language (one source, sink and, if there is one, sanitizer, and one API that is none of them; IRIS A.3, p. 15), and the APIs as CSV: `id,owner,method,arguments,called in`. "called in" lists the folders of the API's calls, most calls first, at most three and "(+N more)"; all of them are in `apis.csv` (column `folders`).
- **Answer** (JSON schema in Ollama's `format`): `{"relevant": [{"id", "label", "sink_args", "reason"}]}`. Only the relevant APIs are named, each with a one-sentence reason; every API left out is none of the three. This keeps the answers short: most candidates are irrelevant.
- **Invalid answers** (no JSON, unknown id or label, a sink argument the API does not have) are dropped entry by entry; an answer that is no JSON is asked again in two halves, down to a single API, which is asked again up to `retries` times and then counted as unlabelled.

| Label | Meaning | Becomes |
|---|---|---|
| `source` | Returns data an attacker controls | `pattern-sources` of every rule of the language |
| `sink` | Uses the data in an unsafe way; `sink_args`: the arguments (from 0) or `"this"` (the receiver) | `pattern-sinks` of the rule of this CWE, with `focus-metavariable` on these arguments |
| `sanitizer` | Returns its input made safe for this CWE | `pattern-sanitizers` of the rule of this CWE |

**Deviations from IRIS:**
- Sanitizers instead of taint propagators: IRIS asks for propagators but does not use them (A.2, p. 14); OpenGrep passes taint through calls by itself and uses sanitizers.
- Only the relevant APIs in the answer, by id, with a reason; IRIS repeats every API and gives no reason.
- One language per request; no internal APIs and no parameters of the project's own functions as sources (IRIS labels these too, with batches of 20, for libraries that others call, p. 14). OpenGrep follows the project's own code by itself, so internal sinks are not needed; and in applications, every parameter of a public function as a source would give many false positives.
- **Sources apply to all CWEs of a language.** The model is asked per CWE, but a source is data an attacker controls whatever the CWE (a request parameter is a source for SQL injection as for XSS), so every rule of a language gets the sources labelled under any CWE. Sinks and sanitizers stay with their CWE. This makes the rules less dependent on the model naming the same source again in every batch; the model needs no more time for it, only OpenGrep checks more sources. Decided on 2026-12-18; to be revisited only if exactly this causes many false positives or noise in the evaluation.
- IRIS checks the paths of the findings with the model afterwards (contextual analysis); in this tool step 6 does that.
- **Threat model and folders** (since 2026-12-18, the user's decision): IRIS's prompt for external APIs (Listing 1) has no context of the project. Here the model gets the section "Not shipped" of the threat model and the folders of the calls, so that APIs used only in parts that are not shipped get no label and no rule. An API that is also called in a shipped folder stays relevant.

**Few-shot examples** are in `cwes.toml`, per CWE and language (draft of 2026-12-18, to be reviewed). For CWEs that do not apply to a language (e.g. CWE-94 in Rust) there are none.

## 3c: Rules

The rules are written by the tool, not by the model: fixed code with a template (`scheduler/src/scheduler/taint/rules.py`). The model gives only the label and, for sinks, the arguments (`sink_args`); type or module, method, number of arguments and `returned_by` come from the extraction, and OpenGrep follows the data flow in the scan. IRIS likewise lets the model only label and puts the specifications into a CodeQL query per CWE (p. 5–6). So the rules are always valid, alike in structure, and every rule traces back to single labels.

One rule per language and CWE with at least one source and one sink, id `<language>.<cwe>` (e.g. `java.cwe-89`), `mode: taint`, severity `ERROR`, metadata `category: security`, `subcategory: [vuln]`, `cwe`, `confidence: MEDIUM` and the labelled APIs. In step 6 the findings land in the security area with no other change.

Patterns per API:

| Language | Pattern |
|---|---|
| Java, C# | Typed metavariable `(T $RECV).m(...)` and the static call `T.m(...)`, with the full and (C#, `java.lang`) the simple name; constructors `new T(...)` |
| TypeScript | `($RECV: T).m(...)` and the constructor binding |
| Python, JavaScript | Module paths (`os.system(...)`, `child_process.exec(...)`): OpenGrep resolves imports and aliases; for modules whose name is no identifier (`js-yaml`) the `require`/`import` binding as `pattern-inside` |
| Rust | Path calls `std::fs::read_to_string(...)`, and `let`/parameter bindings for methods |
| `returned_by` | The chained call (`sqlite3.connect(...).cursor(...).execute(...)`) and the binding through variables as nested `pattern-inside` (up to three levels) |

With `[taint] interfile`, every generated rule has `options: {taint_interfile: true}` and the scan gets `--enable-interfile`. OpenGrep 2.2.0 follows taint across files only for rules with this option (both are needed), so the rules of the rule sets keep their behaviour of before (`--taint-intrafile`, within files).

**Control count.** For every labelled API the tool adds a search rule with the same patterns (`check.<language>.<n>`). They run in the same scan, are removed from the findings, and count how often the patterns of each API match. An API that the extraction found but whose patterns match nothing points to a gap between the tool's type resolution and OpenGrep's.

## CWE selection

Only CWEs with a source and a sink qualify. The selection is reproducible with `uv run scheduler/tools/cwe_selection.py` (`--check` compares it with `[taint]`); its output is [cwe-selection.md](cwe-selection.md).

- **K1 relevance:** in the CWE Top 25 2026 (MITRE, https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html).
- **K2 taint:** at least one established tool has a taint rule for the CWE whose source is untrusted input: CodeQL (commit `1489a32`; queries `@kind path-problem`, `@precision high` or `very-high`, not experimental), semgrep-rules (`a5ad171`) or opengrep-rules (`f1d2b56`) (`mode: taint` with the CWE in `metadata.cwe`); and MITRE does not discourage the CWE for mapping (Pillars and Classes such as CWE-20, CWE-284 are).
- **K3 language:** such a rule exists in one of the tool's languages; the CWE applies to those languages.
- **K4 evaluation (own group):** the taint categories of the OWASP Benchmark, on which the tool is evaluated, if they meet K2 and K3. Whether this group stays on in the shipped tool is decided after the evaluation.

| Group | CWEs |
|---|---|
| Top 25 (K1–K3) | 79 XSS, 78 OS command injection, 89 SQL injection, 94 code injection, 22 path traversal, 502 deserialization, 918 SSRF |
| Benchmark (K4) | 90 LDAP injection, 643 XPath injection, 501 trust boundary violation (Java) |

The four CWEs of IRIS (22, 78, 79, 94) are included. CWE-770 (allocation without limits) was in the Top 25 2025 but is not in the 2026 list; it can be added in `[taint] cwes` (it needs an entry in `cwes.toml`).

## Results

`step3-static-analysis/taint/`:

| Path | Content |
|---|---|
| `apis/extraction-rules.yaml`, `apis/opengrep-apis.json` | The extraction patterns and OpenGrep's matches |
| `apis/<language>/calls.csv` | Every call with its resolution |
| `apis/<language>/apis.csv` | The candidates: owner, method, arguments, calls, files, an example, the folders of the calls |
| `apis/<language>/summary.json` | Calls, share with a type, resolutions, origins |
| `specs/requests/NNN.json` | Every request and answer (prompt, answer, tokens, duration) |
| `specs/labels.json` | The labels: language, CWE, API, label, sink arguments, reason, calls |
| `rules/llm-taint-<language>.yaml` | The generated taint rules and the check rules |
| `summary.json` | CWEs, extraction, specification (requests, invalid answers, tokens, labels per language and CWE), rules, control count, findings per rule |

The findings themselves are in `findings.json` of step 3, rule set `llm-taint`.
