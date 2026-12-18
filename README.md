# Code-Analysis-Tool
Code analysis tool using locally hostesd LLMs as evaluators. The Scheduler for the Tool is writen in python

The tool itself ist deployed in docker using the docker compose file in /docker and uses a variety of static tools together with llms running in Ollama you can see the structure and what technoligies are used in this flow chart:

![Tool workflow](docs/toolflow_en.png)

## Running the tool

Requirements: Docker (Docker Desktop on macOS/Windows) and, for the LLM evaluation, [Ollama](https://ollama.com) running on the host.

1. Configure the deployment (once):
   ```sh
   cp docker/.env.example docker/.env
   ```
   In `docker/.env`, set:
   - `PROJECTS_DIR` to the folder that contains your projects. It is mounted **read-write** at the same path inside the container, so you can paste host paths unchanged. Only projects below this folder can be analyzed.
   - `OUTPUT_DIR` to the folder for the results, outside your projects. It is created if missing.
   - `SONARQUBE_ADMIN_PASSWORD` and `SONARQUBE_DB_PASSWORD` for SonarQube (step 3). The admin password needs at least 12 characters with an uppercase and a lowercase letter, a digit and a special character. The tool sets it on SonarQube's first start; you log in with it at http://localhost:9000.
2. Build the tool images: linters/formatters, OpenGrep, the SonarQube scanners, the dependency checks and the test images. Do this once, and again after changes in `docker/linters/`, `docker/static-analysis/`, `docker/dependencies/`, `docker/tests/` or the rule sets in `[opengrep]` of `code-analysis.toml`. It downloads the toolchains (about 5 GB; the five test images of step 5 take about 10 GB more disk space):
   ```sh
   docker compose -f docker/docker-compose.yml --profile tools build
   ```
3. Build and start the containers (from the repository root):
   ```sh
   docker compose -f docker/docker-compose.yml up -d --build
   ```
   The scheduler container starts and waits; nothing is analyzed yet. The SonarQube server and its database start too and keep running. SonarQube needs at least 4 GB of RAM (give Docker Desktop enough memory). On Linux it also needs `sudo sysctl -w vm.max_map_count=524288` and `sudo sysctl -w fs.file-max=131072` (see SonarQube's Linux pre-installation guide).
4. Run the tool, from any terminal and as often as you like:
   ```sh
   bin/code-analysis
   ```
   It asks for the project path and runs the analysis inside the container. The container keeps running afterwards for the next run. To skip the prompt, pass the path: `bin/code-analysis --path /path/to/project`. To only check whether a project is accepted, without changing anything, add `--check-only`. To run only the LLM evaluation (step 6) on the results of an earlier run: `bin/code-analysis --evaluate <run folder>`.

   To call it from anywhere as `code-analysis`, link the script into a folder on your `PATH`, e.g. `ln -s "$PWD/bin/code-analysis" ~/.local/bin/code-analysis`. Without the script (e.g. on Windows): `docker exec -it code-analysis-scheduler code-analysis`.
5. Stop the containers when you are done (SonarQube's data stays in Docker volumes; `down -v` would delete it):
   ```sh
   docker compose -f docker/docker-compose.yml down
   ```

After changes to the scheduler code, rebuild with `up -d --build` again.

### Configuration

All settings are in one file, [`code-analysis.toml`](code-analysis.toml) in the repository root. The container mounts the repository folder read-only (at `/app/repository`) and reads the file at every run, so changes need no rebuild, except for the OpenGrep rule sets (they are built into the image). The folder is mounted rather than the file, so saving the file in any way works while the container runs: a mounted single file would keep pointing to the old file when an editor saves by replacing it ("code-analysis.toml is missing"). After changing `docker/docker-compose.yml`, recreate the container (`docker compose -f docker/docker-compose.yml up -d`).

| Section | Step | Content |
|---|---|---|
| `[opengrep]`, `[opengrep.rulesets.<name>]` | 3 | Active rule sets and their definitions |
| `[taint]`, `[llm.reasoning.taint]` | 3 | Taint analysis after IRIS: on or off, the CWEs, APIs per request, taint across files; the reasoning model's own values for it |
| `[tests]`, `[tests.mutation]` | 5 | Network and time limit of the test runs; scope and time limit of mutation testing |
| `[llm]`, `[llm.input]`, `[llm.prefilter]`, `[llm.reasoning]` | 6 | Ollama address, report language, areas; what the models see; the optional pre-filter (decision model) with its threshold; the reasoning model, which makes the decisions, with its parameters |
| `[llm.threat_model]` | before 2, 6 | How a missing threat model is made (`create`: written by you from a template, the default, or drafted by the tool), how much documentation the draft reads, how much of it step 6 sees |

### Acceptance check (step 1)

A project is accepted when:
- its primary language (largest share of source code) is one of C#, Java, JavaScript, TypeScript, Python or Rust (C and C++ were removed on 2026-12-18),
- it uses a package manager for that language, e.g. `pyproject.toml` / `requirements.txt`, `package.json`, `pom.xml` / `build.gradle`, `*.csproj`, `Cargo.toml`,
- it is a git repository without uncommitted changes. Later steps (formatter) modify files, so every change must be reviewable and revertible with git.

Language shares are bytes of source code per language, as on GitHub. Generated files are not counted (see [Generated files](docs/linterConventions/README.md#generated-files)); the output names how many were left out.

| Exit code | Meaning |
|---|---|
| 0 | Project accepted (and, without `--check-only`, steps 2 to 6 completed) |
| 1 | Invalid input or no project selected |
| 2 | Language not supported, or no source code found |
| 3 | No package manager found for the primary language |
| 4 | Not a git repository, or uncommitted changes |
| 5 | Step 2 incomplete: `OUTPUT_DIR`, Docker or a tool image missing, a tool failed, or a project file could not be moved back |
| 6 | Step 3 incomplete: OpenGrep or SonarQube failed, e.g. `[opengrep]` in `code-analysis.toml` invalid, a tool image missing or outdated, the SonarQube server not running or `SONARQUBE_ADMIN_PASSWORD` missing |
| 7 | Step 4 incomplete: Docker or a tool image missing, a dependency check failed, or a lock file could not be generated (completely) |
| 8 | Step 5 incomplete: `[tests]` in `code-analysis.toml` invalid, Docker or a test image missing, or the tests of a suite could not be run (e.g. the build failed) or their coverage or mutation testing failed |
| 9 | Step 6 incomplete: `[llm]` in `code-analysis.toml` invalid, Ollama unreachable or a model missing, or findings without a valid decision or an area without its summary |
| 10 | No confirmed threat model: no terminal to answer the questions (e.g. CI), aborted, `OUTPUT_DIR` missing, or no draft from the reasoning model |
| 125 | (`bin/code-analysis` only) Docker or the container is not running |

### Threat model (before step 2)

Whether a security finding matters depends on facts the finding does not show: who can reach the software, which data an attacker controls, what the code does with it, which protection is in place, and what is shipped. Step 6 therefore gets a threat model of the project: a short Markdown file, written, or at least checked line by line, by someone who knows the project. Only the security area of step 6 uses it: the pre-filter, the decisions and the summary.

#### What belongs in it

Eight sections, with the headings of the template. Each section holds facts about the project, one line per list item, as concrete as possible: modules, folders, classes, file formats, protocols, libraries.

| Section | Content | Example | Does not belong here |
|---|---|---|---|
| `## Software and use` | What kind of software it is, how it is deployed and used, who can reach it and how | "Java web application (WAR) in Tomcat, reachable over HTTPS by anyone on the network; no user accounts." | |
| `## Untrusted inputs (trust boundaries)` | The sources: where attacker-controlled data comes in, and which part of the project reads it | "Query parameters, headers, cookies and body of HTTP requests to the controllers in `src/main/java/…/web`"; "Image files players load at run time, decoded in `gdx/jni/gdx2d`" | Where the data goes (queries, commands, files, HTML): those are operations |
| `## Not attacker-controlled` | Data that is trusted, and why | "Arguments a developer passes through the library's API"; "Configuration files packaged in `src/main/resources`"; "Database contents the application creates at startup" | Single variables or findings ("`bar` in X is a constant") |
| `## Security-relevant operations` | What the software does that an attacker could abuse, with the system it uses (the sinks); what cryptography, hashes, random numbers, cookies and the session are used for | "SQL queries on PostgreSQL through JPA and plain JDBC"; "Random numbers (`java.util.Random`) only for game logic, not for keys or tokens" | Inputs |
| `## Security controls` | Protection the project uses, and where; also what is missing | "Thymeleaf templates escape all HTML output"; "Spring Security: every route except `/login` needs a session"; "No authentication" | Statements that particular code is safe |
| `## Shipped` | What reaches the users: the build artifact and the folders or modules in it | "The WAR built from `src/main`"; "The modules `core` and `backends`, published to Maven Central" | |
| `## Not shipped` | Folders and modules outside the artifact | "`src/test`, `tools/`, `scripts/`, the CI configuration" | A folder that is also under Shipped |
| `## Assumptions to check` | What the author is not sure about | "none" | |

Each section answers a question the models cannot answer from the finding alone:
- **Software and use:** who can attack the software at all, and how can they reach it?
- **Untrusted inputs, Not attacker-controlled:** can an attacker control the data that reaches the flagged code (injection, path traversal, cross-site scripting)?
- **Security-relevant operations:** does the flagged operation matter in this project? A weak random number generator is a vulnerability for session tokens, not for the dice of a game.
- **Security controls:** does the project have a protection the scanner does not know, e.g. templates that escape HTML?
- **Shipped, Not shipped:** is the code or the dependency part of the product, or only of tests and the build?

**Rules:**
- **Facts about the project, not about findings.** "The XSS findings in `ReportController` are false positives" does not belong in it: that is the decision the model is asked to make, and a wrong sentence would hide every real issue it covers.
- **No instructions to the models,** e.g. "label the findings in `legacy/` as NOISE". How to decide is defined in the prompts; the threat model provides the facts.
- **Sources and sinks apart.** An untrusted input says where data comes from, an operation says what the software does with it. Listed as an input, "SQL statements built from user input" tells the model that every query contains user input.
- **Shipped follows the build artifact,** not the folders of the repository. No folder is in both lists.
- **Short.** The models see at most `context_chars` characters of it (default 2,500, `[llm.threat_model]` in `code-analysis.toml`); the tool prints a note when it is longer. The models read it with every security request.
- **Up to date.** A new endpoint, input format or dependency changes the threat model. Committed to the project, it is reviewed like code.

#### How to write it

Recommended: someone who knows the project writes it from the template (`create = "manual"`, the default) and commits it as `.code-analysis/threat-model.md`. Work through the project in this order:

1. **Build artifact → Shipped, Not shipped.** Read the build configuration: `<packaging>` and the modules in `pom.xml`, `build.gradle`, `files`, `main` and `bin` in `package.json`, the packages in `pyproject.toml`, the workspace members in `Cargo.toml`, the `*.csproj` files, a `Dockerfile`. What ends up in the artifact is shipped, the rest is not.
2. **Entry points → Software and use, Untrusted inputs.** Search the code for where data comes in: HTTP handlers (`@WebServlet`, `@RequestMapping`/`@GetMapping`, Express or Fastify routes, Flask, FastAPI or Django views, ASP.NET controllers), `main` and the parsing of command line arguments, readers of files and network data (parsers, decoders, message consumers), and for a library its public API. Note for each who can reach it.
3. **Operations.** The dependencies and the code show the systems: database drivers and ORMs, process execution, file system access, LDAP, XML and XPath, template engines and HTML output, deserialization, HTTP clients. Then cryptography, hashes, random numbers, cookies and the session: what are they used for?
4. **Controls.** Frameworks and libraries that authenticate, validate, encode or bind parameters (e.g. Spring Security, OWASP ESAPI or the OWASP Java Encoder, templates that escape HTML, an ORM), where they are used, and what is missing.
5. **Check** the text against the list below, then commit it, or confirm it in the terminal.

A coding assistant that can search the repository can help with steps 1 to 4, because it reads the code, unlike the tool's draft. Use one only if the code may leave the machine, and check its result against the same list.

**Checklist before confirming:**
- [ ] Every untrusted input is a source, where data comes from, not a query, command or file the data reaches.
- [ ] Every operation names its system; the purpose of cryptography, hashes, random numbers and cookies is stated.
- [ ] The controls describe the project; no line says that particular code or findings are safe.
- [ ] Shipped follows the build artifact; no folder is in both lists.
- [ ] No instructions to the models.
- [ ] Not longer than `context_chars`; "none" under a section without content.

#### Letting the tool draft it (`create = "generate"`)

If a project has no threat model, the tool asks three questions in the terminal (end an answer with an empty line). The reasoning model (`[llm.reasoning]`) writes a draft from the answers, the facts of step 1 (languages, package managers, top-level folders with their scope) and the project's `README*`, `SECURITY*` and `docs/` (up to `docs_kib`, prompt `threat_model.md`), and is unloaded again. The tool prints the path of the draft: read it, correct it in an editor, save it, and answer `c` (confirm), `r` (new answers, new draft; the previous draft is kept as `threat-model.md.previous`) or `a` (abort).

This is no longer the default: the model reads the documentation, but not the code. Its draft for the OWASP Benchmark for Java (gpt-oss:20b, confirmed without corrections in a test run)
- listed sinks as untrusted inputs ("JDBC/SQL statements constructed from user input", "System commands invoked from application code"),
- put `scripts/`, `data/`, `results/`, `scorecard/`, `VMs/` and `tools/` under Shipped, although only the WAR built from `src/main` is shipped,
- and listed `README.md` both under Shipped and under Not shipped.

A draft therefore needs the same checklist as a threat model written by hand. Security-relevant operations and security controls usually have to be added by hand, because the documentation rarely names them.

#### Where the tool looks for it

After step 1 the tool looks for a confirmed threat model, in this order:

1. `<project>/.code-analysis/threat-model.md`, committed to the project. It is used as it is, without confirmation in the terminal (step 1 only accepts a clean working tree, so it is committed), e.g. for CI.
2. `<OUTPUT_DIR>/<project>/threat-model.md` with `threat-model.json` (`<project>` as in the names of the run folders). The `.json` records the confirmation (time, SHA-256 of the text) and how the text was made. A text you put there yourself is shown once for confirmation (`c`) and used without asking after that. A text changed after its confirmation has to be confirmed again.

If there is none, `create` in `[llm.threat_model]` decides what happens: with `"manual"` the tool writes the template, with the headings and a hint per section (HTML comments, which the models do not see), to `<OUTPUT_DIR>/<project>/threat-model.md`; fill it in, save it and confirm it in the terminal. With `"generate"` it writes a draft (see above). A file with headings only does not count.

Without a terminal and without a confirmed threat model, the tool stops with exit code 10.

Each run copies the threat model it used into its folder (`threat-model.md`, `.json`); `--evaluate` uses the project's current one. Only the security area of step 6 uses it, shortened to `context_chars`.

### Linters and formatters (step 2)

After the project is accepted, the tool runs a fixed formatter and linter per language, as defined in [docs/linterConventions/README.md](docs/linterConventions/README.md). It covers every supported language found in the project, however small its share (e.g. a single Python file in a Java project). A language is skipped in step 2 only if git knows none of its files (all of them ignored or in vendored/build folders).

- **What changes in the project:** the formatters and automatic fixes change files in the project. The changes stay **uncommitted**: review them with `git diff`, then commit or discard them. Until then, step 1 rejects the project on the next run. Configuration files of the project that the tools would otherwise read (`.editorconfig`, `.globalconfig`, `biome.json`) are moved out during the run and moved back afterwards.
- **Builds for the linters of C# and Java:** after formatting, the tool builds a copy of the project in the run folder; the project itself is not built.
  - **C#:** `dotnet build` with the .NET analyzers of the SDK in Microsoft's mode `Recommended` (145 rules as warnings instead of the 29 dotnet format applies by default). The findings come from the compiler's SARIF logs.
  - **Java:** the project's Maven or Gradle build compiles the code, and PMD gets the classpath (`--aux-classpath`) to resolve types.
  - **If a build fails,** the note says so and the step continues as without the build: C# with dotnet format's results only, PMD without type information. Details: [C#](docs/linterConventions/README.md#c), [type information for PMD](docs/linterConventions/README.md#type-information-for-pmd).
- **Generated files** (e.g. SWIG or protobuf output, minified JavaScript) are neither formatted nor linted. They are recognised by their content, see [Generated files](docs/linterConventions/README.md#generated-files).
- **How the tools run:** each tool runs in a fresh container of its language image (`code-analysis/lint-<language>`). The scheduler starts these containers through the Docker socket. Project code that the tools execute, such as build scripts or .NET analyzers, only runs in those containers, which don't get the socket.
- **Results** for step 6 are written to `OUTPUT_DIR/<project>/<date_time>Z/` (UTC):

| Path | Content |
|---|---|
| `run.json` | Project, commit, start time, result of step 1 |
| `step2-linting/summary.json` | One entry per tool: version, commands, exit codes, status (`ok`, `partial`, `failed`, `skipped`), duration, changed files, number of findings, notes |
| `step2-linting/findings.json` | Findings of all tools in one format: tool, rule, severity, message, file, line, column |
| `step2-linting/changes.patch` | All changes the tools made to the project |
| `step2-linting/excluded-files.json` | Generated files that were neither formatted nor linted, each with the reason |
| `step2-linting/<language>/<tool>/` | Raw output of each tool (SARIF reports, stdout/stderr) and the tool's own `changes.patch` |

### Static code analysis (step 3)

After step 2, OpenGrep and SonarQube Community Build analyse the project in parallel, as defined in [docs/staticAnalysis/README.md](docs/staticAnalysis/README.md). Step 3 also runs when a tool of step 2 failed, and each tool runs even if the other fails.

**OpenGrep** searches for vulnerabilities with rule sets, and with taint rules the tool makes for the project.
- **Rules:** OpenGrep ships no rules. The rule sets are defined in `[opengrep.rulesets.<name>]` of [`code-analysis.toml`](code-analysis.toml), and `active` under `[opengrep]` lists the active ones:
  - `opengrep-rules`, the OpenGrep fork of the Semgrep rules;
  - `semgrep-rules`, Semgrep's current rules. Results produced with them must not be published (see [Licenses](docs/staticAnalysis/README.md#licenses)).

  To switch, edit `active` in that file and rebuild the OpenGrep image (`docker compose -f docker/docker-compose.yml --profile tools build opengrep`). Only active rule sets are downloaded. A new rule set needs an `[opengrep.rulesets.<name>]` entry. The rules are stored only in the local image, never in this repository.
- **Taint analysis after IRIS** ([docs/taintAnalysis/README.md](docs/taintAnalysis/README.md)): before the scan, the tool extracts the external APIs the project calls (with their type or module), the reasoning model of `[llm.reasoning]` labels them as sources, sinks or sanitizers for each CWE of `[taint]` (30 APIs per request, reasons only for the relevant ones), and the labels become OpenGrep taint rules (rule set `llm-taint`) that run in addition to the rule sets and follow data across files. Without Ollama, OpenGrep scans with the rule sets only and step 3 is incomplete. `[taint] enabled = false` turns it off.
- **What it scans:** the working tree as step 2 left it, with the files git knows. OpenGrep's built-in default ignore list applies (e.g. `tests/`, `build/`, `vendor/`, `node_modules/`), and the project's `.semgrepignore` is ignored. With `--taint-intrafile`, the rules of the rule sets follow data across functions within a file; only the generated taint rules follow it across files (`--enable-interfile`, OpenGrep 2.2.0).
- **How it runs:** in a fresh container of `code-analysis/opengrep`, without network and with the project mounted read-only, so it cannot change the code.

**SonarQube** finds bugs, code smells, vulnerabilities and duplications, and measures the code (lines, complexity).
- **Server:** SonarQube Community Build 26.9 with PostgreSQL, started by `up -d`. Its web interface at http://localhost:9000 shows each analysed project with its history (user `admin`, `SONARQUBE_ADMIN_PASSWORD`).
- **Languages:** C#, Java, JavaScript, TypeScript, Python and Rust, with the official analyzers.
- **Rules:** the default quality profile "Sonar way" of each language. The project's `sonar-project.properties` is ignored, and so are the folders and generated files that steps 1 and 2 leave out.
- **How it runs:** the scanners (`code-analysis/sonar-scanner`, `code-analysis/sonar-dotnet`) work on a copy of the project in the run folder, so the project is not changed. Java projects are compiled first with their Maven or Gradle, because SonarQube's Java analysis needs the bytecode. Projects with C# are analysed during `dotnet build`. If a build fails, the language is analysed with less precision or not at all, and the status is `partial`.

**Results** for step 6 go into the same run folder:

| Path | Content |
|---|---|
| `step3-static-analysis/summary.json` | Per tool: version, commands, exit codes, status (`ok`, `partial`, `failed`, `skipped`), duration, rule sets or quality profiles, findings per severity and category, SonarQube's metrics and duplicated files, notes |
| `step3-static-analysis/findings.json` | Findings of both tools in one format: tool, rule set, rule, severity, message, language, file, position, category, CWE, OWASP, confidence, likelihood, impact |
| `step3-static-analysis/opengrep/` | OpenGrep's JSON and SARIF reports, stdout/stderr |
| `step3-static-analysis/taint/` | Taint analysis: extracted calls and APIs per language (`apis/`), the labels with their reasons and every request (`specs/`), the generated rules (`rules/`), `summary.json` (candidates, requests, labels per CWE, control count: how many calls the patterns of the labelled APIs match) |
| `step3-static-analysis/sonarqube/` | SonarQube's scanner parameters and logs, and the Web API answers (`api/`: issues, hotspots, metrics, duplications, rules) |

**Docker socket on Linux:** the scheduler needs the group of `/var/run/docker.sock` to start containers. The default (991) fits Docker Desktop. On Linux, set `DOCKER_SOCKET_GID` in `docker/.env` to the output of `stat -c %g /var/run/docker.sock`; the tool prints the right value if it is wrong.

### Dependencies (step 4)

After step 3, the project's dependencies are checked for known vulnerabilities, as defined in [docs/dependencyAudit/README.md](docs/dependencyAudit/README.md).
- **Stage 1:** OSV-Scanner checks the lock files of all ecosystems.
- **Stage 2:** the audit of each package manager step 1 found: npm, Yarn, pnpm, Bun, `cargo audit`, `dotnet package list --vulnerable` and `pip-audit`.
- **Parallel:** all checks run at the same time.

**How it runs:**
- All checks work on a copy of the project in the run folder.
- Missing lock files (e.g. `Cargo.lock`, `package-lock.json`, `packages.lock.json`, `gradle.lockfile`) are generated there with the package manager's own command; the project is not changed.
- Gradle: every configuration of every module is locked, also build tooling (e.g. plugin configurations). Each Gradle finding is tagged with its configurations and a scope (`runtime`, `compile`, `test`, `tooling`).

**Network:** the checks query OSV.dev, deps.dev and the package registries. Package names and versions of the project leave the machine.

**Gaps:**
- Maven and Gradle have no audit of their own, but OSV-Scanner covers them.
- Conda is not checked at all.

| Path | Content |
|---|---|
| `step4-dependencies/summary.json` | Coverage per manifest (lock file committed, generated, partial, failed or not supported; tools), per check: version, commands, status, findings per severity, notes; Gradle findings per scope |
| `step4-dependencies/findings.json` | Findings in one format: tool, package manager, manifest, package, version, advisory id and aliases (CVE, GHSA, …), severity, CVSS, summary, fixed versions, URL; for Gradle the configurations and the scope |
| `step4-dependencies/osv-scanner/`, `audits/` | Raw reports of OSV-Scanner and of each audit |
| `step4-dependencies/lockfiles/` | The lock files generated for the checks |

### Tests (step 5)

After step 4, the tool finds and runs the project's tests, measures their coverage and tests them with mutants, as defined in [docs/testAnalysis/README.md](docs/testAnalysis/README.md).

- **Finding the tests:**
  - A test suite holds the tests of one build unit, e.g. a Python project, a `package.json`, a Maven or Gradle build, a .NET test project or a Cargo workspace.
  - Tests are found from the files git knows, with the default conventions of the test frameworks (e.g. pytest's `test_*.py`, Jest's `__tests__/` and `*.test.js`, JUnit's `@Test`, Rust's `#[test]`).
  - A language without tests is named in the output and noted in the results.
- **Running the tests:**
  - Each suite runs in a fresh container of its language's test image (`code-analysis/test-<language>`), on a copy of the project, with the project's framework or build tool: pytest, Jest/Vitest/Mocha/`node:test`/Bun, Maven/Gradle, `dotnet test`, `cargo test`.
  - Failing tests are results, not errors.
  - JavaScript tests that need a browser (Playwright, Cypress, Karma) and Conda environments are not run.
- **Network:** the tests execute the project's code, so they run **without network** by default.
  - Only the download of the dependencies before them has network.
  - To let the tests use the network, set `network = true` under `[tests]` in [`code-analysis.toml`](code-analysis.toml). Only do this if you trust the project's code.
  - The same file sets the time limit per test run (`time_limit_minutes`, default 60, `0` for no limit). The tool reads it at every run.
- **Changes of step 2:** if step 2 changed the project, the tests also run on the last commit (HEAD), and tests that end differently are listed. Without differences, nothing is reported.
- **Coverage:** after the tests, a second run measures the line and branch coverage with one tool per language: coverage.py, Jest/Vitest/c8, JaCoCo, coverlet, cargo-llvm-cov. There is no minimum. It counts the program's source files, not the tests; source files no test loaded are listed.
- **Mutation testing:** mutmut, StrykerJS, PIT, Stryker.NET and cargo-mutants change the source code in small ways and check whether the tests notice. Tests that failed are left out where the tool allows it (StrykerJS cannot: such suites are skipped). `[tests.mutation]` in [`code-analysis.toml`](code-analysis.toml) sets the scope and the time limit:
  - `mode = "sample"` (default): a reproducible random sample of `sample_files` (default 20) source files the tests cover. `mode = "full"`: every source file, which can take hours on large projects.
  - `time_limit_minutes` (default 60, `0` for no limit) per mutation run; results written until then are kept.

| Path | Content |
|---|---|
| `step5-tests/summary.json` | The test suites (language, folder, package manager or build tool, frameworks, test files), the languages without tests and those not checked; per test run: tool, version, status, number of tests per outcome, failed tests, commands, notes; differences to HEAD if any; coverage and mutation score per suite |
| `step5-tests/tests.json` | Every test: suite, id, outcome (`passed`, `failed`, `error`, `skipped`), duration, failure message |
| `step5-tests/coverage.json` | Coverage per source file: lines, branches, uncovered line numbers; source files no test loaded |
| `step5-tests/mutants.json` | Every mutant: file, line, kind, change, state (`Killed`, `Survived`, `NoCoverage`, …); the source line of mutants the tests did not detect |
| `step5-tests/<nn>-<language>-<folder>/` | Logs and raw reports of each run (`run/`, `run-head/` for the comparison, `coverage/`, `mutation/`) |

### LLM evaluation and audit (step 6)

After step 5, two local models evaluate the results, as defined in [docs/LLMAudit/README.md](docs/LLMAudit/README.md):
- **Areas:**
  - security: step 4, and the findings of step 3 that OpenGrep or SonarQube classify as security issues or bugs (`security`, `correctness`, `reliability`) or do not classify;
  - code quality: step 2, and the other findings of step 3 (maintainability, best practice, portability, …);
  - test quality: step 5.
- **The tool** assigns ids, merges duplicate findings (also across tools), groups the code quality findings by tool, rule and scope, and counts.
- **The pre-filter** (optional, security only): a decision model drops findings that are noise according to the threat model, e.g. in code that is not shipped. It judges nothing else, and it drops a finding only if it is very sure (`min_probability`, default 0.8).
- **The reasoning model** decides every other finding or group, e.g. `REAL`, `FALSE_POSITIVE` or `NOISE`, and gives the reason, a title, a recommendation and, if a person should check the decision, a hint. At the end it summarizes each area.
- **The reports and the audit** (`audit.md`, `audit.json` in the run folder) are built by the tool from the decisions.

The models must be installed in Ollama (`ollama pull <model>`); they are never loaded at the same time. They are set in [`code-analysis.toml`](code-analysis.toml): `[llm.prefilter]` (`enabled = false` turns the pre-filter off; its model is then not needed), `[llm.reasoning]` and, for single areas, `[llm.reasoning.security]` etc. The reasoning model decides one finding per request by default, so step 6 takes long on projects with thousands of security findings; `findings_per_request` trades accuracy for time.

To run step 6 again on an earlier run, e.g. after changing a prompt: `bin/code-analysis --evaluate ~/code-analysis-results/<project>/<date_time>Z`. This replaces the earlier evaluation; copy the run folder first to keep it. To go on where an evaluation stopped, add `--resume`: every request that was already answered is not asked again (details in [docs/LLMAudit/README.md](docs/LLMAudit/README.md#running)).

| Path | Content |
|---|---|
| `audit.md`, `audit.json` | The final audit: overview, key figures, security, code quality, test quality, review list, method and limits. The only results that may be passed on: they name OpenGrep rules by CWE and OWASP only (license of the rule sets, `docs/LLMAudit/README.md`) |
| `step6-llm-evaluation/summary.json` | Models, settings, per area: status, items, pre-filter, decisions, requests, durations, tokens |
| `step6-llm-evaluation/<area>/` | `items.json`, `decisions.json` (label, reason, who decided), `report.json` and every request and answer (`requests/`: prefilter, decision, report) |

### Ollama

The container reaches Ollama at `http://host.docker.internal:11434` (change it with `OLLAMA_BASE_URL` in `docker/.env`). With Docker Desktop the default Ollama setup works. On Linux, Ollama must listen on all interfaces (`OLLAMA_HOST=0.0.0.0 ollama serve`), and `HOST_UID` / `HOST_GID` should be set in `docker/.env` so files written by the tool keep your ownership.

### Network

All containers join the bridge network `code-analysis-net`, including the linter/formatter containers of step 2 (they download dependencies, e.g. crates, NuGet packages, or Maven and Gradle dependencies for the builds of C# and Java). The OpenGrep container of step 3 has no network: its rules are part of the image or generated in the run folder. The taint specification of step 3 reaches Ollama from the scheduler, like step 6. The SonarQube scanners use the network to reach the server (`http://sonarqube:9000`) and, for builds, the dependencies. The SonarQube server is published only on `127.0.0.1:9000`. The containers of step 4 use the network to resolve dependencies and to query OSV.dev, deps.dev and the registries. In step 5, only the download of the dependencies has network; the tests themselves run without it (`--network none`) unless `[tests]` in `code-analysis.toml` allows it.

### Development

```sh
cd scheduler
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
.venv/bin/pytest
```

Step 6 and the taint specification of step 3 are tested with a fake Ollama. The integration tests of steps 2 to 5 run the real tool images and are skipped by default; those of steps 4 and 5 need internet access. The SonarQube tests also need the running server (`up -d`) and `SONARQUBE_ADMIN_PASSWORD` (environment or `docker/.env`). They need a folder that Docker can mount; on macOS the temporary folder is not shared, so use one below your home folder:

```sh
CODE_ANALYSIS_DOCKER_TEST_DIR=~/code-analysis-results/_itest .venv/bin/pytest -m docker
```
