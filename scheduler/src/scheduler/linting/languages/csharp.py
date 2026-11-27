"""C#: dotnet format, then the .NET analyzers of the SDK in the mode "Recommended".

The project's .editorconfig and .globalconfig files are moved out during both runs.
The analyzers run during `dotnet build` on a copy of the project (as dotnet format
left it), with MSBuild properties that switch on the mode "Recommended" whatever the
project sets, and write one SARIF log per project. If the build fails, the analyzers
are skipped with a note and only dotnet format's results remain, as before
(docs/linterConventions/README.md).
"""

from __future__ import annotations

import re
import shutil
from collections import Counter
from pathlib import Path

from scheduler.linting.hiding import find_files, hidden_files
from scheduler.linting.model import Finding, Status, ToolOutcome, ToolRun
from scheduler.linting.reports import parse_dotnet_report, parse_sarif
from scheduler.linting.session import LintContext, ToolSession, last_lines, run_tool, skipped
from scheduler.workspace import prepare_workspace

LANGUAGE = "C#"
IMAGE = "code-analysis/lint-dotnet:latest"
SUFFIXES = (".cs",)
PROJECT_CONFIGS = (".editorconfig", ".globalconfig")
SOLUTION_SUFFIXES = (".sln", ".slnx")
ANALYZERS = ".NET analyzers"
BUILD_TIMEOUT_SECONDS = 30 * 60
# Global properties win over the project's: the SDK's latest analyzers in Microsoft's mode "Recommended",
# also for projects that target .NET Framework or switch them off, and warnings stay warnings.
ANALYZER_PROPERTIES = (
    "-p:AnalysisLevel=latest", "-p:AnalysisMode=Recommended", "-p:EnableNETAnalyzers=true",
    "-p:RunAnalyzersDuringBuild=true", "-p:TreatWarningsAsErrors=false", "-p:WarningsAsErrors=",
    "-p:CodeAnalysisTreatWarningsAsErrors=false",
)
# Imported at the end of every project of the build (CustomAfterMicrosoftCommonTargets): one SARIF log per
# project and target framework. A global ErrorLog property would be one file for all projects.
SARIF_TARGETS = """<Project>
  <PropertyGroup>
    <ErrorLog>$(CodeAnalysisSarifDir)/$(MSBuildProjectName)-$(TargetFramework)-$([System.Guid]::NewGuid().ToString('N')).sarif,version=2.1</ErrorLog>
  </PropertyGroup>
</Project>
"""
# Microsoft's diagnostics: compiler (CS), .NET analyzers (CA), code style (IDE), runtime analyzers (SYSLIB).
# Others come from analyzer packages the project references (StyleCop, Roslynator, ...): left out.
_MICROSOFT_RULE = re.compile(r"^(CA|CS|IDE|SYSLIB)\d+$")
_RULE_PREFIX = re.compile(r"^[A-Za-z]+")
_BUILD_OUTPUT = frozenset({"bin", "obj"})
_NO_WARN = re.compile(r"<NoWarn\b[^>]*>")
# Project settings dotnet format follows and the tool cannot switch off
# without editing the project files (docs/linterConventions/README.md).
_NOT_IGNORABLE = re.compile(r"<(AnalysisMode|AnalysisLevel|EnforceCodeStyleInBuild)\b[^>]*>")
_ANALYZER_PACKAGES = re.compile(
    r'Include="(StyleCop\.Analyzers|Roslynator\.Analyzers|SonarAnalyzer\.CSharp|Meziantou\.Analyzer'
    r'|Microsoft\.CodeAnalysis\.NetAnalyzers)"'
)


def run(ctx: LintContext) -> list[ToolRun]:
    targets = build_targets(ctx.manifests(LANGUAGE))
    if not targets:
        return [skipped(LANGUAGE, "dotnet format", "no solution or project file (.sln, .slnx, .csproj)")]
    # dotnet format also reads .editorconfig files above the project folder.
    configs = find_files(ctx.mount_root, PROJECT_CONFIGS)
    with hidden_files(ctx.mount_root, configs, ctx.step_dir / "hidden" / "csharp", ctx.errors):
        formatted = run_tool(ctx, LANGUAGE, "dotnet format", IMAGE, lambda session: _format(session, targets, configs))
        # The copy for the build is made while the configuration files are hidden, so it has none.
        analyzed = run_tool(ctx, LANGUAGE, ANALYZERS, IMAGE, lambda session: _analyzers(session, targets, configs))
    return [formatted, analyzed]


def build_targets(manifests: list[Path]) -> list[Path]:
    """Each solution file; without solutions, each project file."""
    solutions = [path for path in manifests if path.suffix in SOLUTION_SUFFIXES]
    return solutions or [path for path in manifests if path.suffix == ".csproj"]


def _format(session: ToolSession, targets: list[Path], hidden: list[Path]) -> ToolOutcome:
    project = session.ctx.project
    notes = [f"{len(hidden)} .editorconfig/.globalconfig file(s) ignored"] if hidden else []
    notes += _not_ignorable_settings(project)
    findings: list[Finding] = []
    failed: list[str] = []
    for index, target in enumerate(targets, start=1):
        report_dir = session.dir / f"report-{index}"
        result = session.run(
            ["dotnet", "format", str(project / target), "--report", str(report_dir), "-v", "minimal"],
            label=f"dotnet-format-{index}",
        )
        report = report_dir / "format-report.json"
        if result.exit_code != 0:
            failed.append(f"{target.as_posix()}: {last_lines(result.stdout + result.stderr)}")
        if report.is_file():
            findings += parse_dotnet_report(report, project=project)

    if failed:
        status = Status.FAILED if len(failed) == len(targets) else Status.PARTIAL
        return ToolOutcome(status, tuple(findings), (*notes, *(f"dotnet format failed for {item}" for item in failed)))
    return ToolOutcome(Status.OK, tuple(findings), tuple(notes))


def _analyzers(session: ToolSession, targets: list[Path], hidden: list[Path]) -> ToolOutcome:
    """dotnet build on a copy with the analyzers in the mode "Recommended"; the findings from the SARIF logs."""
    project = session.ctx.project
    notes = [f"{len(hidden)} .editorconfig/.globalconfig file(s) ignored"] if hidden else []
    notes += _no_warn_settings(project)
    workspace = session.dir / "workspace"
    sarif_dir = session.dir / "sarif"
    shutil.rmtree(sarif_dir, ignore_errors=True)
    sarif_dir.mkdir(parents=True)
    targets_file = session.dir / "code-analysis.targets"
    targets_file.write_text(SARIF_TARGETS, encoding="utf-8")
    failed: list[str] = []
    try:
        prepare_workspace(project, workspace)
        for index, target in enumerate(targets, start=1):
            result = session.run(
                ["dotnet", "build", str(workspace / target), "--nologo", "-v", "q", *ANALYZER_PROPERTIES,
                 f"-p:CustomAfterMicrosoftCommonTargets={targets_file}", f"-p:CodeAnalysisSarifDir={sarif_dir}"],
                workdir=workspace, timeout=BUILD_TIMEOUT_SECONDS, label=f"dotnet-build-{index}",
            )
            if result.exit_code != 0:
                failed.append(f"{target.as_posix()}: {last_lines(result.stdout + result.stderr)}")
        findings, report_notes = _read_sarif_logs(sorted(sarif_dir.glob("*.sarif")), workspace)
    finally:
        shutil.rmtree(workspace, ignore_errors=True)
    if len(failed) == len(targets):
        return ToolOutcome(Status.SKIPPED, notes=(
            *notes, *(f"build failed for {item}" for item in failed),
            "the .NET analyzers did not run; only dotnet format's results"))
    notes += report_notes
    if failed:
        return ToolOutcome(Status.PARTIAL, tuple(findings), (*notes, *(f"build failed for {item}" for item in failed)))
    return ToolOutcome(Status.OK, tuple(findings), tuple(notes))


def _read_sarif_logs(paths: list[Path], workspace: Path) -> tuple[list[Finding], list[str]]:
    """Microsoft's findings in the project's own files, each once (multi-targeting reports them per framework)."""
    findings: dict[tuple, Finding] = {}
    suppressed = build_output = 0
    other: Counter[str] = Counter()
    for path in paths:
        report = parse_sarif(path, language=LANGUAGE, tool=ANALYZERS, project=workspace)
        suppressed += report.suppressed
        for finding in report.findings:
            if finding.file and _BUILD_OUTPUT & set(Path(finding.file).parts[:-1]):
                build_output += 1  # generated during the build (obj/), e.g. GlobalUsings.g.cs
            elif not _MICROSOFT_RULE.match(finding.rule):
                prefix = _RULE_PREFIX.match(finding.rule)
                other[prefix.group(0) if prefix else finding.rule] += 1
            else:
                findings.setdefault((finding.rule, finding.file, finding.line, finding.column, finding.message), finding)
    notes = []
    if suppressed:
        notes.append(f"{suppressed} findings suppressed in the code (#pragma, SuppressMessage)")
    if build_output:
        notes.append(f"{build_output} findings in files the build generated (bin/, obj/) left out")
    if other:
        notes.append("findings of the project's own analyzer packages left out: "
                     + ", ".join(f"{prefix} {count}" for prefix, count in sorted(other.items())))
    return list(findings.values()), notes


def _no_warn_settings(project: Path) -> list[str]:
    """<NoWarn> switches warnings off for the build; the tool cannot override it without the SDK's own entries."""
    return [f"project setting not ignored (applies to the .NET analyzers): NoWarn in {path}"
            for path in _project_files(project) if _NO_WARN.search(_read(project / path))]


def _project_files(project: Path) -> list[str]:
    found: list[str] = []
    for pattern in ("*.csproj", "*.props", "*.targets"):
        for path in sorted(project.rglob(pattern)):
            parts = path.relative_to(project).parts
            if not any(part in {"bin", "obj", "node_modules"} or part.startswith(".") for part in parts[:-1]):
                found.append(path.relative_to(project).as_posix())
    return found


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _not_ignorable_settings(project: Path) -> list[str]:
    notes: list[str] = []
    for path in _project_files(project):
        text = _read(project / path)
        found = sorted({match.group(1) for match in _NOT_IGNORABLE.finditer(text)})
        found += sorted({match.group(1) for match in _ANALYZER_PACKAGES.finditer(text)})
        if found:
            notes.append(f"project setting not ignored (applies to dotnet format): {', '.join(found)} in {path}")
    return notes
