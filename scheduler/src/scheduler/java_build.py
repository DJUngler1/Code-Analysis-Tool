"""Compile Java on a copy of the project with its own Maven or Gradle build (steps 2 and 3).

Step 2 gives PMD the classpath (type information), step 3 gives SonarQube the
bytecode and the libraries. Both run the same commands on the top-most builds:
Maven `compile dependency:build-classpath`, Gradle `classes` and a task of
GRADLE_INIT_SCRIPT that writes the compile classpath. Tests are not compiled.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

GRADLE_INIT_SCRIPT = """\
// Code-Analysis-Tool: writes each Java project's compile classpath for SonarQube.
allprojects {
    plugins.withId('java') {
        def classpath = project.sourceSets.main.compileClasspath
        def target = project.file('code-analysis-classpath.txt')
        tasks.register('codeAnalysisClasspath') {
            doLast { target.text = classpath.files.join('\\n') }
        }
    }
}
"""
CLASSPATH_FILE = "code-analysis-classpath.txt"
# Maven's local repository and Gradle's user home below the cache folder; deleted after the run.
CACHE_DIRS = ("m2", "gradle-home")
_BYTECODE = ("**/target/classes", "**/build/classes/java/main")


def java_build_roots(manifests: Iterable[Path]) -> list[tuple[Path, str]]:
    """Top-most Maven and Gradle builds: (folder relative to the project, "maven" or "gradle")."""
    found: dict[Path, str] = {}
    for manifest in manifests:
        tool = "maven" if manifest.name == "pom.xml" else "gradle"
        found.setdefault(manifest.parent, tool)
    roots: list[tuple[Path, str]] = []
    for folder in sorted(found, key=lambda path: (len(path.parts), path.as_posix())):
        if not any(folder.is_relative_to(root) for root, _ in roots):
            roots.append((folder, found[folder]))
    return roots


def build_command(tool: str, directory: Path, cache_dir: Path, init_script: Path) -> list[str]:
    """Compile and write the classpath; the project's wrapper (mvnw, gradlew) if it has one."""
    if tool == "maven":
        launcher = ["sh", "./mvnw"] if (directory / "mvnw").is_file() else ["mvn"]
        return [*launcher, "-B", "-q", "-DskipTests", f"-Dmaven.repo.local={cache_dir / 'm2'}",
                "compile", "dependency:build-classpath", f"-Dmdep.outputFile={CLASSPATH_FILE}"]
    launcher = ["sh", "./gradlew"] if (directory / "gradlew").is_file() else ["gradle"]
    return [*launcher, "--no-daemon", "-q", "--init-script", str(init_script), "classes", "codeAnalysisClasspath"]


def build_env(cache_dir: Path) -> dict[str, str]:
    return {"GRADLE_USER_HOME": str(cache_dir / "gradle-home")}


def compiled_classpath(workspace: Path) -> tuple[list[Path], list[str]]:
    """The bytecode folders of the builds and the libraries (jars) of their classpath files."""
    binaries = sorted({path for pattern in _BYTECODE for path in workspace.glob(pattern) if path.is_dir()})
    libraries: list[str] = []
    for classpath in sorted(workspace.rglob(CLASSPATH_FILE)):
        for entry in re.split(r"[:\n]", classpath.read_text(encoding="utf-8", errors="replace")):
            if entry.strip().endswith(".jar") and entry.strip() not in libraries and Path(entry.strip()).is_file():
                libraries.append(entry.strip())
    return binaries, libraries
