"""Step 6: the code of a security finding as its function and the functions that one calls (security_excerpt)."""

import pytest

from scheduler.evaluation.code import functions_of, mask, strip_comments
from scheduler.evaluation.config import ConfigError, InputConfig, load_config
from scheduler.evaluation.items import SourceReader

SERVLET = """package app;

public class Servlet extends HttpServlet {
  @Override
  public void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
    String param = request.getParameter("q");
    String bar = new Test().doSomething(request, param);
    String safe = Utils.encode(bar);
    Thing thing = ThingFactory.createThing();
    String other = thing.run(safe);
    statement.execute("SELECT " + bar);
    Utils.log(bar);
    response.getWriter().println("done");
    response.getWriter().println("more");
    response.getWriter().println("and more");
  }

  private class Test {
    public String doSomething(HttpServletRequest request, String param) {
      String bar = "{ not a block }";
      if (param != null) {
        bar = param.trim();
      }
      return bar;
    }
  }
}
"""
UTILS = """package app;

public class Utils {
  public static String encode(String value) {
    return clean(value);
  }

  private static String clean(String value) {
    return deeper(value);
  }

  private static String deeper(String value) {
    return value.replace("<", "&lt;");
  }

  public static void log(String value) {
    System.out.println(value);
  }
}
"""
THINGS = {
    "Thing.java": "package app;\n\npublic interface Thing {\n  String run(String value);\n}\n",
    "ThingA.java": "package app;\n\npublic class ThingA implements Thing {\n  public String run(String value) {\n"
                   "    return value;\n  }\n}\n",
    "ThingB.java": "package app;\n\npublic class ThingB implements Thing {\n  public String run(String value) {\n"
                   "    return \"constant\";\n  }\n}\n",
    "ThingFactory.java": "package app;\n\npublic class ThingFactory {\n  public static Thing createThing() {\n"
                         "    return new ThingA();\n  }\n}\n",
}


def make_project(tmp_path, extra=None):
    project = tmp_path / "project"
    source = project / "src" / "app"
    source.mkdir(parents=True)
    (source / "Servlet.java").write_text(SERVLET)
    (source / "Utils.java").write_text(UTILS)
    for name, text in {**THINGS, **(extra or {})}.items():
        (source / name).write_text(text)
    return project


def excerpt(project, line=11, **settings):
    limits = InputConfig(**{"security_excerpt": "calls", "code_chars": 5000, **settings})
    return SourceReader(project, limits).context("src/app/Servlet.java", line)


def titles(text):
    return [row for row in text.splitlines() if row.startswith("--- ")]


def test_function_and_called_functions(tmp_path):
    text = excerpt(make_project(tmp_path))
    first, *called = titles(text)
    assert first.startswith("--- src/app/Servlet.java: Servlet.doPost (lines 4-16), finding at line 11, cut after")
    assert "--- same file: Test.doSomething (lines 19-25), called at line 7 ---" in called
    assert any(row.startswith("--- src/app/Utils.java: Utils.encode") for row in called)
    assert any("ThingFactory.createThing" in row for row in called)
    # an interface: its implementations
    assert any("ThingA.run" in row for row in called) and any("ThingB.run" in row for row in called)
    # depth 2: encode -> clean, but not clean -> deeper
    assert any("Utils.clean" in row for row in called) and not any("Utils.deeper" in row for row in called)
    assert "14:" in text and "15:" not in text  # the function ends 3 lines after the finding
    assert any("Utils.log" in row for row in called)  # line 12 is shown, so its calls are followed


def test_depth_and_cycles(tmp_path):
    project = make_project(tmp_path)
    assert not any("Utils.clean" in row for row in titles(excerpt(project, call_depth=1)))
    assert any("Utils.deeper" in row for row in titles(excerpt(project, call_depth=3)))
    assert len(titles(excerpt(project, call_depth=0))) == 1
    cyclic = "package app;\n\npublic class Loop {\n  public static void a() {\n    b();\n  }\n\n" \
             "  public static void b() {\n    a();\n  }\n}\n"
    (project / "src" / "app" / "Loop.java").write_text(cyclic)
    text = SourceReader(project, InputConfig(security_excerpt="calls", call_depth=5)).context("src/app/Loop.java", 5)
    assert titles(text) == ["--- src/app/Loop.java: Loop.a (lines 4-6), finding at line 5 ---",
                            "--- same file: Loop.b (lines 8-10), called at line 5 ---"]


def test_budget(tmp_path):
    project = make_project(tmp_path)
    for budget in (300, 700, 1200):
        text = excerpt(project, code_chars=budget)
        assert len(text) <= budget
    small = excerpt(project, code_chars=300)
    assert ", shortened ---" in titles(small)[0] and "11:" in small and "…" in small


def test_ambiguous_names_are_left_out(tmp_path):
    many = {f"Other{index}.java": f"package app;\n\npublic class Other{index} {{\n  public String helper(String v) {{\n"
                                  f"    return v;\n  }}\n}}\n" for index in range(5)}
    project = make_project(tmp_path, many)
    (project / "src" / "app" / "Caller.java").write_text(
        "package app;\n\npublic class Caller {\n  public void process(Object some) {\n    some.helper(\"x\");\n"
        "    helper(\"y\");\n  }\n}\n")
    text = SourceReader(project, InputConfig(security_excerpt="calls")).context("src/app/Caller.java", 5)
    assert len(titles(text)) == 1  # neither some.helper (type Object unknown) nor helper (not in this file)


def test_braces_in_strings_and_comments(tmp_path):
    functions, _ = functions_of("A.java", mask(SERVLET, ".java"), ".java")
    spans = {function.title: (function.start, function.end) for function in functions}
    assert spans["Servlet.doPost"] == (4, 16) and spans["Test.doSomething"] == (19, 25)
    tricky = "class A {\n  void f() {\n    // }\n    String s = \"}\"; /* { */\n    char c = '{';\n  }\n}\n"
    assert [(f.title, f.start, f.end) for f in functions_of("A.java", mask(tricky, ".java"), ".java")[0]] \
        == [("A.f", 2, 6)]


def test_other_languages(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text("import os\n\n\ndef handler(value):\n    cleaned = clean(value)\n"
                                    "    os.system(cleaned)\n\n\ndef clean(value):\n    return value.strip()\n")
    (project / "run.sh").write_text("echo 1\necho 2\n")
    reader = SourceReader(project, InputConfig(security_excerpt="calls", code_context_lines=0))
    text = reader.context("app.py", 6)
    assert titles(text) == ["--- app.py: handler (lines 4-6), finding at line 6 ---",
                            "--- same file: clean (lines 9-10), called at line 5 ---"]
    assert reader.context("run.sh", 2) == "2: echo 2"  # unknown language: the lines
    assert SourceReader(project, InputConfig(code_context_lines=0)).context("app.py", 6) == "6:     os.system(cleaned)"


def test_go_raw_strings_and_comment_stripping():
    assert strip_comments("x := `a // b`\n// c\n", ".go") == "x := `a // b`\n\n"
    assert mask('f("a{b")', ".java") == "f(     )"


def test_settings(tmp_path):
    config = tmp_path / "code-analysis.toml"
    config.write_text('[llm.input]\nsecurity_excerpt = "calls"\ncall_depth = 3\n')
    limits = load_config(config).input
    assert (limits.security_excerpt, limits.call_depth) == ("calls", 3)
    assert InputConfig().security_excerpt == "lines"
    config.write_text('[llm.input]\nsecurity_excerpt = "function"\n')
    with pytest.raises(ConfigError, match="security_excerpt must be one of lines, calls"):
        load_config(config)
    config.write_text("[llm.input]\ncall_depth = 9\n")
    with pytest.raises(ConfigError, match="call_depth must be at most 5"):
        load_config(config)
