"""Write scheduler/src/scheduler/taint/cwes.toml: the selected CWEs with name and description from MITRE.

  uv run scheduler/tools/cwe_selection.py --json > selection.json   (fills the MITRE cache too)
  python3 scheduler/tools/make_cwes.py selection.json scheduler/src/scheduler/taint/cwes.toml

The few-shot examples below are a draft, chosen by hand (see the header of cwes.toml).
"""
import json, re, sys
from pathlib import Path

api = json.loads(next(Path.home().joinpath(".cache/code-analysis/cwe-selection").glob("cwe-api-*.json")).read_text())
weak = {w["ID"]: w for w in api["Weaknesses"]}
sel = json.loads(Path(sys.argv[1]).read_text())
out = Path(sys.argv[2])

def langs(entry):
    result = []
    for language in entry["languages"]:
        result += ["JavaScript", "TypeScript"] if language == "JavaScript/TypeScript" else [language]
    return result

# Few-shot examples (IRIS: 3-4 per CWE, p. 20): API in the notation of the candidates; for sinks the argument.
SOURCES = {
    "Java": ("javax.servlet.http.HttpServletRequest.getParameter", "java.lang.String.trim"),
    "C#": ("System.Console.ReadLine", "System.String.Trim"),
    "JavaScript": ("URLSearchParams.get", "JSON.stringify"),
    "TypeScript": ("express.Request.get", "JSON.stringify"),
    "Python": ("flask.request.args.get", "builtins.len"),
    "Rust": ("std::env.var", "std::string::String.len"),
}
SINKS = {
    "CWE-79": {
        "Java": ("(javax.servlet.http.HttpServletResponse.getWriter()).println, argument 0", "org.owasp.encoder.Encode.forHtml"),
        "C#": ("Microsoft.AspNetCore.Http.HttpResponse.WriteAsync, argument 0", "System.Net.WebUtility.HtmlEncode"),
        "JavaScript": ("document.write, argument 0", "dompurify.sanitize"),
        "TypeScript": ("express.Response.send, argument 0", "escape-html.default"),
        "Python": ("flask.make_response, argument 0", "markupsafe.escape"),
        "Rust": ("actix_web::HttpResponseBuilder.body, argument 0", "html_escape.encode_text"),
    },
    "CWE-78": {
        "Java": ("java.lang.Runtime.exec, argument 0", None),
        "C#": ("System.Diagnostics.Process.Start, argument 0", None),
        "JavaScript": ("child_process.exec, argument 0", None),
        "TypeScript": ("child_process.execSync, argument 0", None),
        "Python": ("os.system, argument 0", "shlex.quote"),
        "Rust": ("std::process::Command.new, argument 0", None),
    },
    "CWE-89": {
        "Java": ("java.sql.Statement.executeQuery, argument 0", None),
        "C#": ("System.Data.SqlClient.SqlCommand.<init>, argument 0", None),
        "JavaScript": ("(mysql.createConnection()).query, argument 0", None),
        "TypeScript": ("pg.Pool.query, argument 0", None),
        "Python": ("((sqlite3.connect()).cursor()).execute, argument 0", None),
        "Rust": ("rusqlite::Connection.execute, argument 0", None),
    },
    "CWE-94": {
        "Java": ("javax.script.ScriptEngine.eval, argument 0", None),
        "C#": ("Microsoft.CodeAnalysis.CSharp.Scripting.CSharpScript.EvaluateAsync, argument 0", None),
        "JavaScript": ("global.eval, argument 0", None),
        "TypeScript": ("vm.runInNewContext, argument 0", None),
        "Python": ("builtins.exec, argument 0", None),
    },
    "CWE-22": {
        "Java": ("java.io.File.<init>, argument 0", "org.apache.commons.io.FilenameUtils.getName"),
        "C#": ("System.IO.File.ReadAllText, argument 0", "System.IO.Path.GetFileName"),
        "JavaScript": ("fs.readFileSync, argument 0", "path.basename"),
        "TypeScript": ("fs.createReadStream, argument 0", "path.basename"),
        "Python": ("builtins.open, argument 0", "werkzeug.utils.secure_filename"),
        "Rust": ("std::fs.read_to_string, argument 0", None),
    },
    "CWE-502": {
        "Java": ("java.io.ObjectInputStream.<init>, argument 0", None),
        "JavaScript": ("node-serialize.unserialize, argument 0", None),
        "TypeScript": ("js-yaml.load, argument 0", None),
        "Python": ("pickle.loads, argument 0", None),
    },
    "CWE-918": {
        "Java": ("java.net.URL.<init>, argument 0", None),
        "JavaScript": ("axios.get, argument 0", None),
        "TypeScript": ("global.fetch, argument 0", None),
        "Python": ("requests.get, argument 0", None),
        "Rust": ("reqwest.get, argument 0", None),
    },
    "CWE-90": {
        "Java": ("javax.naming.directory.DirContext.search, argument 1", "org.owasp.esapi.Encoder.encodeForLDAP"),
        "C#": ("System.DirectoryServices.DirectorySearcher.<init>, argument 0", None),
        "Python": ("(ldap.initialize()).search_s, argument 2", "ldap.filter.escape_filter_chars"),
    },
    "CWE-643": {
        "Java": ("javax.xml.xpath.XPath.evaluate, argument 0", None),
        "C#": ("System.Xml.XmlNode.SelectNodes, argument 0", None),
        "JavaScript": ("xpath.select, argument 0", None),
        "TypeScript": ("xpath.select, argument 0", None),
        "Python": ("(lxml.etree.parse()).xpath, argument 0", None),
    },
    "CWE-501": {
        "Java": ("(javax.servlet.http.HttpServletRequest.getSession()).setAttribute, argument 1", None),
    },
}

def q(text):
    return json.dumps(text, ensure_ascii=False)

lines = ['''# The CWEs of the taint analysis (step 3) and what the prompt tells the reasoning model about them.
# DRAFT (2026-12-18), to be reviewed: the examples were chosen by hand, one per label and language, in the
# notation of the candidates (owner.method; "(x.f()).m": m called on the return value of x.f; "<init>": a
# constructor; for JavaScript "module.default": the module called itself). IRIS gives 3-4 examples per CWE
# (Li et al., ICLR 2025, p. 20); here: a source, a sink, a sanitizer where a common one exists, and an API
# that is none of them. A language without examples gets none in its prompt.
# Name and description: MITRE CWE REST API (cwe-api.mitre.org/api/v1/cwe/weakness), read on 2026-12-18.
# Group and languages: docs/taintAnalysis/cwe-selection.md (scheduler/tools/cwe_selection.py).
''']
entries = [(e, "top25") for e in sel["selected"]] + [(e, "benchmark") for e in sel["benchmark"]]
for entry, group in entries:
    cid = f"CWE-{entry['cwe']}"
    w = weak[str(entry["cwe"])]
    languages = langs(entry)
    lines.append("[[cwe]]")
    lines.append(f"id = {q(cid)}")
    lines.append(f"name = {q(w['Name'])}")
    description = re.sub(r"\s*\(Roles:[^)]*\)\s*$", "", " ".join(w["Description"].split()))
    lines.append(f"description = {q(description)}")
    lines.append(f"group = {q(group)}")
    lines.append(f"languages = [{', '.join(q(l) for l in languages)}]")
    lines.append("")
    for language in languages:
        lines.append(f"[cwe.examples.{q(language)}]")
        source, none = SOURCES[language]
        lines.append(f"source = {q(source)}")
        sink = SINKS[cid].get(language)
        if sink:
            lines.append(f"sink = {q(sink[0])}")
            if sink[1]:
                lines.append(f"sanitizer = {q(sink[1])}")
        lines.append(f"none = {q(none)}")
        lines.append("")
out.write_text("\n".join(lines).rstrip() + "\n")
print("written", len(entries))
