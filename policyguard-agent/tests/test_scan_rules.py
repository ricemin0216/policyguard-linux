"""Agent extension rules: taint coverage for extra weakness types, merging and toggles."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from policyguard_agent.scan import scan_source
from policyguard_agent.scan_rules import (
    BASE_SANITIZER_OVERLAYS,
    agent_rule_path,
    extension_enabled,
    extension_rules_path,
    merge_rules,
)
from policyguard_engine.core import code_workflow
from policyguard_engine.core.generator import generate_policy
from policyguard_engine.core.registry import VULN_STRATEGY_MAP
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.paths import engine_root
from policyguard_engine.scanning import discover_core

requires_engine = pytest.mark.skipif(
    discover_core() is None, reason="semgrep-core not available; set PG_AGENT_SEMGREP_CORE"
)

NEW_TYPES = {
    "ssti", "xxe", "deserialization", "open_redirect", "xpath_injection",
    "ldap_injection", "file_upload", "nosql_injection", "prototype_pollution", "crlf_injection",
}
NEW_CWES = {
    "ssti": "CWE-1336",
    "xxe": "CWE-611",
    "deserialization": "CWE-502",
    "open_redirect": "CWE-601",
    "xpath_injection": "CWE-643",
    "ldap_injection": "CWE-90",
    "file_upload": "CWE-434",
    "nosql_injection": "CWE-943",
    "prototype_pollution": "CWE-1321",
    "crlf_injection": "CWE-113",
}
VULN_SAMPLE = (
    Path(__file__).resolve().parent / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"
)

APP_PY = r"""from flask import request, render_template_string, redirect, Response
from django.shortcuts import HttpResponseRedirect
import pickle, yaml, marshal
from lxml import etree
from jinja2 import Template, Environment

def ssti():
    tpl = request.args.get("tpl")
    return render_template_string(tpl)
def ssti2():
    return Template(request.args["tpl"]).render()
def ssti3():
    env = Environment()
    return env.from_string(request.form["t"]).render()
def xxe():
    return etree.fromstring(request.data)
def deser():
    return pickle.loads(request.data)
def deser2():
    return yaml.load(request.get_json())
def redir():
    return redirect(request.args["next"])
def redir2():
    return HttpResponseRedirect(request.args["next"])
def xpath():
    tree = etree.parse("doc.xml")
    return tree.xpath(request.args["q"])
def xpath2():
    return etree.XPath(request.form["p"])
def ldap_search(conn):
    import ldap
    return conn.search_s("ou=users", ldap.SCOPE_SUBTREE, "(uid=" + request.args["u"] + ")")
def upload():
    f = request.files["file"]
    f.save("/uploads/" + f.filename)
def safe():
    return render_template_string("hello")
def safe2():
    return yaml.load(request.get_json(), Loader=yaml.SafeLoader)
def safe3():
    return tree.xpath("/static/node")
def safe4():
    import re
    return re.search(r"\d+", request.args["id"], re.I)
def safe5():
    return redirect("/home")
"""

APP_JAVA = """import javax.servlet.http.*;
import java.io.*;
class App {
    void handle(HttpServletRequest request, HttpServletResponse response) throws Exception {
        String next = request.getParameter("next");
        response.sendRedirect(next);
        response.setHeader("X-User", request.getParameter("user"));
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.newDocumentBuilder().parse(request.getParameter("xml"));
        SAXParser saxParser = SAXParserFactory.newInstance().newSAXParser();
        saxParser.parse(request.getParameter("xml"), handler);
        ObjectInputStream ois = new ObjectInputStream(request.getInputStream());
        SpelExpressionParser parser = new SpelExpressionParser();
        parser.parseExpression(request.getParameter("expr"));
        XPath xp = XPathFactory.newInstance().newXPath();
        xp.evaluate(request.getParameter("q"), doc);
        ctx.search("ou=users", "(&(uid=" + request.getParameter("u") + ")(objectClass=person))", controls);
        response.sendRedirect("/home");
        javax.xml.parsers.DocumentBuilder builder = factory.newDocumentBuilder();
        builder.parse(request.getParameter("xml"));
    }
    public String upload(MultipartFile file) throws Exception {
        String name = file.getOriginalFilename();
        File target = new File("/uploads/" + name);
        file.transferTo(target);
        return "ok";
    }
    void safe(HttpServletRequest request) throws Exception {
        java.time.LocalDate.parse(request.getParameter("date"));
        java.util.regex.Pattern.compile("[a-z]+");
        response.setHeader("Cache-Control", "no-store");
    }
}
"""

APP_JS = """const _ = require("lodash");
const ejs = require("ejs");
const libxmljs = require("libxmljs");
app.get("/users", (req, res) => {
    db.collection("users").find({ $where: "this.name == '" + req.query.name + "'" });
    User.findOne(req.query);
    _.merge(target, req.body);
    res.setHeader("X-User", req.query.user);
    res.redirect(req.query.next);
    return ejs.render(req.query.tpl, {});
});
app.post("/xml", (req, res) => {
    const doc = libxmljs.parseXml(req.body.xml);
    res.send("ok");
});
const safe = User.findOne({ name: "constant" });
const safe2 = arr.find(x => x > 1);
const safe3 = _.merge(target, { a: 1 });
res.setHeader("Cache-Control", "no-store");
"""

INDEX_PHP = """<?php
$data = unserialize($_GET["d"]);
$xml = simplexml_load_string($_POST["xml"]);
header("Location: " . $_GET["next"]);
header("X-User: " . $_GET["u"]);
$doc = new DOMDocument();
$doc->loadXML($_REQUEST["x"]);
$name = $_FILES["f"]["name"];
move_uploaded_file($_FILES["f"]["tmp_name"], "/uploads/" . $name);
header("Cache-Control: no-store");
"""

MAIN_GO = """package main
import ("net/http")
func handler(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("X-User", r.URL.Query().Get("u"))
    http.Redirect(w, r, r.URL.Query().Get("next"), 302)
    w.Header().Set("Cache-Control", "no-store")
}
"""

SAMPLES = {
    "App.java": APP_JAVA,
    "app.js": APP_JS,
    "app.py": APP_PY,
    "index.php": INDEX_PHP,
    "main.go": MAIN_GO,
}

EXPECTED_HITS = [
    ("App.java", 6, "open_redirect"),
    ("App.java", 7, "crlf_injection"),
    ("App.java", 9, "xxe"),
    ("App.java", 11, "xxe"),
    ("App.java", 12, "deserialization"),
    ("App.java", 14, "ssti"),
    ("App.java", 16, "xpath_injection"),
    ("App.java", 17, "ldap_injection"),
    ("App.java", 20, "xxe"),
    ("App.java", 25, "file_upload"),
    ("app.js", 5, "nosql_injection"),
    ("app.js", 6, "nosql_injection"),
    ("app.js", 7, "prototype_pollution"),
    ("app.js", 8, "crlf_injection"),
    ("app.js", 9, "open_redirect"),
    ("app.js", 10, "ssti"),
    ("app.js", 13, "xxe"),
    ("app.py", 9, "ssti"),
    ("app.py", 11, "ssti"),
    ("app.py", 14, "ssti"),
    ("app.py", 16, "xxe"),
    ("app.py", 18, "deserialization"),
    ("app.py", 20, "deserialization"),
    ("app.py", 22, "open_redirect"),
    ("app.py", 24, "open_redirect"),
    ("app.py", 27, "xpath_injection"),
    ("app.py", 29, "xpath_injection"),
    ("app.py", 32, "ldap_injection"),
    ("app.py", 35, "file_upload"),
    ("index.php", 2, "deserialization"),
    ("index.php", 3, "xxe"),
    ("index.php", 4, "crlf_injection"),
    ("index.php", 4, "open_redirect"),
    ("index.php", 5, "crlf_injection"),
    ("index.php", 7, "xxe"),
    ("index.php", 9, "file_upload"),
    ("main.go", 4, "crlf_injection"),
    ("main.go", 5, "open_redirect"),
]

BASE_ONLY_HITS = [
    ("app.py", 18, "deserialization", "policy-guard.python.category.deserialization"),
    ("index.php", 2, "deserialization", "policy-guard.php.category.deserialization"),
]

WRITER_JAVA = """import javax.servlet.http.*;
class Writer {
    void handle(HttpServletRequest request, HttpServletResponse response, Part part) throws Exception {
        response.getWriter().write(request.getParameter("msg"));
        part.write(request.getParameter("path"));
    }
}
"""

HTMLFILTER_JAVA = """import javax.servlet.http.*;
import org.apache.catalina.filters.HTMLFilter;

class View {
    void safe(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        String q = request.getParameter("q");
        response.getWriter().println(HTMLFilter.filter(q));
    }
    void unsafe(HttpServletRequest request, HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        String q = request.getParameter("q");
        response.getWriter().println(q);
    }
}
"""

SANITIZED_SOURCES = {
    "ldap_upload.py": """import ldap, os, uuid
from flask import request
from werkzeug.utils import secure_filename

def search(conn):
    return conn.search_s("ou=users", ldap.SCOPE_SUBTREE, "(uid=" + ldap.filter.escape_filter_chars(request.args["u"]) + ")")

def upload(f):
    f.save(os.path.join("/uploads", secure_filename(f.filename)))

def upload2(f):
    f.save("/uploads/" + str(uuid.uuid4()))
""",
    "LdapUpload.java": """import javax.servlet.http.*;
import java.net.URLEncoder;
import java.util.UUID;
import org.apache.commons.io.FilenameUtils;
import org.springframework.ldap.support.LdapEncoder;

class LdapUpload {
    void handle(HttpServletRequest request, HttpServletResponse response, Part part) throws Exception {
        response.setHeader("X-User", URLEncoder.encode(request.getParameter("user"), "UTF-8"));
        ldapCtx.search("ou=users", "(&(uid=" + LdapEncoder.filterEncode(request.getParameter("u")) + "))", controls);
        part.write(FilenameUtils.getName(request.getParameter("path")));
        String name = UUID.randomUUID().toString();
        part.write(name);
        part.write(request.getParameter("path"));
    }
}
""",
    "sanitize.js": """const mongoose = require("mongoose");
app.get("/users", (req, res) => {
    db.collection("users").find({ _id: parseInt(req.query.id) });
    res.setHeader("X-User", encodeURIComponent(req.query.user));
});
""",
    "sanitize.php": """<?php
header("X-User: " . urlencode($_GET["u"]));
$name = basename($_FILES["f"]["name"]);
move_uploaded_file($_FILES["f"]["tmp_name"], "/uploads/" . $name);
setcookie("prefs", htmlspecialchars($_COOKIE["p"]));
""",
    "main.go": """package main
import ("net/http"; "net/url")
func handler(w http.ResponseWriter, r *http.Request) {
    w.Header().Set("X-User", url.QueryEscape(r.URL.Query().Get("u")))
}
""",
}


def _extension_rules() -> list[dict]:
    path = extension_rules_path()
    assert path is not None
    loaded = json.loads(path.read_text(encoding="utf-8"))
    rules: list[dict] = loaded["rules"]
    return rules


def _base_rules() -> list[dict]:
    loaded = json.loads((engine_root() / "assets" / "rules" / "scanning.yml").read_text(encoding="utf-8"))
    rules: list[dict] = loaded["rules"]
    return rules


def _write_samples(folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in SAMPLES.items():
        (folder / name).write_text(text, encoding="utf-8")


def _has_focus(entry: object, metavar: str = "$QUERY") -> bool:
    if isinstance(entry, dict):
        if entry.get("focus-metavariable") == metavar:
            return True
        return any(_has_focus(value, metavar) for value in entry.values())
    if isinstance(entry, list):
        return any(_has_focus(item, metavar) for item in entry)
    return False


def _patterns(entry: object) -> set[str]:
    found: set[str] = set()
    if isinstance(entry, dict):
        for key, value in entry.items():
            if key == "pattern" and isinstance(value, str):
                found.add(value)
            else:
                found |= _patterns(value)
    elif isinstance(entry, list):
        for item in entry:
            found |= _patterns(item)
    return found


def test_extension_rules_asset_is_valid():
    rules = _extension_rules()
    assert len(rules) == 34
    ids = [rule["id"] for rule in rules]
    assert len(set(ids)) == 34
    assert not (set(ids) & {rule["id"] for rule in _base_rules()})
    taint_rules = [rule for rule in rules if rule.get("mode") == "taint"]
    search_rules = [rule for rule in rules if "mode" not in rule]
    assert len(taint_rules) == 28
    assert len(search_rules) == 6
    seen_pairs: set[tuple[str, str]] = set()
    for rule in taint_rules:
        metadata = rule["metadata"]
        vuln_type = metadata["vuln_type"]
        assert vuln_type in NEW_TYPES
        assert metadata["cwe"] == NEW_CWES[vuln_type]
        assert metadata["confidence"] == "medium"
        assert metadata["status"] == "candidate"
        assert metadata["ruleset_version"] == "0.47.0"
        tag = rule["languages"][0]
        if tag == "javascript":
            assert rule["languages"] == ["javascript", "typescript"]
        else:
            assert rule["languages"] == [tag]
        assert rule["id"] == f"policy-guard.{tag}.{vuln_type}"
        assert (tag, vuln_type) not in seen_pairs
        seen_pairs.add((tag, vuln_type))
        assert rule["severity"] == "ERROR"
        assert rule["message"]
        assert rule["pattern-sources"]
        assert rule["pattern-sinks"]
        assert all(_has_focus(sink) for sink in rule["pattern-sinks"])
    assert len(seen_pairs) == 28
    assert {rule["languages"][0] for rule in taint_rules} == {"python", "java", "javascript", "php", "go"}
    assert {rule["metadata"]["vuln_type"] for rule in taint_rules} == NEW_TYPES
    assert NEW_TYPES <= set(VULN_STRATEGY_MAP) - {"default"}
    search_cwes = {"csrf": "CWE-352", "clickjacking": "CWE-1021"}
    assert {rule["metadata"]["vuln_type"] for rule in search_rules} == set(search_cwes)
    for rule in search_rules:
        metadata = rule["metadata"]
        vuln_type = metadata["vuln_type"]
        tag = rule["languages"][0]
        assert rule["id"] == f"policy-guard.{tag}.{vuln_type}"
        assert metadata["cwe"] == search_cwes[vuln_type]
        assert metadata["confidence"] == "medium"
        assert metadata["status"] == "candidate"
        assert metadata["ruleset_version"] == "0.48.0"
        assert rule["severity"] == "ERROR"
        assert rule["message"]
        assert "pattern-sources" not in rule and "pattern-sinks" not in rule
        assert any(key in rule for key in ("pattern", "patterns", "pattern-either", "pattern-regex"))
    assert set(search_cwes) <= set(VULN_STRATEGY_MAP) - {"default"}


def test_merge_rules_keeps_base_on_duplicate_ids():
    base = [{"id": "a", "message": "base"}, {"id": "b", "message": "base"}]
    extra = [{"id": "b", "message": "ext"}, {"id": "c", "message": "ext"}]
    merged = merge_rules(base, extra)
    assert [rule["id"] for rule in merged] == ["a", "b", "c"]
    assert next(rule for rule in merged if rule["id"] == "b")["message"] == "base"


def test_sanitizer_overlays_target_existing_base_rules():
    base_ids = {rule["id"] for rule in _base_rules()}
    assert BASE_SANITIZER_OVERLAYS
    assert set(BASE_SANITIZER_OVERLAYS) <= base_ids
    for rule_id, overlays in BASE_SANITIZER_OVERLAYS.items():
        assert overlays, rule_id
        for overlay in overlays:
            assert _patterns(overlay), rule_id


def test_merge_rules_applies_sanitizer_overlays_without_mutating_inputs():
    base = [{"id": "policy-guard.java.xss", "message": "base"},
            {"id": "policy-guard.java.deserialization", "message": "other"}]
    original = json.loads(json.dumps(base))
    merged = merge_rules(base, [])
    assert base == original
    expected = _patterns(BASE_SANITIZER_OVERLAYS["policy-guard.java.xss"])
    assert expected <= _patterns(merged[0].get("pattern-sanitizers"))
    assert "pattern-sanitizers" not in merged[1]
    again = merge_rules(merged, [])
    assert again[0]["pattern-sanitizers"] == merged[0]["pattern-sanitizers"]

    existing = [{"id": "policy-guard.java.xss", "pattern-sanitizers": [{"pattern": "custom(x)"}]}]
    merged_existing = merge_rules(existing, [])
    assert _patterns(merged_existing[0]["pattern-sanitizers"]) == expected | {"custom(x)"}
    assert existing[0]["pattern-sanitizers"] == [{"pattern": "custom(x)"}]

    preset = [{"id": "policy-guard.java.xss",
               "pattern-sanitizers": list(BASE_SANITIZER_OVERLAYS["policy-guard.java.xss"])}]
    assert merge_rules(preset, [])[0]["pattern-sanitizers"] == BASE_SANITIZER_OVERLAYS["policy-guard.java.xss"]


def test_agent_rule_path_merges_base_and_extension(monkeypatch):
    monkeypatch.delenv("PG_AGENT_EXTENSION_RULES", raising=False)
    monkeypatch.delenv("POLICY_GUARD_EXTENSION_RULES", raising=False)
    assert extension_enabled() is True
    with agent_rule_path() as rules_path:
        assert rules_path is not None
        merged = json.loads(rules_path.read_text(encoding="utf-8"))["rules"]
        merged_ids = {rule["id"] for rule in merged}
        base = _base_rules()
        assert len(merged) == len(base) + 34
        assert {rule["id"] for rule in base} <= merged_ids
        assert {rule["id"] for rule in _extension_rules()} <= merged_ids
        assert "policy-guard.python.ssti" in merged_ids
    assert rules_path is not None and not rules_path.exists()


def test_agent_rule_path_explicit_and_toggle(monkeypatch, tmp_path):
    explicit = tmp_path / "custom.yml"
    with agent_rule_path(explicit) as rules_path:
        assert rules_path == explicit
    monkeypatch.delenv("POLICY_GUARD_EXTENSION_RULES", raising=False)
    monkeypatch.setenv("PG_AGENT_EXTENSION_RULES", "0")
    assert extension_enabled() is False
    with agent_rule_path() as rules_path:
        assert rules_path is None
    monkeypatch.delenv("PG_AGENT_EXTENSION_RULES")
    monkeypatch.setenv("POLICY_GUARD_EXTENSION_RULES", "off")
    assert extension_enabled() is False
    monkeypatch.setenv("POLICY_GUARD_EXTENSION_RULES", "1")
    assert extension_enabled() is True
    monkeypatch.setenv("PG_AGENT_EXTENSION_RULES", "true")
    monkeypatch.setenv("POLICY_GUARD_EXTENSION_RULES", "0")
    assert extension_enabled() is True
    monkeypatch.setenv("PG_AGENT_EXTENSION_RULES", "")
    assert extension_enabled() is False


@requires_engine
def test_extension_rules_detect_new_types_and_toggle_off(tmp_path, monkeypatch):
    monkeypatch.delenv("PG_AGENT_EXTENSION_RULES", raising=False)
    monkeypatch.delenv("POLICY_GUARD_EXTENSION_RULES", raising=False)
    source = tmp_path / "src"
    _write_samples(source)
    result = scan_source(source)
    assert result["status"] == "completed"
    assert result["files_scanned"] == 5
    hits = sorted((finding["file"], finding["line"], finding["vuln_type"]) for finding in result["findings"])
    assert hits == EXPECTED_HITS
    for finding in result["findings"]:
        assert finding["detection_source"] == "semgrep"
        assert finding["status"] == "candidate"
        assert finding["confidence"] == "medium"
        assert finding["cwe"] == NEW_CWES[finding["vuln_type"]]
        assert finding["rule_id"].startswith("policy-guard.")
        assert finding["excerpt"]

    monkeypatch.setenv("PG_AGENT_EXTENSION_RULES", "0")
    base_only = scan_source(source)
    assert base_only["status"] == "completed"
    base_hits = sorted(
        (finding["file"], finding["line"], finding["vuln_type"], finding["rule_id"])
        for finding in base_only["findings"]
    )
    assert base_hits == BASE_ONLY_HITS
    assert all(finding["detection_source"] != "semgrep" for finding in base_only["findings"])


@requires_engine
def test_java_file_upload_requires_part_typed_sink(tmp_path, monkeypatch):
    monkeypatch.delenv("PG_AGENT_EXTENSION_RULES", raising=False)
    monkeypatch.delenv("POLICY_GUARD_EXTENSION_RULES", raising=False)
    source = tmp_path / "src"
    source.mkdir()
    (source / "Writer.java").write_text(WRITER_JAVA, encoding="utf-8")
    result = scan_source(source)
    assert result["status"] == "completed"
    assert [(f["file"], f["line"], f["vuln_type"], f["rule_id"]) for f in result["findings"]] == [
        ("Writer.java", 5, "file_upload", "policy-guard.java.file_upload")
    ]


@requires_engine
def test_extension_sanitizers_suppress_reviewed_false_positives(tmp_path, monkeypatch):
    monkeypatch.delenv("PG_AGENT_EXTENSION_RULES", raising=False)
    monkeypatch.delenv("POLICY_GUARD_EXTENSION_RULES", raising=False)
    source = tmp_path / "src"
    source.mkdir()
    for name, text in SANITIZED_SOURCES.items():
        (source / name).write_text(text, encoding="utf-8")
    result = scan_source(source)
    assert result["status"] == "completed"
    assert result["files_scanned"] == 5
    assert [(f["file"], f["line"], f["vuln_type"]) for f in result["findings"]] == [
        ("LdapUpload.java", 14, "file_upload")
    ]


@requires_engine
def test_base_htmlfilter_overlay_sanitizes_xss_when_extensions_enabled(tmp_path, monkeypatch):
    monkeypatch.delenv("PG_AGENT_EXTENSION_RULES", raising=False)
    monkeypatch.delenv("POLICY_GUARD_EXTENSION_RULES", raising=False)
    source = tmp_path / "src"
    source.mkdir()
    (source / "View.java").write_text(HTMLFILTER_JAVA, encoding="utf-8")
    enabled = scan_source(source)
    assert [(f["file"], f["line"], f["vuln_type"]) for f in enabled["findings"]] == [
        ("View.java", 13, "xss")
    ]
    monkeypatch.setenv("PG_AGENT_EXTENSION_RULES", "0")
    base_only = scan_source(source)
    assert [(f["file"], f["line"], f["vuln_type"]) for f in base_only["findings"]] == [
        ("View.java", 8, "xss"), ("View.java", 13, "xss")
    ]


def test_new_vuln_types_generate_protection_policies():
    sample = json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))
    for vuln_type, cwe in NEW_CWES.items():
        record = VulnRecord.model_validate(
            {**sample, "vuln_type": vuln_type, "cwe": cwe, "vuln_id": "VULN-2026-9001"}
        )
        policy = generate_policy(record)
        rule_types = {rule.type for rule in policy.rules}
        assert len(policy.rules) >= 3, vuln_type
        assert {"block_ip", "block_uri", "rate_limit"} <= rule_types, vuln_type
        assert all(rule.rule_id for rule in policy.rules), vuln_type


@requires_engine
def test_local_workflow_scan_code_uses_extension_rules(tmp_path, monkeypatch):
    from policyguard_agent.local_workflow import scan_code

    monkeypatch.delenv("PG_AGENT_EXTENSION_RULES", raising=False)
    monkeypatch.delenv("POLICY_GUARD_EXTENSION_RULES", raising=False)
    code_workflow.set_data_dir(tmp_path / "engine-data")
    try:
        saved = scan_code(
            files=[("app.py", APP_PY.encode("utf-8"))],
            description=("notes.txt", "app.py:9 服务端模板注入\n".encode("utf-8")),
            project_name="extension-rules",
            auto_generate=False,
        )
    finally:
        code_workflow.set_data_dir(None)
    ssti = next(finding for finding in saved["findings"] if finding["line"] == 9)
    assert ssti["file"] == "app.py"
    assert ssti["vuln_type"] == "ssti"
    assert ssti["detection_source"] == "semgrep+description"
    assert saved["description_assistance"] == {"recognized": 1, "matched": 1, "added": 0}


CSRF_CLICKJACKING_SOURCES = {
    "views.py": (
        "from django.views.decorators.csrf import csrf_exempt\n"
        "from django.views.decorators.clickjacking import xframe_options_exempt\n"
        "@csrf_exempt\n"
        "def vote(request):\n"
        "    return 'ok'\n"
        "@xframe_options_exempt\n"
        "def preview(request):\n"
        "    return 'ok'\n"
        "WTF_CSRF_ENABLED = False\n"
        "WTF_CSRF_ENABLED = True\n"
    ),
    "SecurityConfig.java": (
        "class SecurityConfig {\n"
        "    void configure(SecurityHttpSecurity http) throws Exception {\n"
        "        http.csrf().disable();\n"
        "        http.headers().frameOptions().disable();\n"
        "    }\n"
        "    void safe(SecurityHttpSecurity http) throws Exception {\n"
        "        http.csrf();\n"
        "        http.headers().frameOptions().sameOrigin();\n"
        "    }\n"
        "}\n"
    ),
    "server.js": (
        "helmet({ frameguard: false });\n"
        "helmet({ frameguard: true });\n"
    ),
    "frame.php": (
        "<?php\n"
        "header('X-Frame-Options: ALLOWALL');\n"
        "header_remove('X-Frame-Options');\n"
        "header('X-Frame-Options: DENY');\n"
    ),
}
CSRF_CLICKJACKING_HITS = [
    ("SecurityConfig.java", 3, "csrf", "policy-guard.java.csrf", "CWE-352"),
    ("SecurityConfig.java", 4, "clickjacking", "policy-guard.java.clickjacking", "CWE-1021"),
    ("frame.php", 2, "clickjacking", "policy-guard.php.clickjacking", "CWE-1021"),
    ("frame.php", 3, "clickjacking", "policy-guard.php.clickjacking", "CWE-1021"),
    ("server.js", 1, "clickjacking", "policy-guard.javascript.clickjacking", "CWE-1021"),
    ("views.py", 3, "csrf", "policy-guard.python.csrf", "CWE-352"),
    ("views.py", 6, "clickjacking", "policy-guard.python.clickjacking", "CWE-1021"),
    ("views.py", 9, "csrf", "policy-guard.python.csrf", "CWE-352"),
]


@requires_engine
def test_config_rules_detect_disabled_csrf_and_clickjacking(tmp_path, monkeypatch):
    monkeypatch.delenv("PG_AGENT_EXTENSION_RULES", raising=False)
    monkeypatch.delenv("POLICY_GUARD_EXTENSION_RULES", raising=False)
    source = tmp_path / "src"
    source.mkdir()
    for name, text in CSRF_CLICKJACKING_SOURCES.items():
        (source / name).write_text(text, encoding="utf-8")
    result = scan_source(source)
    assert result["status"] == "completed"
    hits = sorted(
        (f["file"], f["line"], f["vuln_type"], f["rule_id"], f["cwe"])
        for f in result["findings"]
    )
    assert hits == CSRF_CLICKJACKING_HITS
    for finding in result["findings"]:
        assert finding["detection_source"] == "semgrep"
        assert finding["status"] == "candidate"
        assert finding["confidence"] == "medium"

    monkeypatch.setenv("PG_AGENT_EXTENSION_RULES", "0")
    base_only = scan_source(source)
    assert base_only["status"] == "completed"
    assert base_only["findings"] == []
