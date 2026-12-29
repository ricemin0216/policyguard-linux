"""Efficiency regressions: shared AST tree cache, JSON rules fast path, overlapped analysis."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import pytest
import yaml

from policyguard_engine.scanning import ScannerError, discover_core, scan_directory
from policyguard_engine.scanning import category_analysis, python_summary, scanner

requires_engine = pytest.mark.skipif(
    discover_core() is None, reason="semgrep-core not available; set PG_AGENT_SEMGREP_CORE"
)

APP_SOURCE = (
    "from flask import request\n"
    "import pickle\n"
    "from helper import run_query\n"
    "@app.get('/users')\n"
    "def users():\n"
    "    return run_query(request.args['id'])\n"
    "@app.post('/load')\n"
    "def load():\n"
    "    return pickle.loads(request.data)\n"
)
HELPER_SOURCE = (
    "def run_query(value):\n"
    "    cursor.execute('SELECT * FROM t WHERE id=' + value)\n"
)
SOURCES = {"app.py": APP_SOURCE, "helper.py": HELPER_SOURCE}

CUSTOM_RULE = {
    "id": "policy-guard.test.custom",
    "languages": ["python"],
    "message": "custom test taint rule",
    "severity": "ERROR",
    "mode": "taint",
    "pattern-sources": [{"pattern": "request.args.get(...)"}],
    "pattern-sinks": [{"patterns": [{"pattern": "sink($X)"}, {"focus-metavariable": "$X"}]}],
    "metadata": {"vuln_type": "sql_injection", "cwe": "CWE-89",
                 "confidence": "medium", "status": "candidate"},
}


def _empty_engine_run(args, **kwargs):
    return subprocess.CompletedProcess(
        args, 0, json.dumps({"results": [], "errors": [], "paths": {"scanned": []}}), ""
    )


def _custom_source(tmp_path: Path) -> Path:
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text(
        "from flask import request\nx = request.args.get('q')\nsink(x)\n", encoding="utf-8"
    )
    return source


def test_shared_ast_trees_match_reparse():
    deadline = time.monotonic() + 5
    trees = {name: ast.parse(text) for name, text in SOURCES.items()}
    parsed = python_summary.find_summary_findings(SOURCES, deadline)
    cached = python_summary.find_summary_findings(SOURCES, deadline, trees)
    assert cached == parsed
    assert any(f["file"] == "app.py" and f["line"] == 6 and f["vuln_type"] == "sql_injection"
               for f in cached)
    parsed_category = category_analysis.find_category_findings(SOURCES, deadline)
    cached_category = category_analysis.find_category_findings(SOURCES, deadline, trees)
    assert cached_category == parsed_category
    assert any(f["file"] == "app.py" and f["line"] == 9 and f["vuln_type"] == "deserialization"
               for f in cached_category)
    route = scanner._python_route(APP_SOURCE, 6)
    assert route == scanner._python_route(APP_SOURCE, 6, trees["app.py"])
    assert route["route"] == "/users"
    assert scanner._route_hint(APP_SOURCE, "python", 6) == scanner._route_hint(
        APP_SOURCE, "python", 6, trees["app.py"]
    )


def test_summary_analysis_overlaps_engine_subprocess(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")
    started = threading.Event()

    def fake_summary(sources, deadline, trees=None):
        started.set()
        return []

    def fake_run(args, **kwargs):
        assert started.wait(5.0), "summary analysis did not start before the engine subprocess"
        return _empty_engine_run(args, **kwargs)

    monkeypatch.setattr(scanner, "discover_core", lambda: Path("/fake/semgrep-core"))
    monkeypatch.setattr(scanner, "find_summary_findings", fake_summary)
    monkeypatch.setattr(scanner, "find_category_findings", lambda sources, deadline, trees=None: [])
    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    result = scan_directory(tmp_path)
    assert result["status"] == "completed"
    assert started.is_set()


def test_worker_timeout_surfaces_as_scan_timeout(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("value = 1\n", encoding="utf-8")

    def fake_summary(sources, deadline, trees=None):
        raise TimeoutError("deadline")

    monkeypatch.setattr(scanner, "discover_core", lambda: Path("/fake/semgrep-core"))
    monkeypatch.setattr(scanner, "find_summary_findings", fake_summary)
    monkeypatch.setattr(scanner, "find_category_findings", lambda sources, deadline, trees=None: [])
    monkeypatch.setattr(scanner.subprocess, "run", _empty_engine_run)
    with pytest.raises(ScannerError) as excinfo:
        scan_directory(tmp_path)
    assert excinfo.value.code == "scan_timeout"


@requires_engine
def test_scan_directory_parses_each_python_file_once(tmp_path, monkeypatch):
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text(
        "from flask import request\n"
        "from helper import run_query\n"
        "@app.get('/q')\n"
        "def q():\n"
        "    return run_query(request.args['id'])\n",
        encoding="utf-8",
    )
    (source / "helper.py").write_text(
        "def run_query(value):\n"
        "    cursor.execute('SELECT * FROM t WHERE id=' + value)\n",
        encoding="utf-8",
    )
    real_parse = ast.parse
    parsed: list[object] = []

    def counting_parse(source_text, *args, **kwargs):
        parsed.append(source_text)
        return real_parse(source_text, *args, **kwargs)

    monkeypatch.setattr(ast, "parse", counting_parse)
    result = scan_directory(source, description={"text": "app.py:2 XSS\n"})
    assert result["status"] == "completed"
    assert len(parsed) == 2
    assert result["description_assistance"] == {"recognized": 1, "matched": 0, "added": 1}
    assert any(f["file"] == "app.py" and f["line"] == 5 and f["vuln_type"] == "sql_injection"
               for f in result["findings"])


@requires_engine
def test_json_rule_file_loads_without_yaml(tmp_path, monkeypatch):
    source = _custom_source(tmp_path)
    rules_json = tmp_path / "rules.json.yml"
    rules_json.write_text(json.dumps({"rules": [CUSTOM_RULE]}), encoding="utf-8")

    def fail(*args, **kwargs):
        raise AssertionError("yaml.safe_load used for JSON rule file")

    monkeypatch.setattr(scanner.yaml, "safe_load", fail)
    result = scan_directory(source, rule_path=rules_json)
    assert result["status"] == "completed"
    assert [(f["rule_id"], f["file"], f["line"]) for f in result["findings"]] == [
        ("policy-guard.test.custom", "app.py", 3)
    ]


@requires_engine
def test_yaml_rule_file_fallback(tmp_path):
    source = _custom_source(tmp_path)
    rules_yaml = tmp_path / "rules.yaml.yml"
    rules_yaml.write_text(yaml.safe_dump({"rules": [CUSTOM_RULE]}), encoding="utf-8")
    result = scan_directory(source, rule_path=rules_yaml)
    assert result["status"] == "completed"
    assert [(f["rule_id"], f["file"], f["line"]) for f in result["findings"]] == [
        ("policy-guard.test.custom", "app.py", 3)
    ]


def test_java_category_filters_literal_overflow_operands():
    source = (
        "class Calc {\n"
        "    int computeSize(int size, int factor) {\n"
        "        int doubled = size * 2;\n"
        "        return doubled;\n"
        "    }\n"
        "    int computeTotal(int total, int other) {\n"
        "        int scaled = total * other;\n"
        "        return scaled;\n"
        "    }\n"
        "}\n"
    )
    findings = category_analysis._java_findings("Calc.java", source)
    assert [(f["line"], f["vuln_type"], f["rule_id"]) for f in findings] == [
        (7, "integer_overflow", "policy-guard.java.category.integer_overflow")
    ]


def test_brace_pairs_ignore_braces_in_strings_and_comments():
    assert category_analysis._brace_pairs('a { "}" b }') == {2: 10}
    assert category_analysis._brace_pairs("a { // }\n }") == {2: 10}
    assert category_analysis._brace_pairs("a { /* } */ }") == {2: 12}


def test_java_category_blocks_tolerate_literal_braces():
    source = (
        "class Brace {\n"
        "    public int computeSize(int size, int other) {\n"
        "        String s = \"}\";\n"
        "        // }\n"
        "        int scaled = size * other;\n"
        "        return scaled;\n"
        "    }\n"
        "}\n"
    )
    findings = category_analysis._java_findings("Brace.java", source)
    assert [(f["line"], f["vuln_type"]) for f in findings] == [(5, "integer_overflow")]


def test_walk_prunes_excluded_dirs_and_skips_symlinks(tmp_path, monkeypatch):
    source = tmp_path / "src"
    (source / "node_modules" / "dep").mkdir(parents=True)
    (source / "tests").mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("value = 1\n", encoding="utf-8")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "evil.py").write_text("value = 1\n", encoding="utf-8")
    (source / "app.py").write_text("value = 1\n", encoding="utf-8")
    (source / "node_modules" / "dep" / "dep.py").write_text("value = 1\n", encoding="utf-8")
    (source / "tests" / "test_app.py").write_text("value = 1\n", encoding="utf-8")
    (source / "link.py").symlink_to(outside / "secret.py")
    (source / "linked_dir").symlink_to(outside_dir)
    root = source.resolve()
    visited: list[str] = []
    real_walk = os.walk

    def spy_walk(path, *args, **kwargs):
        for current, dirnames, filenames in real_walk(path, *args, **kwargs):
            current_path = Path(current).resolve()
            if current_path.is_relative_to(root):
                visited.append(current_path.relative_to(root).as_posix())
            yield current, dirnames, filenames

    targets_seen: list[list[str]] = []

    def fake_run(args, **kwargs):
        targets_path = Path(args[args.index("-targets") + 1])
        payload = json.loads(targets_path.read_text(encoding="utf-8"))
        targets_seen.append([target[1]["path"]["fpath"] for target in payload[1]])
        return _empty_engine_run(args, **kwargs)

    monkeypatch.setattr(scanner.os, "walk", spy_walk)
    monkeypatch.setattr(scanner, "discover_core", lambda: Path("/fake/semgrep-core"))
    monkeypatch.setattr(scanner, "find_summary_findings", lambda sources, deadline, trees=None: [])
    monkeypatch.setattr(scanner, "find_category_findings", lambda sources, deadline, trees=None: [])
    monkeypatch.setattr(scanner.subprocess, "run", fake_run)
    result = scan_directory(source)
    assert result["status"] == "completed"
    assert targets_seen == [["app.py"]]
    assert all("node_modules" not in item and "linked_dir" not in item for item in visited)
    assert any("默认未扫描 1 个测试文件" in warning for warning in result["warnings"])

    included = scan_directory(source, budget={"include_tests": True})
    assert included["status"] == "completed"
    assert targets_seen == [["app.py"], ["app.py", "tests/test_app.py"]]


def test_route_hint_accepts_cached_lines():
    js_source = "app.get('/users', (req, res) => {\n    res.send(x);\n});\n"
    expected_js = {"route": "/users", "method": "GET", "route_source": "source_annotation"}
    assert scanner._route_hint(js_source, "javascript", 2) == expected_js
    assert scanner._route_hint(js_source, "javascript", 2, None, js_source.splitlines()) == expected_js
    java_source = (
        "class C {\n"
        "    @GetMapping(\"/items\")\n"
        "    void handle() {\n"
        "        int x = 1;\n"
        "    }\n"
        "}\n"
    )
    expected_java = {"route": "/items", "method": "GET", "route_source": "source_annotation"}
    assert scanner._route_hint(java_source, "java", 4) == expected_java
    assert scanner._route_hint(java_source, "java", 4, None, java_source.splitlines()) == expected_java
