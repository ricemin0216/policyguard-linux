"""Efficiency regressions: shared AST tree cache, JSON rules fast path, overlapped analysis."""

from __future__ import annotations

import ast
import json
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
