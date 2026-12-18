"""Local static scan (pg-agent scan / POST /api/v1/scan) using the vendored engine."""

from __future__ import annotations

import json

import httpx
import pytest

from policyguard_agent.cli import main
from policyguard_agent.config import AgentConfig
from policyguard_agent.demo import build_demo_assets
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_agent.scan import scan_source
from policyguard_engine.scanning import discover_core

pytestmark = pytest.mark.skipif(
    discover_core() is None, reason="semgrep-core not available; set PG_AGENT_SEMGREP_CORE"
)


def test_scan_source_zip_finds_sql_injection(tmp_path):
    zip_path, _ = build_demo_assets(tmp_path / "assets")
    result = scan_source(zip_path)
    assert result["engine"] == "semgrep-ce"
    assert result["status"] == "completed"
    hits = {(f["vuln_type"], f["file"], f["line"]) for f in result["findings"]}
    assert ("sql_injection", "app.py", 12) in hits
    assert result["source"] == str(zip_path)


def test_scan_source_directory_with_description(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text(
        'def run(db, name):\n    db.execute("SELECT * FROM t WHERE n = \'" + name + "\'")\n',
        encoding="utf-8",
    )
    desc = tmp_path / "notes.txt"
    desc.write_text("app.py:2 SQL注入\n", encoding="utf-8")
    result = scan_source(source, description=desc, output=tmp_path / "out.json")
    matches = [f for f in result["findings"] if f["file"] == "app.py" and f["vuln_type"] == "sql_injection"]
    assert matches
    assert result["description_assistance"]["recognized"] >= 1
    saved = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert saved["source"] == str(source)


def test_scan_rejects_missing_and_non_zip(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan_source(tmp_path / "missing.zip")
    other = tmp_path / "app.py"
    other.write_text("print(1)\n", encoding="utf-8")
    with pytest.raises(ValueError):
        scan_source(other)


def test_cli_scan_zip(tmp_path, capsys):
    zip_path, _ = build_demo_assets(tmp_path / "assets")
    out = tmp_path / "scan.json"
    defects_out = tmp_path / "defects.json"
    assert main(["scan", "--source", str(zip_path), "--out", str(out),
                 "--defects-out", str(defects_out)]) == 0
    printed = capsys.readouterr().out
    assert "sql_injection" in printed
    assert "缺陷清单" in printed
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["files_scanned"] >= 1
    defects = json.loads(defects_out.read_text(encoding="utf-8"))
    assert defects[0]["ruleName"] == "sql_injection"
    assert main(["scan", "--source", str(tmp_path / "nope.zip")]) == 1


def test_scan_defects_out_then_local_run_closed_loop(tmp_path):
    from policyguard_agent.models import load_defects
    from policyguard_agent.orchestrator import Orchestrator

    zip_path, _ = build_demo_assets(tmp_path / "assets")
    defects_path = tmp_path / "defects.json"
    result = scan_source(zip_path, defects_out=defects_path)
    defects = json.loads(defects_path.read_text(encoding="utf-8"))
    assert defects
    assert defects[0]["filePath"] == "app.py"
    assert defects[0]["ruleName"] == "sql_injection"
    assert defects[0]["filePath"] in {f["file"] for f in result["findings"]}

    config = AgentConfig(
        engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "runs",
        workers=1, poll_initial=0.05, poll_max=0.1, task_timeout=20, retries=0,
    )
    orchestrator = Orchestrator(config)
    try:
        summary = orchestrator.run("P-SCAN", zip_path, load_defects(defects_path), run_dir=tmp_path / "run")
    finally:
        orchestrator.close()
    assert summary.counts["TEMPLATE"] == len(defects)
    assert all(outcome.status == "TEMPLATE" for outcome in summary.outcomes)


def test_mcp_scan_tool_works_without_service(tmp_path):
    from policyguard_agent.tools import ToolRegistry

    zip_path, _ = build_demo_assets(tmp_path / "assets")
    registry = ToolRegistry(AgentConfig(), work_dir=tmp_path / "mcp")
    try:
        names = {spec["name"] for spec in registry.specs()}
        assert "pg_scan_source" in names
        out = tmp_path / "defects.json"
        result = registry.call("pg_scan_source", {"source_path": str(zip_path), "defects_out": str(out)})
        assert result["ok"] is True
        data = result["data"]
        assert data["engine"] == "semgrep-ce"
        assert any(f["vuln_type"] == "sql_injection" for f in data["findings"])
        assert data["defects"] and out.is_file()
        bad = registry.call("pg_scan_source", {"source_path": str(tmp_path / "missing.zip")})
        assert bad["ok"] is False
    finally:
        registry.close()


@pytest.fixture
def api(tmp_path):
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    server, url, _thread = start_local_api(config, host="127.0.0.1", port=0, work_dir=tmp_path / "api")
    try:
        with httpx.Client(base_url=url, timeout=60.0, trust_env=False) as client:
            yield client, tmp_path
    finally:
        stop_local_api(server)


def test_api_scan_route(api):
    client, tmp_path = api
    zip_path, _ = build_demo_assets(tmp_path / "assets")
    with open(zip_path, "rb") as handle:
        response = client.post("/api/v1/scan", files={"source": ("source.zip", handle, "application/zip")})
    assert response.status_code == 200, response.text
    data = response.json()
    hits = {(f["vuln_type"], f["file"], f["line"]) for f in data["findings"]}
    assert ("sql_injection", "app.py", 12) in hits
    bad = client.post("/api/v1/scan", json={})
    assert bad.status_code == 400


def test_scan_cli_budget_flags_and_partial_diagnostics(tmp_path, capsys):
    source = tmp_path / "src"
    source.mkdir()
    (source / "app.py").write_text("print('x')\n" * 20, encoding="utf-8")
    code = main(["scan", "--source", str(source), "--scan-max-file-mb", "0.000001",
                 "--scan-timeout", "5", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "no_supported_files"
    diagnostics = payload["diagnostics"]
    assert diagnostics["partial"] is True
    assert diagnostics["budget"]["max_file_bytes"] == 1
    assert diagnostics["budget"]["timeout_seconds"] == 5
    assert diagnostics["issue_counts"] == {"skipped_large_file": 1}

    code = main(["scan", "--source", str(source), "--scan-max-file-mb", "0.000001", "--scan-timeout", "5"])
    text = capsys.readouterr().out
    assert code == 0
    assert "状态：no_supported_files" in text
    assert "部分完成诊断：skipped_large_file=1" in text


def test_scan_source_budget_limits_findings_and_reports_partial(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text(
        "from flask import request\n@app.get('/users')\ndef users():\n"
        "    cursor.execute('SELECT * FROM t WHERE id=' + request.args['id'])\n",
        encoding="utf-8",
    )
    (source / "b.go").write_text(
        "package main\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\n"
        "func f(db *sql.DB, r *http.Request) {\n\tq := \"SELECT \" + r.FormValue(\"id\")\n\tdb.Query(q)\n}\n",
        encoding="utf-8",
    )
    result = scan_source(source, budget={"max_findings": 1})
    assert result["status"] == "partial"
    assert len(result["findings"]) == 1
    assert result["diagnostics"]["issue_counts"]["findings_truncated"] >= 1


def test_mcp_scan_tool_budget_and_diagnostics(tmp_path):
    from policyguard_agent.tools import ToolRegistry

    zip_path, _ = build_demo_assets(tmp_path / "assets")
    registry = ToolRegistry(AgentConfig(), work_dir=tmp_path / "mcp")
    try:
        result = registry.call("pg_scan_source", {
            "source_path": str(zip_path), "max_findings": 1, "timeout_seconds": 5,
        })
        assert result["ok"] is True
        data = result["data"]
        assert data["status"] == "partial"
        assert len(data["findings"]) == 1
        assert data["diagnostics"]["budget"]["max_findings"] == 1
        assert data["diagnostics"]["budget"]["timeout_seconds"] == 5
        assert data["diagnostics"]["issue_counts"]["findings_truncated"] >= 1
    finally:
        registry.close()


def test_api_scan_route_budget_form_fields(api):
    client, tmp_path = api
    zip_path, _ = build_demo_assets(tmp_path / "assets")
    with open(zip_path, "rb") as handle:
        response = client.post("/api/v1/scan", data={"scan_max_file_bytes": "1", "scan_timeout": "5"},
                               files={"source": ("source.zip", handle, "application/zip")})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["status"] == "no_supported_files"
    assert data["diagnostics"]["partial"] is True
    assert data["diagnostics"]["budget"]["max_file_bytes"] == 1
    assert data["diagnostics"]["issue_counts"]["skipped_large_file"] >= 1


def test_include_tests_toggle_across_cli_and_mcp(tmp_path, capsys):
    source = tmp_path / "toggle-src"
    (source / "tests").mkdir(parents=True)
    (source / "tests" / "test_app.py").write_text(
        "from flask import request\n@app.get('/x')\ndef x():\n"
        "    cur.execute('SELECT * FROM t WHERE id=' + request.args['q'])\n",
        encoding="utf-8",
    )
    assert main(["scan", "--source", str(source), "--json"]) == 0
    default = json.loads(capsys.readouterr().out)
    assert default["findings"] == [] and default["files_scanned"] == 0
    assert default["diagnostics"]["budget"]["include_tests"] is False
    assert any("测试文件" in warning for warning in default["warnings"])

    assert main(["scan", "--source", str(source), "--include-tests", "--json"]) == 0
    included = json.loads(capsys.readouterr().out)
    assert any(f["file"] == "tests/test_app.py" for f in included["findings"])
    assert included["diagnostics"]["budget"]["include_tests"] is True

    from policyguard_agent.tools import ToolRegistry

    registry = ToolRegistry(AgentConfig(), work_dir=tmp_path / "mcp-toggle")
    try:
        result = registry.call("pg_scan_source", {"source_path": str(source), "include_tests": True})
        assert result["ok"] is True
        assert any(f["file"] == "tests/test_app.py" for f in result["data"]["findings"])
    finally:
        registry.close()


def test_api_scan_include_tests_form_field(api):
    client, _tmp = api
    import io
    import zipfile

    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        archive.writestr(
            "tests/test_app.py",
            "from flask import request\n@app.get('/x')\ndef x():\n"
            "    cur.execute('SELECT * FROM t WHERE id=' + request.args['q'])\n",
        )
    response = client.post(
        "/api/v1/scan",
        data={"scan_include_tests": "true"},
        files={"source": ("source.zip", stream.getvalue(), "application/zip")},
    )
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["diagnostics"]["budget"]["include_tests"] is True
    assert any(f["file"] == "tests/test_app.py" for f in data["findings"])
