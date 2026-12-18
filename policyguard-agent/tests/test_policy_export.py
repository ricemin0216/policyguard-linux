"""Policy docx export parity: engine builder, local API route, MCP tool and CLI."""

from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path

import httpx
import pytest
from docx import Document

from policyguard_agent.cli import main
from policyguard_agent.config import AgentConfig
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_agent.policies import DOCX_MEDIA_TYPE, build_policy_docx, export_policy
from policyguard_agent.serve_guard import route_bucket
from policyguard_agent.tools import ToolRegistry

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "tests" / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"


def _vuln() -> dict:
    return json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))


def _docx_text(content: bytes) -> str:
    doc = Document(io.BytesIO(content))
    paragraphs = [p.text for p in doc.paragraphs]
    table_text = " ".join(cell.text for t in doc.tables for row in t.rows for cell in row.cells)
    return "\n".join(paragraphs) + "\n" + table_text


def test_build_policy_docx_default_and_all_targets():
    content, filename, meta = build_policy_docx({"vuln": _vuln()})
    assert filename == "POL-VULN-2026-0001-防护策略与校验报告.docx"
    assert meta["policyId"] == "POL-VULN-2026-0001"
    assert meta["mediaType"] == DOCX_MEDIA_TYPE
    assert meta["targets"] == ["abstract"]
    assert meta["ruleCount"] > 0
    assert meta["integrityPassed"] is True and meta["conflictFree"] is True
    assert meta["sizeBytes"] == len(content)
    assert meta["sha256"] == hashlib.sha256(content).hexdigest()
    text = _docx_text(content)
    assert "临时防护策略建议与校验报告" in text
    assert "完整性检查结果" in text and "冲突检查结果" in text
    assert "VULN-2026-0001" in text and "sql_userinput" in text
    assert "通用抽象格式" in text and "SecRule" not in text

    full, _name, full_meta = build_policy_docx({"vuln": _vuln(), "targets": ["all"]})
    assert full_meta["targets"] == ["abstract", "modsecurity", "openrasp", "apisix"]
    full_text = _docx_text(full)
    assert "SecRule" in full_text and "sql_userinput" in full_text
    assert "WAF（ModSecurity SecRule）" in full_text
    assert "RASP（OpenRASP）" in full_text and "API 网关" in full_text


def test_build_policy_docx_rejects_invalid_payload():
    with pytest.raises(ValueError):
        build_policy_docx({})
    with pytest.raises(ValueError):
        build_policy_docx({"vuln": _vuln(), "targets": []})
    with pytest.raises(ValueError):
        build_policy_docx({"vuln": _vuln(), "targets": ["bogus"]})
    with pytest.raises(ValueError):
        build_policy_docx({"vuln": _vuln(), "existing_rules": "nope"})
    with pytest.raises(ValueError):
        build_policy_docx({"vuln": {"vuln_id": "X"}})


def test_export_policy_writes_file_and_optional_base64(tmp_path):
    result = export_policy({"vuln": _vuln(), "targets": ["all"]}, base_dir=tmp_path, include_base64=True)
    out = Path(result["outputPath"])
    assert out.parent == tmp_path / "exports"
    assert out.name == "POL-VULN-2026-0001-防护策略与校验报告.docx"
    assert out.read_bytes()[:4] == base64.b64decode(result["docxBase64"])[:4]
    assert out.read_bytes() == base64.b64decode(result["docxBase64"])
    assert "SecRule" in _docx_text(out.read_bytes())

    explicit = tmp_path / "custom" / "report.docx"
    written = export_policy({"vuln": _vuln()}, out_path=explicit)
    assert Path(written["outputPath"]) == explicit and explicit.is_file()
    assert "docxBase64" not in written

    directory = tmp_path / "dir-out"
    directory.mkdir()
    inside = export_policy({"vuln": _vuln()}, out_path=directory)
    assert Path(inside["outputPath"]).parent == directory
    assert Path(inside["outputPath"]).is_file()


def test_local_api_policies_export_route(tmp_path):
    assert route_bucket("POST", "/api/v1/policies/export") == "generate"
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    server, url, _thread = start_local_api(config, host="127.0.0.1", port=0, work_dir=tmp_path / "api")
    try:
        with httpx.Client(base_url=url, timeout=60.0, trust_env=False) as client:
            response = client.post("/api/v1/policies/export", json={"vuln": _vuln(), "targets": ["all"]})
            assert response.status_code == 200, response.text
            assert response.headers["content-type"] == DOCX_MEDIA_TYPE
            disposition = response.headers["content-disposition"]
            assert "attachment" in disposition and 'filename="report.docx"' in disposition
            assert "filename*=UTF-8''POL-VULN-2026-0001-" in disposition
            text = _docx_text(response.content)
            assert "临时防护策略建议与校验报告" in text
            assert "SecRule" in text and "sql_userinput" in text and "VULN-2026-0001" in text

            bad = client.post("/api/v1/policies/export", json={"vuln": _vuln(), "targets": []})
            assert bad.status_code == 422 and "targets" in bad.json()["message"]
            missing = client.post("/api/v1/policies/export", json={})
            assert missing.status_code == 422 and "vuln" in missing.json()["message"]
    finally:
        stop_local_api(server)


def test_mcp_export_policy_tool(tmp_path):
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    registry = ToolRegistry(config, work_dir=tmp_path / "mcp")
    try:
        names = {spec["name"] for spec in registry.specs()}
        assert "pg_export_policy" in names
        out = tmp_path / "report.docx"
        result = registry.call(
            "pg_export_policy",
            {"vuln_path": str(VULN_SAMPLE), "targets": ["all"], "out_path": str(out)},
        )
        assert result["ok"] is True, result
        data = result["data"]
        assert data["policyId"] == "POL-VULN-2026-0001"
        assert data["outputPath"] == str(out) and out.is_file()
        assert "SecRule" in _docx_text(out.read_bytes())

        defaulted = registry.call(
            "pg_export_policy",
            {"vuln": _vuln(), "include_base64": True},
        )
        assert defaulted["ok"] is True
        written = Path(defaulted["data"]["outputPath"])
        assert written.parent == tmp_path / "mcp" / "exports" and written.is_file()
        assert base64.b64decode(defaulted["data"]["docxBase64"]) == written.read_bytes()

        invalid = registry.call("pg_export_policy", {"vuln": _vuln(), "targets": ["nope"]})
        assert invalid["ok"] is False
    finally:
        registry.close()


def test_cli_export_docx(tmp_path, capsys):
    out = tmp_path / "cli-report.docx"
    assert main([
        "export-docx", "--vuln", str(VULN_SAMPLE), "--out", str(out), "--targets", "all",
    ]) == 0
    stdout = capsys.readouterr().out
    assert "Word 报告：" in stdout and "策略编号：POL-VULN-2026-0001" in stdout
    assert out.is_file() and "SecRule" in _docx_text(out.read_bytes())

    assert main([
        "export-docx", "--vuln", str(VULN_SAMPLE), "--out", str(tmp_path / "cli2.docx"), "--json",
    ]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["policyId"] == "POL-VULN-2026-0001"
    assert payload["targets"] == ["abstract"]
    assert Path(payload["outputPath"]).is_file()
