"""Local API parity for POST /api/v1/analyze/policy (delegated system core algorithm)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from policyguard_agent.config import AgentConfig
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_agent.serve_guard import ServeGuard
from policyguard_engine.core.code_workflow import vulnerability_json_scan
from policyguard_engine.core.finding_generation import generate_finding
from policyguard_engine.models.vuln import VulnRecord

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "tests" / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"


def _vuln() -> dict:
    return json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))


def _finding_request() -> dict:
    vuln = VulnRecord.model_validate(_vuln())
    member = vulnerability_json_scan(vuln, "vuln.json")
    finding = dict(member["findings"][0])
    finding["finding_id"] = "f" * 20
    scan = {
        "input_type": "vulnerability_json",
        "target_base_url": member["target_base_url"],
        "target_status": "bound",
        "vuln": vuln.model_dump(mode="json"),
    }
    return {"kind": "finding", "scan": scan, "finding": finding, "override": {}, "ttl_hours": 72}


@pytest.fixture
def api(tmp_path, monkeypatch):
    for key in (
        "PG_AGENT_LLM_BASE_URL",
        "PG_AGENT_LLM_MODEL",
        "PG_AGENT_LLM_API_KEY",
        "PG_AGENT_ANALYSIS_MODE",
        "PG_AGENT_ANALYSIS_ROUNDS",
    ):
        monkeypatch.delenv(key, raising=False)
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    server, url, _thread = start_local_api(config, host="127.0.0.1", port=0, work_dir=tmp_path / "api")
    try:
        with httpx.Client(base_url=url, timeout=60.0, trust_env=False) as client:
            yield client
    finally:
        stop_local_api(server)


def test_analyze_endpoint_vulnerability_and_finding(api):
    by_vuln = api.post("/api/v1/analyze/policy", json={"kind": "vulnerability", "vuln": _vuln()})
    assert by_vuln.status_code == 200, by_vuln.text
    vuln_body = by_vuln.json()
    assert set(vuln_body) == {"policy", "analysis"}
    assert vuln_body["policy"]["policy_id"] == "POL-VULN-2026-0001"
    assert vuln_body["analysis"]["mode"] == "engine"
    assert vuln_body["analysis"]["engine"] == "agent"
    assert vuln_body["analysis"]["engine_version"] == "0.5.7"
    assert vuln_body["analysis"]["policy_source"] == "engine-baseline"
    thinking = vuln_body["analysis"]["thinking"]
    assert [step["stage"] for step in thinking] == ["input", "facts", "baseline", "decide"]
    assert all(step["actor"] == "harness" for step in thinking)

    payload = _finding_request()
    response = api.post("/api/v1/analyze/policy", json=payload)
    assert response.status_code == 200, response.text
    body = response.json()
    expected = generate_finding(payload["scan"], payload["finding"], {}, 72)
    assert body["policy"]["rules"] == expected["policy"]["rules"]
    assert body["policy"]["policy_id"] == expected["policy"]["policy_id"]
    assert body["analysis"]["mode"] == "engine"


def test_analyze_endpoint_validation_and_engine_errors(api):
    assert api.post("/api/v1/analyze/policy", json=["not", "object"]).status_code == 422
    empty = api.post("/api/v1/analyze/policy", json={})
    assert empty.status_code == 422
    assert "kind" in empty.json()["message"]

    missing = api.post("/api/v1/analyze/policy", json={"kind": "finding"})
    assert missing.status_code == 422
    assert "scan" in missing.json()["message"]

    bad_rounds = api.post("/api/v1/analyze/policy", json={**_finding_request(), "rounds": 9})
    assert bad_rounds.status_code == 422
    assert "rounds" in bad_rounds.json()["message"]

    unsupported = _finding_request()
    unsupported["finding"]["vuln_type"] = "not_supported"
    failure = api.post("/api/v1/analyze/policy", json=unsupported)
    assert failure.status_code == 422
    body = failure.json()
    assert body["code"] == "UNSUPPORTED_VULNERABILITY"
    assert "暂无可用的策略生成映射" in body["message"]


def test_analyze_route_auth_and_rate_bucket(api):
    guard = ServeGuard(token="secret", rate_limit=100, route_limits={"generate": 1})
    assert guard.authorized(None, "/api/v1/analyze/policy") is False
    assert guard.authorized("Bearer secret", "/api/v1/analyze/policy") is True
    assert guard.check_rate("POST", "/api/v1/analyze/policy") is None
    limited = guard.check_rate("POST", "/api/v1/analyze/policy")
    assert limited is not None
    assert limited["bucket"] == "generate"
    assert limited["limit"] == 1


def test_analyze_visual_report_endpoint_serves_html(api):
    response = api.post("/api/v1/analyze/policy/visual-report", json={"kind": "vulnerability", "vuln": _vuln()})
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "text/html; charset=utf-8"
    disposition = response.headers["content-disposition"]
    assert disposition.startswith('inline; filename="visual-report.html"')
    assert "filename*=UTF-8''%E9%98%B2%E6%8A%A4%E6%8A%A5%E5%91%8A.html" in disposition
    html = response.text
    assert html.lstrip().lower().startswith("<!doctype html>")
    for needle in (
        "防护分析报告", "思考过程", "Harness 编排 4 步", "智能体 · 规则基线",
        "POL-VULN-2026-0001", "打印 / 导出 PDF",
    ):
        assert needle in html, needle

    finding = api.post("/api/v1/analyze/policy/visual-report", json=_finding_request())
    assert finding.status_code == 200, finding.text
    assert "未附带源码上下文" in finding.text

    guard = ServeGuard(token="secret", rate_limit=100, route_limits={"generate": 1})
    assert guard.check_rate("POST", "/api/v1/analyze/policy/visual-report") is None
    limited = guard.check_rate("POST", "/api/v1/analyze/policy/visual-report")
    assert limited is not None and limited["bucket"] == "generate"


def test_analyze_visual_report_pdf_endpoint_open_and_download(api):
    response = api.post(
        "/api/v1/analyze/policy/visual-report.pdf", json={"kind": "vulnerability", "vuln": _vuln()}
    )
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/pdf"
    disposition = response.headers["content-disposition"]
    assert disposition.startswith('inline; filename="visual-report.pdf"')
    assert "filename*=UTF-8''%E9%98%B2%E6%8A%A4%E6%8A%A5%E5%91%8A.pdf" in disposition
    assert response.content.startswith(b"%PDF-")

    download = api.post(
        "/api/v1/analyze/policy/visual-report.pdf?download=1",
        json={"kind": "vulnerability", "vuln": _vuln()},
    )
    assert download.status_code == 200
    assert download.headers["content-disposition"].startswith('attachment; filename="visual-report.pdf"')
    assert download.content.startswith(b"%PDF-")

    finding = api.post("/api/v1/analyze/policy/visual-report.pdf", json=_finding_request())
    assert finding.status_code == 200, finding.text
    assert finding.headers["content-type"] == "application/pdf"
    assert finding.content.startswith(b"%PDF-")

    missing = api.post("/api/v1/analyze/policy/visual-report.pdf", json={"kind": "finding"})
    assert missing.status_code == 422
    assert "scan" in missing.json()["message"]

    unsupported = _finding_request()
    unsupported["finding"]["vuln_type"] = "not_supported"
    failure = api.post("/api/v1/analyze/policy/visual-report.pdf", json=unsupported)
    assert failure.status_code == 422
    assert failure.json()["code"] == "UNSUPPORTED_VULNERABILITY"

    guard = ServeGuard(token="secret", rate_limit=100, route_limits={"generate": 1})
    assert guard.check_rate("POST", "/api/v1/analyze/policy/visual-report.pdf") is None
    limited = guard.check_rate("POST", "/api/v1/analyze/policy/visual-report.pdf")
    assert limited is not None and limited["bucket"] == "generate"


def test_analyze_visual_report_endpoint_errors(api):
    non_object = api.post("/api/v1/analyze/policy/visual-report", json=["not", "object"])
    assert non_object.status_code == 422
    assert "JSON object" in non_object.json()["message"]

    missing = api.post("/api/v1/analyze/policy/visual-report", json={"kind": "finding"})
    assert missing.status_code == 422
    assert "scan" in missing.json()["message"]

    bad_rounds = api.post("/api/v1/analyze/policy/visual-report", json={**_finding_request(), "rounds": 9})
    assert bad_rounds.status_code == 422
    assert "rounds" in bad_rounds.json()["message"]

    unsupported = _finding_request()
    unsupported["finding"]["vuln_type"] = "not_supported"
    failure = api.post("/api/v1/analyze/policy/visual-report", json=unsupported)
    assert failure.status_code == 422
    body = failure.json()
    assert body["code"] == "UNSUPPORTED_VULNERABILITY"
    assert "暂无可用的策略生成映射" in body["message"]


def test_analyze_endpoint_unmapped_finding_uses_generic_draft_baseline_with_llm(api, monkeypatch):
    from test_analysis import _llm_server

    scan = {
        "project_id": "a" * 20,
        "target_base_url": "https://demo.internal",
        "target_status": "bound",
        "input_type": "source_scan",
        "findings": [],
    }
    finding = {
        "finding_id": "b" * 20,
        "vuln_type": "integer_overflow",
        "route": "/api/login",
        "method": "POST",
        "file": "X.java",
        "line": 10,
    }
    payload = {"kind": "finding", "scan": scan, "finding": finding, "override": {}, "ttl_hours": 48}
    answer = json.dumps({"explanation": "该类型无专门映射，使用通用 draft 隔离基线。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        response = api.post("/api/v1/analyze/policy", json=payload)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["analysis"]["mode"] == "llm-explanation"
    assert body["analysis"]["generic_baseline"] is True
    assert [rule["type"] for rule in body["policy"]["rules"]] == ["block_uri", "rasp_hook"]
    assert body["policy"]["vuln_type"] == "integer_overflow"
    assert len(captured) == 1
