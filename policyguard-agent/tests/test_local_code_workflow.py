"""Local /api/v1/code/* workflow: scan → patches/revisions → report/package downloads."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest

from policyguard_agent.config import AgentConfig
from policyguard_agent.demo import build_demo_assets
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_engine.scanning import discover_core

pytestmark = pytest.mark.skipif(
    discover_core() is None, reason="semgrep-core not available; set PG_AGENT_SEMGREP_CORE"
)

VULN_SAMPLE = (
    Path(__file__).resolve().parent / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"
)
DESCRIPTION = "app.py:12 SQL注入\n".encode("utf-8")


@pytest.fixture
def api(tmp_path):
    config = AgentConfig(
        engine="local",
        engine_data_dir=tmp_path / "engine",
        output_dir=tmp_path / "out",
        workers=2,
        poll_initial=0.05,
        poll_max=0.1,
        task_timeout=20,
        retries=0,
    )
    server, url, _thread = start_local_api(config, host="127.0.0.1", port=0, work_dir=tmp_path / "api")
    try:
        with httpx.Client(base_url=url, timeout=60.0, trust_env=False) as client:
            yield client, tmp_path
    finally:
        stop_local_api(server)


def _zip_bytes(tmp_path) -> bytes:
    zip_path, _ = build_demo_assets(tmp_path / "assets")
    return zip_path.read_bytes()


def _scan_source(client, tmp_path, **data):
    payload = {"project_name": "local-workflow", **data}
    return client.post(
        "/api/v1/code/scan",
        data=payload,
        files=[
            ("files", ("source.zip", _zip_bytes(tmp_path), "application/zip")),
            ("description_file", ("notes.md", DESCRIPTION, "text/markdown")),
        ],
    )


def test_scan_creates_revision_and_artifacts(api):
    client, tmp_path = api
    response = _scan_source(client, tmp_path)
    assert response.status_code == 200, response.text
    scan = response.json()
    assert len(scan["scan_id"]) == 32
    assert len(scan["project_id"]) == 20
    assert scan["findings"]
    finding = scan["findings"][0]
    assert finding["file"] == "app.py" and finding["vuln_type"] == "sql_injection"
    assert finding["status"] == "candidate"
    assert finding["finding_id"]
    assert scan["description_document"]["locations"]
    assert scan["analysis_scope"] == {"mode": "description-list", "listed": 1, "kept": 1, "excluded": 0}
    assert any("限定分析范围" in warning for warning in scan["warnings"])
    generation = scan["generation"]
    assert generation["revision"].startswith("r0001-")
    assert generation["summary"]["template"] >= 1
    assert generation["download_url"]
    assert generation["report_url"]

    engine = tmp_path / "engine"
    assert (engine / "scans" / f"{scan['scan_id']}.json").is_file()
    assert list((engine / "projects" / scan["project_id"]).glob("r0001-*.json"))

    listing = client.get(f"/api/v1/code/projects/{scan['project_id']}/revisions")
    assert listing.status_code == 200
    payload = listing.json()
    assert payload["revisions"][0]["revision"] == generation["revision"]
    assert payload["records"]

    download = client.get(generation["download_url"])
    assert download.status_code == 200
    assert download.headers["content-type"] == "application/zip"
    assert "policy-guard-" in download.headers.get("content-disposition", "")
    with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
        assert {"配置包清单.json", "防护策略.json", "防护报告.md"} <= set(archive.namelist())

    report = client.get(generation["report_url"])
    assert report.status_code == 200
    assert "防护报告" in report.text
    assert report.headers["content-type"].startswith("text/markdown")

    policy_item = generation["policies"][0]
    assert policy_item["finding_id"] == finding["finding_id"]
    finding_report = client.get(policy_item["report_url"])
    assert finding_report.status_code == 200 and "防护报告" in finding_report.text
    finding_zip = client.get(policy_item["download_url"])
    assert finding_zip.status_code == 200
    assert finding_zip.headers["content-type"] == "application/zip"


def test_patches_create_bound_revision_and_reject_stale(api):
    client, tmp_path = api
    scan = _scan_source(client, tmp_path).json()
    finding_id = scan["findings"][0]["finding_id"]
    first_revision = scan["generation"]["revision"]

    patched = client.post(
        "/api/v1/code/patches",
        json={
            "scan_id": scan["scan_id"],
            "selected_finding_ids": [finding_id],
            "route_overrides": {finding_id: {"path": "/search", "method": "GET"}},
            "ttl_hours": 24,
            "existing_revision": first_revision,
            "target_base_url": "https://shop.internal",
        },
    )
    assert patched.status_code == 200, patched.text
    result = patched.json()
    assert result["revision"].startswith("r0002-")
    assert result["replaces_revision"] == first_revision
    assert result["summary"]["success"] == 1
    assert result["policies"][0]["generation_status"] == "success"
    assert result["policies"][0]["policy"]["ttl_hours"] == 24
    assert result["policies"][0]["policy"]["target_host"] == "shop.internal"
    assert result["download_url"]

    download = client.get(result["download_url"])
    assert download.status_code == 200
    with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
        assert "SecRule" in archive.read("waf/modsecurity.conf").decode("utf-8")

    stale = client.post(
        "/api/v1/code/patches",
        json={
            "scan_id": scan["scan_id"],
            "selected_finding_ids": [finding_id],
            "existing_revision": first_revision,
        },
    )
    assert stale.status_code == 409

    revisions = client.get(f"/api/v1/code/projects/{scan['project_id']}/revisions").json()["revisions"]
    assert [item["revision"] for item in revisions] == [result["revision"], first_revision]


def test_scan_auto_generate_false_and_vuln_json(api):
    client, tmp_path = api
    no_gen = _scan_source(client, tmp_path, auto_generate="false").json()
    assert "generation" not in no_gen
    assert no_gen["findings"]

    response = client.post(
        "/api/v1/code/scan",
        files=[("files", ("sql_injection_query.json", VULN_SAMPLE.read_bytes(), "application/json"))],
    )
    assert response.status_code == 200, response.text
    scan = response.json()
    assert scan["input_type"] == "vulnerability_json"
    assert scan["project_name"] == "VULN-2026-0001"
    assert scan["findings"][0]["status"] == "confirmed"
    assert scan["generation"]["revision"].startswith("r0001-")


def test_scan_validation_errors(api):
    client, tmp_path = api
    missing = client.post("/api/v1/code/scan", data={"project_name": "x"})
    assert missing.status_code in (400, 422)

    no_description = client.post(
        "/api/v1/code/scan",
        data={"project_name": "x", "auto_generate": "false"},
        files=[("files", ("source.zip", _zip_bytes(tmp_path), "application/zip"))],
    )
    assert no_description.status_code == 422
    assert "说明文件" in no_description.json()["message"]

    bad_scan = client.post(
        "/api/v1/code/patches",
        json={"scan_id": "f" * 32, "selected_finding_ids": ["x"]},
    )
    assert bad_scan.status_code == 404

    invalid_id = client.post(
        "/api/v1/code/patches",
        json={"scan_id": "not-a-scan", "selected_finding_ids": ["x"]},
    )
    assert invalid_id.status_code == 422

    bad_revision = client.get(
        "/api/v1/code/projects/" + "0" * 20 + "/revisions/r0001-deadbeef/download"
    )
    assert bad_revision.status_code == 404


def test_visual_report_endpoints_serve_html_and_legacy_fallback(api):
    client, tmp_path = api
    scan = _scan_source(client, tmp_path).json()
    generation = scan["generation"]
    revision = generation["revision"]
    project_id = scan["project_id"]
    item = generation["policies"][0]
    base = f"/api/v1/code/projects/{project_id}/revisions/{revision}"
    assert generation["visual_report_url"] == base + "/visual-report"
    assert item["visual_report_url"] == base + f"/findings/{item['finding_id']}/visual-report"

    revision_html = client.get(generation["visual_report_url"])
    assert revision_html.status_code == 200
    assert revision_html.headers["content-type"] == "text/html; charset=utf-8"
    disposition = revision_html.headers["content-disposition"]
    assert disposition.startswith('inline; filename="visual-report.html"')
    assert "filename*=UTF-8''%E9%98%B2%E6%8A%A4%E6%8A%A5%E5%91%8A.html" in disposition
    assert revision_html.text.startswith("<!doctype html>")
    assert "防护分析报告" in revision_html.text
    assert "综合分析结果" in revision_html.text

    finding_html = client.get(item["visual_report_url"])
    assert finding_html.status_code == 200
    assert finding_html.headers["content-type"] == "text/html; charset=utf-8"
    assert "源码节选" in finding_html.text

    folder = tmp_path / "engine" / "projects" / project_id
    revision_file = folder / f"{revision}.html"
    finding_file = folder / revision / f"{item['finding_id']}.html"
    assert revision_file.is_file() and finding_file.is_file()
    revision_file.unlink()
    finding_file.unlink()
    legacy_revision = client.get(generation["visual_report_url"])
    assert legacy_revision.status_code == 200
    assert legacy_revision.text.startswith("<!doctype html>")
    legacy_finding = client.get(item["visual_report_url"])
    assert legacy_finding.status_code == 200
    assert "源码节选" in legacy_finding.text

    assert client.get(base + "/findings/" + "x" * 20 + "/visual-report").status_code == 404
    assert client.get(base + "/findings/bad.id/visual-report").status_code == 422
    assert client.get(base + "/findings/" + item["finding_id"] + "/other").status_code == 404
    missing_revision = client.get(f"/api/v1/code/projects/{project_id}/revisions/r0009-deadbeef/visual-report")
    assert missing_revision.status_code == 404


def test_visual_report_pdf_endpoints_open_download_and_legacy_fallback(api):
    client, tmp_path = api
    scan = _scan_source(client, tmp_path).json()
    generation = scan["generation"]
    revision = generation["revision"]
    project_id = scan["project_id"]
    item = generation["policies"][0]
    base = f"/api/v1/code/projects/{project_id}/revisions/{revision}"
    assert generation["visual_report_pdf_url"] == base + "/visual-report.pdf"
    assert item["visual_report_pdf_url"] == base + f"/findings/{item['finding_id']}/visual-report.pdf"

    folder = tmp_path / "engine" / "projects" / project_id
    assert (folder / f"{revision}.pdf").is_file()
    assert (folder / revision / f"{item['finding_id']}.pdf").is_file()

    opened = client.get(generation["visual_report_pdf_url"])
    assert opened.status_code == 200
    assert opened.headers["content-type"] == "application/pdf"
    disposition = opened.headers["content-disposition"]
    assert disposition.startswith('inline; filename="visual-report.pdf"')
    assert "filename*=UTF-8''%E9%98%B2%E6%8A%A4%E6%8A%A5%E5%91%8A.pdf" in disposition
    assert opened.content.startswith(b"%PDF-")

    download = client.get(generation["visual_report_pdf_url"] + "?download=1")
    assert download.status_code == 200
    assert download.headers["content-disposition"].startswith('attachment; filename="visual-report.pdf"')
    assert download.content.startswith(b"%PDF-")

    finding_pdf = client.get(item["visual_report_pdf_url"])
    assert finding_pdf.status_code == 200
    assert finding_pdf.headers["content-type"] == "application/pdf"
    assert finding_pdf.content.startswith(b"%PDF-")

    (folder / f"{revision}.pdf").unlink()
    (folder / revision / f"{item['finding_id']}.pdf").unlink()
    legacy = client.get(generation["visual_report_pdf_url"])
    assert legacy.status_code == 200 and legacy.content.startswith(b"%PDF-")
    legacy_finding = client.get(item["visual_report_pdf_url"])
    assert legacy_finding.status_code == 200 and legacy_finding.content.startswith(b"%PDF-")

    assert client.get(base + "/findings/" + "x" * 20 + "/visual-report.pdf").status_code == 404
    assert client.get(base + "/findings/bad.id/visual-report.pdf").status_code == 422
    missing = client.get(f"/api/v1/code/projects/{project_id}/revisions/r0009-deadbeef/visual-report.pdf")
    assert missing.status_code == 404


def test_revision_policies_include_thinking_and_visual_report(api):
    client, tmp_path = api
    scan = _scan_source(client, tmp_path).json()
    generation = scan["generation"]
    item = generation["policies"][0]
    analysis = item["strategy_analysis"]
    assert analysis["engine"] == "agent" and analysis["used"] is True
    assert analysis["mode"] == "engine"
    assert analysis["policy_source"] == "engine-baseline"
    assert [step["stage"] for step in analysis["thinking"]] == ["input", "facts", "baseline", "decide"]
    assert all(step["actor"] == "harness" for step in analysis["thinking"])
    assert item["generation_status"] in {"template", "success"}
    assert item["validation"]["integrity_passed"] is True

    revision_html = client.get(generation["visual_report_url"]).text
    assert "思考过程" in revision_html
    assert "Harness 编排 4 步" in revision_html
    assert "智能体 · 规则基线" in revision_html
    finding_html = client.get(item["visual_report_url"]).text
    assert "思考过程" in finding_html and "源码节选" in finding_html

    download = client.get(generation["download_url"])
    assert download.status_code == 200
    with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
        html = archive.read("防护报告.html").decode("utf-8")
    assert "思考过程" in html and "智能体 · 规则基线" in html


def test_workflow_llm_explanation_shows_agent_thinking(api, monkeypatch):
    from test_analysis import _llm_server

    client, tmp_path = api
    answer = json.dumps({"explanation": "智能体复核：建议同时保留 RASP 兜底。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        response = _scan_source(client, tmp_path)
    assert response.status_code == 200, response.text
    scan = response.json()
    policies = scan["generation"]["policies"]
    assert policies and len(captured) == len(policies)
    analysis = policies[0]["strategy_analysis"]
    assert analysis["mode"] == "llm-explanation"
    assert analysis["model"] == "test-model"
    assert analysis["explanation"] == "智能体复核：建议同时保留 RASP 兜底。"
    assert {step["actor"] for step in analysis["thinking"]} == {"harness", "agent"}
    html = client.get(scan["generation"]["visual_report_url"]).text
    assert "智能体 · LLM 解释" in html and "智能体复核" in html


def test_scan_accepts_streamed_mixed_zip_and_vuln_json_parts(api):
    client, tmp_path = api
    response = client.post(
        "/api/v1/code/scan",
        data={"project_name": "mixed-stream", "auto_generate": "false"},
        files=[
            ("files", ("source.zip", _zip_bytes(tmp_path), "application/zip")),
            ("description_file", ("notes.md", DESCRIPTION, "text/markdown")),
            ("files", ("sql_injection_query.json", VULN_SAMPLE.read_bytes(), "application/json")),
        ],
    )
    assert response.status_code == 200, response.text
    scan = response.json()
    assert scan["input_type"] == "mixed"
    assert scan["uploaded_files"] == ["source.zip", "sql_injection_query.json"]
    statuses = {finding["status"] for finding in scan["findings"]}
    assert statuses == {"candidate", "confirmed"}


def test_scan_streamed_multipart_limit_and_oversized_field(api, monkeypatch):
    client, _tmp = api
    from policyguard_agent import local_api

    oversized_field = client.post(
        "/api/v1/code/scan",
        files=[("project_name", (None, "x" * (2 * 1024 * 1024 + 10)))],
    )
    assert oversized_field.status_code == 400
    assert oversized_field.json()["message"] == "multipart form field too large"
    follow_up = client.post("/api/v1/code/patches", json={"scan_id": "f" * 32, "selected_finding_ids": ["x"]})
    assert follow_up.status_code == 404

    monkeypatch.setattr(local_api, "MULTIPART_OVERHEAD", 0)
    monkeypatch.setattr(local_api.code_workflow, "MAX_UPLOAD", 512)
    monkeypatch.setattr(local_api.code_workflow, "MAX_DESCRIPTION", 512)
    too_large = client.post(
        "/api/v1/code/scan",
        data={"project_name": "big", "auto_generate": "false"},
        files=[
            ("files", ("source.zip", b"x" * 2048, "application/zip")),
            ("description_file", ("notes.md", DESCRIPTION, "text/markdown")),
        ],
    )
    assert too_large.status_code == 413
    assert too_large.json()["message"] == "request body too large"
