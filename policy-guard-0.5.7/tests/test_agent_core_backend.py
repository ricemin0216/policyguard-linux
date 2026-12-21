"""System keeps backend/frontend; optional Agent core-algorithm backend delegation."""

from __future__ import annotations

import copy
import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.core.code_workflow import create_revision
from app.core.finding_generation import generate_finding
from app.core.generator import generate_policy
from app.main import app
from app.models.vuln import VulnRecord

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "samples" / "vulns" / "sql_injection_query.json"


def _vuln_dict() -> dict:
    return json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))


def _confirmed_inputs() -> tuple[dict, dict]:
    vuln = _vuln_dict()
    scan = {
        "input_type": "vulnerability_json",
        "target_base_url": "https://app.example.com:443",
        "target_status": "bound",
        "vuln": vuln,
    }
    finding = {
        "finding_id": "f" * 20,
        "vuln_type": "sql_injection",
        "route": "/api/user/info",
        "method": "GET",
    }
    return scan, finding


def _draft_inputs() -> tuple[dict, dict]:
    scan = {
        "project_id": "a" * 20,
        "project_name": "demo",
        "target_base_url": "https://demo.internal",
        "target_status": "bound",
        "input_type": "source_scan",
        "findings": [],
    }
    finding = {
        "finding_id": "b" * 20,
        "vuln_type": "sql_injection",
        "route": "/api/login",
        "method": "POST",
        "file": "app.py",
        "line": 7,
    }
    return scan, finding


def _normalize_policy(policy: dict) -> dict:
    value = copy.deepcopy(policy)
    value.pop("generated_at", None)
    return value


@pytest.fixture(autouse=True)
def clean_core_env(monkeypatch):
    for key in (
        "POLICY_GUARD_CORE_BACKEND",
        "POLICY_GUARD_AGENT_URL",
        "POLICY_GUARD_AGENT_TOKEN",
        "POLICY_GUARD_AGENT_FALLBACK",
        "POLICY_GUARD_AGENT_TIMEOUT_SECONDS",
        "POLICY_GUARD_AGENT_ANALYZE_PATH",
    ):
        monkeypatch.delenv(key, raising=False)


@pytest.fixture
def client():
    test_client = TestClient(app)
    response = test_client.post("/api/v1/auth/login", json={
        "username": "admin", "password": "Test-Admin-Password-2026",
    })
    assert response.status_code == 200
    test_client.headers["X-CSRF-Token"] = response.json()["user"]["csrf_token"]
    return test_client


@contextmanager
def _agent_server(monkeypatch, reply: Callable[[dict], tuple[int, dict]]) -> Iterator[list[dict[str, Any]]]:
    captured: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            captured.append({"path": self.path, "auth": self.headers.get("Authorization"), "json": payload})
            status, body = reply(payload)
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("POLICY_GUARD_CORE_BACKEND", "agent")
    monkeypatch.setenv("POLICY_GUARD_AGENT_URL", f"http://127.0.0.1:{server.server_address[1]}")
    try:
        yield captured
    finally:
        server.shutdown()
        server.server_close()


def test_default_builtin_is_unchanged():
    scan, finding = _confirmed_inputs()
    item = generate_finding(scan, finding, {}, 72)
    assert item["generation_status"] == "success"
    assert "strategy_analysis" not in item
    assert item["validation"]["integrity_passed"] and item["validation"]["conflict_free"]


def test_agent_backend_uses_agent_policy_for_confirmed_and_draft(monkeypatch):
    scan, finding = _confirmed_inputs()
    expected = generate_finding(scan, finding, {}, 72)
    proposal = copy.deepcopy(expected["policy"])
    proposal["policy_id"] = "AGENT-PROPOSAL"
    proposal["rules"][0]["note"] = "智能体策略：优先阻断该接口"

    def reply(payload: dict) -> tuple[int, dict]:
        return 200, {
            "policy": proposal,
            "analysis": {"engine": "agent", "engine_version": "0.5.7", "mode": "llm",
                         "policy_source": "llm-proposal", "explanation": "针对 /api/user/info 注入参数"},
        }

    with _agent_server(monkeypatch, reply) as captured:
        monkeypatch.setenv("POLICY_GUARD_AGENT_TOKEN", "secret-token")
        item = generate_finding(scan, finding, {}, 72)
    assert item["generation_status"] == "success"
    assert item["policy"]["policy_id"] == expected["policy"]["policy_id"]
    assert item["policy"]["rules"][0]["note"] == "智能体策略：优先阻断该接口"
    analysis = item["strategy_analysis"]
    assert analysis["engine"] == "agent" and analysis["used"] is True
    assert analysis["mode"] == "llm" and analysis["policy_source"] == "llm-proposal"
    assert analysis["explanation"] == "针对 /api/user/info 注入参数"
    assert len(captured) == 1
    assert captured[0]["path"] == "/api/v1/analyze/policy"
    assert captured[0]["auth"] == "Bearer secret-token"
    assert captured[0]["json"]["kind"] == "finding"
    assert captured[0]["json"]["finding"]["finding_id"] == finding["finding_id"]
    assert captured[0]["json"]["scan"]["target_base_url"] == scan["target_base_url"]
    assert captured[0]["json"]["ttl_hours"] == 72

    draft_scan, draft_finding = _draft_inputs()
    draft_expected = generate_finding(draft_scan, draft_finding, {}, 48)
    draft_proposal = copy.deepcopy(draft_expected["policy"])
    draft_proposal["rules"][0]["note"] = "智能体草稿策略"

    def draft_reply(payload: dict) -> tuple[int, dict]:
        return 200, {"policy": draft_proposal, "analysis": {"mode": "engine"}}

    with _agent_server(monkeypatch, draft_reply) as draft_captured:
        draft_item = generate_finding(draft_scan, draft_finding, {}, 48)
    assert draft_item["generation_status"] == "success"
    assert draft_item["policy"]["target_path"] == "/api/login"
    assert all(rule["ttl_hours"] == 48 for rule in draft_item["policy"]["rules"])
    assert draft_item["policy"]["rules"][0]["note"] == "智能体草稿策略"
    assert draft_item["strategy_analysis"]["used"] is True
    assert draft_captured[0]["json"]["ttl_hours"] == 48


def test_agent_output_identity_scope_and_ttl_are_enforced(monkeypatch):
    scan, finding = _confirmed_inputs()
    expected = generate_finding(scan, finding, {}, 72)
    tampered = copy.deepcopy(expected["policy"])
    tampered.update({
        "policy_id": "EVIL-POLICY",
        "vuln_id": "EVIL-VULN",
        "vuln_type": "xss",
        "target_host": "evil.example",
        "target_path": "/evil",
        "target_method": "DELETE",
        "target_path_pattern": "^.*$",
        "ttl_hours": 1,
    })
    for rule in tampered["rules"]:
        rule["ttl_hours"] = 1
        rule["conditions"] = [{"field": "uri", "op": "regex", "value": "^/api/user/info(/.*)?$"}]

    def reply(payload: dict) -> tuple[int, dict]:
        return 200, {"policy": tampered, "analysis": {"mode": "llm"}}

    with _agent_server(monkeypatch, reply):
        item = generate_finding(scan, finding, {}, 72)
    assert item["generation_status"] == "success"
    policy = item["policy"]
    assert policy["policy_id"] == expected["policy"]["policy_id"]
    assert policy["vuln_id"] == expected["policy"]["vuln_id"]
    assert policy["vuln_type"] == "sql_injection"
    assert policy["target_host"] == "app.example.com"
    assert policy["target_path"] == "/api/user/info"
    assert policy["target_method"] == "GET"
    assert policy["target_path_pattern"] == expected["policy"]["target_path_pattern"]
    assert policy["ttl_hours"] == 72
    assert all(rule["ttl_hours"] == 72 for rule in policy["rules"])
    assert item["validation"]["integrity_passed"] and item["validation"]["conflict_free"]


def test_agent_unreachable_falls_back_or_fails(monkeypatch):
    scan, finding = _confirmed_inputs()
    expected = generate_finding(scan, finding, {}, 72)
    monkeypatch.setenv("POLICY_GUARD_CORE_BACKEND", "agent")
    monkeypatch.setenv("POLICY_GUARD_AGENT_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("POLICY_GUARD_AGENT_TIMEOUT_SECONDS", "1")

    fallback = generate_finding(scan, finding, {}, 72)
    assert fallback["generation_status"] == "success"
    assert _normalize_policy(fallback["policy"]) == _normalize_policy(expected["policy"])
    analysis = fallback["strategy_analysis"]
    assert analysis["used"] is False and analysis["fallback"] == "builtin"
    assert analysis["error"]["code"] == "AGENT_UNAVAILABLE"

    monkeypatch.setenv("POLICY_GUARD_AGENT_FALLBACK", "none")
    failed = generate_finding(scan, finding, {}, 72)
    assert failed["generation_status"] == "failed"
    assert failed["error"]["code"] == "AGENT_UNAVAILABLE"
    assert failed["policy"] == {}

    monkeypatch.delenv("POLICY_GUARD_AGENT_URL")
    not_configured = generate_finding(scan, finding, {}, 72)
    assert not_configured["generation_status"] == "failed"
    assert not_configured["error"]["code"] == "AGENT_NOT_CONFIGURED"


def test_agent_invalid_or_rejected_policy_falls_back_or_fails(monkeypatch):
    scan, finding = _confirmed_inputs()
    expected = generate_finding(scan, finding, {}, 72)

    with _agent_server(monkeypatch, lambda payload: (200, {"policy": {"bad": 1}})):
        bad_schema = generate_finding(scan, finding, {}, 72)
    assert bad_schema["generation_status"] == "success"
    assert bad_schema["strategy_analysis"]["used"] is False
    assert bad_schema["strategy_analysis"]["error"]["code"] == "AGENT_INVALID_POLICY"
    assert _normalize_policy(bad_schema["policy"]) == _normalize_policy(expected["policy"])

    empty_policy = copy.deepcopy(expected["policy"])
    empty_policy["rules"] = []
    with _agent_server(monkeypatch, lambda payload: (200, {"policy": empty_policy})):
        invalid_semantics = generate_finding(scan, finding, {}, 72)
    assert invalid_semantics["generation_status"] == "success"
    assert invalid_semantics["strategy_analysis"]["used"] is False
    assert invalid_semantics["strategy_analysis"]["error"]["code"] == "AGENT_INVALID_POLICY"
    assert _normalize_policy(invalid_semantics["policy"]) == _normalize_policy(expected["policy"])

    with _agent_server(monkeypatch, lambda payload: (200, {"policy": empty_policy})):
        monkeypatch.setenv("POLICY_GUARD_AGENT_FALLBACK", "none")
        strict = generate_finding(scan, finding, {}, 72)
    assert strict["generation_status"] == "failed"
    assert strict["error"]["code"] == "VALIDATION_FAILED"

    monkeypatch.delenv("POLICY_GUARD_AGENT_FALLBACK")
    with _agent_server(monkeypatch, lambda payload: (422, {"code": "UNSUPPORTED_VULNERABILITY", "message": "no map"})):
        rejected = generate_finding(scan, finding, {}, 72)
    assert rejected["generation_status"] == "success"
    assert rejected["strategy_analysis"]["error"]["code"] == "UNSUPPORTED_VULNERABILITY"
    assert _normalize_policy(rejected["policy"]) == _normalize_policy(expected["policy"])


def test_policies_generate_route_delegates_and_falls_back(client, monkeypatch):
    vuln = _vuln_dict()
    baseline = client.post("/api/v1/policies/generate", json={"vuln": vuln})
    assert baseline.status_code == 200
    baseline_policy = baseline.json()["policy"]

    proposal = copy.deepcopy(baseline_policy)
    proposal["rules"][0]["note"] = "智能体确认漏洞策略"
    proposal["policy_id"] = "EVIL"

    def reply(payload: dict) -> tuple[int, dict]:
        return 200, {"policy": proposal, "analysis": {"mode": "llm"}}

    with _agent_server(monkeypatch, reply) as captured:
        delegated = client.post("/api/v1/policies/generate", json={"vuln": vuln, "targets": ["all"]})
    assert delegated.status_code == 200, delegated.text
    body = delegated.json()
    assert set(body) == {"policy", "validation", "rendered"}
    assert body["policy"]["policy_id"] == f"POL-{vuln['vuln_id']}"
    assert body["policy"]["rules"][0]["note"] == "智能体确认漏洞策略"
    assert body["validation"]["integrity_passed"] and body["validation"]["conflict_free"]
    assert set(body["rendered"]) == {"abstract", "modsecurity", "openrasp", "apisix"}
    assert captured[0]["json"]["kind"] == "vulnerability"
    assert captured[0]["json"]["vuln"]["vuln_id"] == vuln["vuln_id"]

    monkeypatch.setenv("POLICY_GUARD_CORE_BACKEND", "agent")
    monkeypatch.setenv("POLICY_GUARD_AGENT_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("POLICY_GUARD_AGENT_TIMEOUT_SECONDS", "1")
    fallback = client.post("/api/v1/policies/generate", json={"vuln": vuln})
    assert fallback.status_code == 200
    assert fallback.json()["policy"]["rules"][0]["note"] == baseline_policy["rules"][0]["note"]

    monkeypatch.setenv("POLICY_GUARD_AGENT_FALLBACK", "none")
    strict = client.post("/api/v1/policies/generate", json={"vuln": vuln})
    assert strict.status_code == 502
    assert strict.json()["detail"]["code"] == "AGENT_UNAVAILABLE"

    with _agent_server(monkeypatch, lambda payload: (200, {"policy": {"bad": 1}})):
        invalid = client.post("/api/v1/policies/generate", json={"vuln": vuln})
    assert invalid.status_code == 502
    assert invalid.json()["detail"]["code"] == "AGENT_INVALID_POLICY"


def test_revision_workflow_uses_agent_core(monkeypatch):
    scan, finding = _draft_inputs()
    scan = {**scan, "findings": [finding]}
    baseline_revision = create_revision(scan, [finding["finding_id"]], {}, 72, None)
    baseline_policy = baseline_revision["policies"][0]["policy"]
    assert "strategy_analysis" not in baseline_revision["policies"][0]

    proposal = copy.deepcopy(baseline_policy)
    proposal["rules"][0]["note"] = "智能体草稿：隔离 /api/login"
    with _agent_server(monkeypatch, lambda payload: (200, {"policy": proposal, "analysis": {"mode": "llm"}})):
        revision = create_revision(scan, [finding["finding_id"]], {}, 72, None)
    assert revision["revision"].startswith("r0002-")
    entry = revision["policies"][0]
    assert entry["generation_status"] == "success"
    assert entry["policy"]["rules"][0]["note"] == "智能体草稿：隔离 /api/login"
    assert entry["strategy_analysis"]["used"] is True
    assert entry["strategy_analysis"]["mode"] == "llm"
    assert revision["combined_validation"]["conflict_free"] is True
    assert revision["download_url"].endswith(revision["revision"] + "/download")


def test_generate_policy_baseline_untouched():
    vuln = VulnRecord.model_validate(_vuln_dict())
    direct = generate_policy(vuln)
    assert direct.policy_id == f"POL-{vuln.vuln_id}"
    assert direct.rules


def test_builtin_backend_unmapped_draft_finding_still_unsupported():
    scan, finding = _draft_inputs()
    finding = {**finding, "vuln_type": "integer_overflow"}
    item = generate_finding(scan, finding, {}, 48)
    assert item["generation_status"] == "failed"
    assert item["error"]["code"] == "UNSUPPORTED_VULNERABILITY"
    assert item["policy"] == {}
    assert "strategy_analysis" not in item


def test_agent_backend_unmapped_draft_finding_uses_generic_draft_policy(monkeypatch):
    from app.core.code_workflow import make_draft_policy

    scan, finding = _draft_inputs()
    finding = {**finding, "vuln_type": "integer_overflow"}
    generic = make_draft_policy(scan, finding, "/api/login", "POST", 48).model_dump(mode="json")

    def reply(payload: dict) -> tuple[int, dict]:
        return 200, {
            "policy": generic,
            "analysis": {"engine": "agent", "mode": "llm-explanation", "policy_source": "engine-baseline",
                         "generic_baseline": True, "explanation": "通用 draft 基线说明"},
        }

    with _agent_server(monkeypatch, reply) as captured:
        item = generate_finding(scan, finding, {}, 48)
    assert item["generation_status"] == "success"
    assert item["policy"]["vuln_type"] == "integer_overflow"
    assert item["policy"]["policy_id"] == f"CODE-{scan['project_id']}-{finding['finding_id']}"
    assert item["policy"]["target_path"] == "/api/login"
    assert item["policy"]["target_method"] == "POST"
    assert [rule["type"] for rule in item["policy"]["rules"]] == ["block_uri", "rasp_hook"]
    assert item["validation"]["integrity_passed"] and item["validation"]["conflict_free"]
    analysis = item["strategy_analysis"]
    assert analysis["used"] is True
    assert analysis["mode"] == "llm-explanation"
    assert analysis["generic_baseline"] is True
    assert analysis["explanation"] == "通用 draft 基线说明"
    assert captured[0]["json"]["finding"]["vuln_type"] == "integer_overflow"


def test_agent_backend_unmapped_draft_finding_fails_clearly(monkeypatch):
    from app.core.code_workflow import make_draft_policy

    scan, finding = _draft_inputs()
    finding = {**finding, "vuln_type": "integer_overflow"}
    with _agent_server(monkeypatch, lambda payload: (422, {"code": "UNSUPPORTED_VULNERABILITY", "message": "该漏洞类型暂无可用的策略生成映射"})):
        rejected = generate_finding(scan, finding, {}, 48)
    assert rejected["generation_status"] == "failed"
    assert rejected["policy"] == {}
    assert rejected["error"]["code"] == "UNSUPPORTED_VULNERABILITY"
    assert rejected["strategy_analysis"]["used"] is False
    assert rejected["strategy_analysis"]["fallback"] == "none"
    assert rejected["strategy_analysis"]["error"]["code"] == "UNSUPPORTED_VULNERABILITY"

    empty_policy = make_draft_policy(scan, finding, "/api/login", "POST", 48).model_dump(mode="json")
    empty_policy["rules"] = []
    with _agent_server(monkeypatch, lambda payload: (200, {"policy": empty_policy, "analysis": {"mode": "llm"}})):
        invalid = generate_finding(scan, finding, {}, 48)
    assert invalid["generation_status"] == "failed"
    assert invalid["error"]["code"] == "AGENT_INVALID_POLICY"
    assert invalid["strategy_analysis"]["used"] is False
    assert invalid["strategy_analysis"]["fallback"] == "none"

    monkeypatch.setenv("POLICY_GUARD_CORE_BACKEND", "agent")
    monkeypatch.setenv("POLICY_GUARD_AGENT_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("POLICY_GUARD_AGENT_TIMEOUT_SECONDS", "1")
    unreachable = generate_finding(scan, finding, {}, 48)
    assert unreachable["generation_status"] == "failed"
    assert unreachable["error"]["code"] == "UNSUPPORTED_VULNERABILITY"
    assert unreachable["strategy_analysis"]["error"]["code"] == "AGENT_UNAVAILABLE"
    assert unreachable["strategy_analysis"]["fallback"] == "none"
