"""Local API parity for `POST /api/v1/policies/generate` and `/api/v1/policies/validate`."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from policyguard_agent.config import AgentConfig
from policyguard_agent.local_api import start_local_api, stop_local_api
from policyguard_agent.serve_guard import route_bucket

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "tests" / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"
CASE_DIR = ROOT / "tests" / "engine" / "data" / "samples" / "policy_cases"


def _vuln() -> dict:
    return json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))


def _case(name: str) -> dict:
    return json.loads((CASE_DIR / name).read_text(encoding="utf-8"))


@pytest.fixture
def api(tmp_path):
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "out")
    server, url, _thread = start_local_api(config, host="127.0.0.1", port=0, work_dir=tmp_path / "api")
    try:
        with httpx.Client(base_url=url, timeout=60.0, trust_env=False) as client:
            yield client
    finally:
        stop_local_api(server)


def test_generate_endpoint_default_and_all_targets(api):
    default = api.post("/api/v1/policies/generate", json={"vuln": _vuln()})
    assert default.status_code == 200, default.text
    body = default.json()
    assert set(body) == {"policy", "validation", "rendered"}
    assert set(body["rendered"]) == {"abstract"}
    assert body["policy"]["policy_id"] == "POL-VULN-2026-0001"
    assert len(body["policy"]["rules"]) == 5
    assert body["validation"]["policy_id"] == "POL-VULN-2026-0001"
    assert body["validation"]["integrity_passed"] is True
    assert body["validation"]["conflict_free"] is True
    assert isinstance(body["policy"]["generated_at"], str)

    full = api.post("/api/v1/policies/generate", json={"vuln": _vuln(), "targets": ["all"]})
    assert full.status_code == 200, full.text
    rendered = full.json()["rendered"]
    assert set(rendered) == {"abstract", "modsecurity", "openrasp", "apisix"}
    assert "SecRule" in rendered["modsecurity"]
    assert "sql_userinput" in rendered["openrasp"]["algorithm_config"]
    assert "uri-blocker" in rendered["apisix"]["plugins"]

    subset = api.post(
        "/api/v1/policies/generate",
        json={"vuln": _vuln(), "targets": ["modsecurity", "apisix"]},
    )
    assert subset.status_code == 200
    assert set(subset.json()["rendered"]) == {"modsecurity", "apisix"}


def test_generate_endpoint_validation_errors(api):
    assert api.post("/api/v1/policies/generate", json={}).status_code == 422
    missing = api.post("/api/v1/policies/generate", json={}).json()
    assert "vuln" in missing["message"]
    bad_target = api.post(
        "/api/v1/policies/generate", json={"vuln": _vuln(), "targets": ["nope"]}
    )
    assert bad_target.status_code == 422 and "目标" in bad_target.json()["message"]
    empty_target = api.post("/api/v1/policies/generate", json={"vuln": _vuln(), "targets": []})
    assert empty_target.status_code == 422
    bad_rules = api.post(
        "/api/v1/policies/generate", json={"vuln": _vuln(), "existing_rules": "nope"}
    )
    assert bad_rules.status_code == 422
    bad_vuln = api.post("/api/v1/policies/generate", json={"vuln": {"vuln_id": "X"}})
    assert bad_vuln.status_code == 422


def test_validate_endpoint_golden_cases_and_errors(api):
    generated = api.post("/api/v1/policies/generate", json={"vuln": _vuln(), "targets": ["all"]}).json()
    clean = api.post(
        "/api/v1/policies/validate",
        json={"policy": generated["policy"], "vuln": _vuln()},
    )
    assert clean.status_code == 200, clean.text
    payload = clean.json()
    assert set(payload) == {
        "policy_id", "integrity_passed", "conflict_free", "integrity_issues", "conflict_issues",
    }
    assert payload == generated["validation"]
    assert payload["integrity_passed"] is True and payload["conflict_free"] is True

    ttl = _case("case06_ttl_missing.json")
    ttl_response = api.post("/api/v1/policies/validate", json=ttl)
    assert ttl_response.status_code == 200
    codes = [issue["code"] for issue in ttl_response.json()["integrity_issues"]]
    assert "TTL_MISSING" in codes

    conflict = _case("case02_contradict.json")
    conflict_response = api.post("/api/v1/policies/validate", json=conflict)
    assert conflict_response.status_code == 200
    conflict_body = conflict_response.json()
    assert conflict_body["conflict_free"] is False
    assert [c["code"] for c in conflict_body["conflict_issues"]] == ["CONTRADICT"]
    assert conflict_body["conflict_issues"][0]["rule_a"] == "r1"
    assert conflict_body["conflict_issues"][0]["rule_b"] == "r2"

    assert api.post("/api/v1/policies/validate", json={}).status_code == 422
    bad_policy = api.post("/api/v1/policies/validate", json={"policy": {"policy_id": 1}})
    assert bad_policy.status_code == 422
    bad_vuln = api.post(
        "/api/v1/policies/validate", json={"policy": generated["policy"], "vuln": "nope"}
    )
    assert bad_vuln.status_code == 422


def test_policy_route_buckets():
    for path in ("/api/v1/policies/generate", "/api/v1/policies/validate"):
        assert route_bucket("POST", path) == "generate"
        assert route_bucket("GET", path) == "read"
    assert route_bucket("POST", "/api/v1/policies/export") == "generate"
