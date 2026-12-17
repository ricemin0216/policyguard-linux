import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.generator import generate_policy
from app.core.validator import validate_policy
from app.main import app
from app.models.policy import Condition, Policy, PolicyRule
from app.models.vuln import VulnRecord

ROOT = Path(__file__).resolve().parent.parent
VULN_DIR = ROOT / "samples" / "vulns"
CASE_DIR = ROOT / "samples" / "policy_cases"

client = TestClient(app)


@pytest.fixture(autouse=True)
def authenticate_client():
    response = client.post("/api/v1/auth/login", json={
        "username": "admin", "password": "Test-Admin-Password-2026",
    })
    assert response.status_code == 200
    client.headers["X-CSRF-Token"] = response.json()["user"]["csrf_token"]


def _load_vuln(name: str) -> dict:
    return json.loads((VULN_DIR / name).read_text(encoding="utf-8"))


def _load_case(name: str) -> dict:
    return json.loads((CASE_DIR / name).read_text(encoding="utf-8"))


def test_generate_sql_injection():
    vuln = VulnRecord(**_load_vuln("sql_injection_query.json"))
    policy = generate_policy(vuln)
    types = {r.type for r in policy.rules}
    assert {"block_ip", "block_uri", "param_validate"} <= types
    report = validate_policy(policy, vuln)
    assert report.integrity_passed
    assert report.conflict_free


def test_strategy_types_ge_7():
    resp = client.get("/api/v1/strategy-types")
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] >= 7


def test_validate_endpoint_detects_ttl_missing():
    resp = client.post("/api/v1/policies/validate", json=_load_case("case06_ttl_missing.json"))
    assert resp.status_code == 200
    codes = [i["code"] for i in resp.json()["integrity_issues"]]
    assert "TTL_MISSING" in codes


def test_validate_endpoint_detects_contradict():
    resp = client.post("/api/v1/policies/validate", json=_load_case("case02_contradict.json"))
    assert resp.status_code == 200
    codes = [c["code"] for c in resp.json()["conflict_issues"]]
    assert "CONTRADICT" in codes


def test_conflict_shadow():
    a = PolicyRule(
        rule_id="r1", type="block_uri",
        conditions=[Condition(field="uri", op="regex", value="^/api/.*")],
        action="deny",
    )
    b = PolicyRule(
        rule_id="r2", type="block_uri",
        conditions=[Condition(field="uri", op="regex", value="^/api/user(/.*)?$")],
        action="allow",
    )
    policy = Policy(policy_id="P", vuln_id="V", vuln_type="t", rules=[a, b])
    report = validate_policy(policy)
    assert any(c.code == "SHADOW" and c.rule_a == "r1" for c in report.conflict_issues)


def test_generate_endpoint_renders_all_products():
    resp = client.post(
        "/api/v1/policies/generate",
        json={"vuln": _load_vuln("sql_injection_query.json"), "targets": ["all"]},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert set(body["rendered"]) == {"abstract", "modsecurity", "openrasp", "apisix"}
    assert "SecRule" in body["rendered"]["modsecurity"]
    assert "sql_userinput" in body["rendered"]["openrasp"]["algorithm_config"]
    assert "uri-blocker" in body["rendered"]["apisix"]["plugins"]


def test_invalid_cidr_detected():
    rule = PolicyRule(
        rule_id="r1", type="block_ip",
        conditions=[Condition(field="ip", op="cidr", value="999.1.1.1/32")],
        action="deny",
    )
    policy = Policy(policy_id="P", vuln_id="V", vuln_type="t", rules=[rule])
    report = validate_policy(policy)
    assert any(i.code == "SYNTAX_ERROR" for i in report.integrity_issues)


def test_export_docx():
    resp = client.post(
        "/api/v1/policies/export",
        json={"vuln": _load_vuln("sql_injection_query.json"), "targets": ["all"]},
    )
    assert resp.status_code == 200
    assert "wordprocessingml" in resp.headers["content-type"]
    assert "attachment" in resp.headers["content-disposition"]

    from io import BytesIO

    from docx import Document

    doc = Document(BytesIO(resp.content))
    paragraphs = [p.text for p in doc.paragraphs]
    table_text = " ".join(
        cell.text for t in doc.tables for row in t.rows for cell in row.cells
    )
    joined = "\n".join(paragraphs) + "\n" + table_text
    assert "临时防护策略建议与校验报告" in joined
    assert "完整性检查结果" in joined
    assert "冲突检查结果" in joined
    assert "SecRule" in joined
    assert "sql_userinput" in joined
    assert "VULN-2026-0001" in joined


def test_evaluate_meets_performance_targets():
    resp = client.post("/api/v1/evaluate")
    assert resp.status_code == 200
    body = resp.json()
    assert body["generation_rate"] >= 0.9
    assert body["check_accuracy"] >= 0.9
    assert body["generation"]["distinct_strategy_types"] >= 7
    assert body["generation"]["total"] >= 85
    assert body["checks"]["total"] >= 61


def test_empty_policy_and_malformed_rate_fail_integrity():
    empty = Policy(policy_id="empty", vuln_id="V", vuln_type="sql_injection", rules=[])
    assert not validate_policy(empty).integrity_passed

    bad_rate = Policy(
        policy_id="bad-rate", vuln_id="V", vuln_type="sql_injection",
        rules=[PolicyRule(rule_id="r", type="rate_limit",
                          conditions=[Condition(field="rate", op="gt", value="abc/60")])],
    )
    report = validate_policy(bad_rate)
    assert not report.integrity_passed
    assert any(i.code == "SYNTAX_ERROR" for i in report.integrity_issues)
    from app.renderers.apisix import render
    assert "limit-count" not in render(bad_rate)["plugins"]


def test_missing_header_rule_matches_poc_and_renderer_semantics():
    from app.renderers.modsecurity import render
    vuln = VulnRecord(**_load_vuln("sql_no_headers.json"))
    policy = generate_policy(vuln)
    header_rule = next(r for r in policy.rules if r.type == "header_validate")
    assert header_rule.conditions[0].op == "not_exists"
    assert validate_policy(policy, vuln).integrity_passed
    assert "&REQUEST_HEADERS:referer \"@eq 0\"" in render(policy)


def test_rendered_rules_are_scoped_to_target():
    from app.renderers import render_policy
    vuln = VulnRecord(**_load_vuln("sql_injection_query.json"))
    policy = generate_policy(vuln)
    assert policy.target_host == vuln.target.host
    assert policy.target_path == "/api/user/info"
    waf = render_policy(policy, "modsecurity")
    gateway = render_policy(policy, "apisix")
    assert "REQUEST_HEADERS:Host" in waf
    assert gateway["route"] == {"hosts": [vuln.target.host], "uri": policy.target_path}


def test_broader_rule_with_fewer_conditions_is_detected():
    broad = PolicyRule(rule_id="broad", type="block_uri",
                       conditions=[Condition(field="uri", op="regex", value="^/api/.*")],
                       action="deny")
    narrow = PolicyRule(rule_id="narrow", type="block_uri",
                        conditions=[Condition(field="uri", op="regex", value="^/api/user$"),
                                    Condition(field="method", op="eq", value="GET")],
                        action="allow")
    policy = Policy(policy_id="P", vuln_id="V", vuln_type="x", rules=[broad, narrow])
    assert any(i.code == "SHADOW" for i in validate_policy(policy).conflict_issues)


def test_gateway_auth_is_a_scoped_credential_check():
    from app.renderers.apisix import render
    vuln = VulnRecord(**_load_vuln("unauthorized_access.json"))
    policy = generate_policy(vuln)
    assert any(r.type == "block_uri" for r in policy.rules)
    assert render(policy)["plugins"]["key-auth"] == {"header": "Authorization"}


def test_template_route_and_method_scope_can_be_checked_against_real_poc():
    vuln = VulnRecord(**_load_vuln("sql_injection_query.json"))
    policy = generate_policy(vuln)
    policy.target_path = "/api/user/{id}"
    policy.target_path_pattern = r"^/api/user/[^/]+$"
    policy.target_method = "GET"
    assert validate_policy(policy, vuln).integrity_passed
    policy.target_method = "POST"
    assert any(i.code == "COVERAGE_MISS" for i in validate_policy(policy, vuln).integrity_issues)
    policy.target_path_pattern = "["
    assert any(i.code == "SYNTAX_ERROR" for i in validate_policy(policy, vuln).integrity_issues)
