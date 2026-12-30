"""2026-12-29: previously unmapped types now analyze and map through the agent in engine mode."""

import json
from pathlib import Path

import pytest

from policyguard_agent.analysis import AnalysisFailure, analyze_policy

SAMPLE = Path(__file__).resolve().parent / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"
NEW_TYPES = [
    "integer_overflow", "use_after_free", "session_fixation", "sensitive_data_exposure",
    "weak_randomness", "postmessage_origin", "insecure_tls", "business_logic",
    "race_condition", "redos",
    "weak_authentication", "weak_crypto", "resource_exhaustion",
]


@pytest.fixture(autouse=True)
def no_llm_env(monkeypatch):
    for key in (
        "PG_AGENT_LLM_BASE_URL", "PG_AGENT_LLM_API_KEY", "PG_AGENT_LLM_MODEL",
        "PG_AGENT_ANALYSIS_MODE", "PG_AGENT_ANALYSIS_ROUNDS",
    ):
        monkeypatch.delenv(key, raising=False)


def _vuln(vuln_type: str, query: dict[str, str] | None = None) -> dict:
    sample = json.loads(SAMPLE.read_text(encoding="utf-8"))
    sample.update({"vuln_type": vuln_type, "cwe": "CWE-000", "vuln_id": "VULN-2026-9001"})
    if query is not None:
        sample["poc"]["query"] = query
    return sample


def test_engine_mode_analyzes_previously_unmapped_types():
    for vuln_type in NEW_TYPES:
        result = analyze_policy({"kind": "vulnerability", "vuln": _vuln(vuln_type)})
        analysis = result["analysis"]
        assert analysis["mode"] == "engine", vuln_type
        assert analysis["policy_source"] == "engine-baseline", vuln_type
        assert analysis.get("generic_baseline") is not True, vuln_type
        assert result["policy"]["vuln_type"] == vuln_type
        assert len(result["policy"]["rules"]) >= 3, vuln_type


def test_engine_mode_integer_overflow_and_redos_use_feature_driven_rules():
    overflow = analyze_policy({"kind": "vulnerability", "vuln": _vuln("integer_overflow", {"q": "2147483647"})})
    assert [rule["type"] for rule in overflow["policy"]["rules"]] == [
        "block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit",
    ]
    assert overflow["policy"]["rules"][2]["conditions"][0]["field"] == "param:q"
    redos = analyze_policy({"kind": "vulnerability", "vuln": _vuln("redos", {"q": "(a+)+"})})
    assert [rule["type"] for rule in redos["policy"]["rules"]] == [
        "block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit",
    ]
    assert "regex_dos" in redos["policy"]["rules"][3]["note"]


def test_engine_mode_auth_crypto_resource_use_feature_driven_rules():
    cases = {
        ("weak_authentication", "password=admin"): {
            "block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"},
        ("weak_crypto", "md5(password)"): {"block_ip", "block_uri", "rasp_hook", "rate_limit"},
        ("resource_exhaustion", "sleep(9999)"): {
            "block_ip", "block_uri", "param_validate", "rasp_hook", "rate_limit"},
    }
    for (vuln_type, payload), expected in cases.items():
        result = analyze_policy({"kind": "vulnerability", "vuln": _vuln(vuln_type, {"q": payload})})
        assert {rule["type"] for rule in result["policy"]["rules"]} == expected, vuln_type
        assert "rasp_hook" in expected
        if "param_validate" in expected:
            param = next(rule for rule in result["policy"]["rules"] if rule["type"] == "param_validate")
            assert param["conditions"][0]["field"] == "param:q"


def test_engine_mode_still_rejects_unknown_types():
    payload = {
        "kind": "finding",
        "scan": {
            "project_id": "a" * 20,
            "target_base_url": "https://demo.internal",
            "target_status": "bound",
            "input_type": "source_scan",
            "findings": [],
        },
        "finding": {
            "finding_id": "b" * 20,
            "vuln_type": "buffer_overflow",
            "route": "/api/login",
            "method": "POST",
            "file": "app.c",
            "line": 7,
        },
        "override": {},
        "ttl_hours": 48,
    }
    with pytest.raises(AnalysisFailure) as error:
        analyze_policy(payload)
    assert error.value.code == "UNSUPPORTED_VULNERABILITY"
