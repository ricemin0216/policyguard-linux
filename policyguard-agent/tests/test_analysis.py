"""Strategy-analysis core (policyguard_agent.analysis): engine baseline, LLM rounds, gates, fallback."""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from policyguard_agent.analysis import AnalysisFailure, analyze_policy
from policyguard_agent.serve_guard import route_bucket
from policyguard_engine.core.code_workflow import vulnerability_json_scan
from policyguard_engine.core.finding_generation import generate_finding
from policyguard_engine.core.generator import generate_policy
from policyguard_engine.models.vuln import VulnRecord

ROOT = Path(__file__).resolve().parents[1]
VULN_SAMPLE = ROOT / "tests" / "engine" / "data" / "samples" / "vulns" / "sql_injection_query.json"


def _vuln() -> dict:
    return json.loads(VULN_SAMPLE.read_text(encoding="utf-8"))


def _confirmed_payload() -> dict:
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


def _draft_payload() -> dict:
    scan = {
        "project_id": "a" * 20,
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
    return {"kind": "finding", "scan": scan, "finding": finding, "override": {}, "ttl_hours": 48}


def _normalize(policy: dict) -> dict:
    value = dict(policy)
    value.pop("generated_at", None)
    return value


@pytest.fixture(autouse=True)
def no_llm_env(monkeypatch):
    for key in (
        "PG_AGENT_LLM_BASE_URL",
        "PG_AGENT_LLM_API_KEY",
        "PG_AGENT_LLM_MODEL",
        "PG_AGENT_ANALYSIS_MODE",
        "PG_AGENT_ANALYSIS_ROUNDS",
    ):
        monkeypatch.delenv(key, raising=False)


@contextmanager
def _llm_server(monkeypatch, responses: list[object]) -> Iterator[list[dict[str, Any]]]:
    """Fake OpenAI-compatible endpoint; each response is a str (content), dict (message) or int (status)."""
    captured: list[dict[str, Any]] = []
    state = {"index": 0}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            captured.append({
                "path": self.path,
                "auth": self.headers.get("Authorization"),
                "json": json.loads(self.rfile.read(length).decode("utf-8")),
            })
            with lock:
                reply = responses[min(state["index"], len(responses) - 1)]
                state["index"] += 1
            if isinstance(reply, int):
                self.send_response(reply)
                self.end_headers()
                return
            message = dict(reply) if isinstance(reply, dict) else {"content": reply}
            payload = json.dumps(
                {"choices": [{"message": message}]}, ensure_ascii=False
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("PG_AGENT_LLM_BASE_URL", f"http://127.0.0.1:{server.server_address[1]}/v1")
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "test-model")
    try:
        yield captured
    finally:
        server.shutdown()
        server.server_close()


def _proposal(base_policy: dict, note: str) -> dict:
    proposal = json.loads(json.dumps(base_policy))
    proposal["rules"][0]["note"] = note
    return proposal


def test_engine_mode_matches_builtin_without_llm():
    payload = _confirmed_payload()
    result = analyze_policy(payload)
    expected = generate_finding(payload["scan"], payload["finding"], {}, 72)
    assert _normalize(result["policy"]) == _normalize(expected["policy"])
    analysis = result["analysis"]
    assert analysis["engine"] == "agent"
    assert analysis["engine_version"] == "0.5.7"
    assert analysis["mode"] == "engine"
    assert analysis["policy_source"] == "engine-baseline"
    assert analysis["model"] is None
    assert analysis["rounds"] == 1
    assert analysis["valid_rounds"] == 0
    assert analysis["explanation"] is None
    assert analysis["fallback_reason"] is None

    vuln = _vuln()
    by_vuln = analyze_policy({"kind": "vulnerability", "vuln": vuln})
    direct = generate_policy(VulnRecord.model_validate(vuln)).model_dump(mode="json")
    assert _normalize(by_vuln["policy"]) == _normalize(direct)
    assert by_vuln["analysis"]["mode"] == "engine"

    draft_payload = _draft_payload()
    draft = analyze_policy(draft_payload)
    expected_draft = generate_finding(draft_payload["scan"], draft_payload["finding"], {}, 48)
    assert _normalize(draft["policy"]) == _normalize(expected_draft["policy"])
    assert draft["policy"]["target_path"] == "/api/login"
    assert all(rule["ttl_hours"] == 48 for rule in draft["policy"]["rules"])


def test_kind_inference_and_invalid_inputs():
    payload = _draft_payload()
    payload.pop("kind")
    inferred = analyze_policy(payload)
    assert inferred["analysis"]["mode"] == "engine"
    by_vuln = analyze_policy({"vuln": _vuln()})
    assert by_vuln["policy"]["vuln_id"] == "VULN-2026-0001"

    with pytest.raises(ValueError, match="kind"):
        analyze_policy({"kind": "weird"})
    with pytest.raises(ValueError, match="scan"):
        analyze_policy({"kind": "finding"})
    bad_override = _draft_payload()
    bad_override["override"] = "nope"
    with pytest.raises(ValueError, match="override"):
        analyze_policy(bad_override)
    for ttl in (0, 169, True, "72"):
        bad_ttl = _draft_payload()
        bad_ttl["ttl_hours"] = ttl
        with pytest.raises(ValueError, match="ttl_hours"):
            analyze_policy(bad_ttl)
    for rounds in (0, 6, True, "x"):
        with pytest.raises(ValueError, match="rounds"):
            analyze_policy({**payload, "rounds": rounds})
    with pytest.raises(ValueError, match="vuln"):
        analyze_policy({"kind": "vulnerability"})
    with pytest.raises(ValueError, match="vuln 字段"):
        analyze_policy({"kind": "vulnerability", "vuln": {"vuln_id": "V"}})


def test_engine_failures_keep_stable_codes():
    draft = _draft_payload()
    draft["finding"]["vuln_type"] = "not_a_supported_type"
    with pytest.raises(AnalysisFailure) as unsupported:
        analyze_policy(draft)
    assert unsupported.value.code == "UNSUPPORTED_VULNERABILITY"

    bad_route = _draft_payload()
    bad_route["finding"]["route"] = "api/login"
    with pytest.raises(AnalysisFailure) as route:
        analyze_policy(bad_route)
    assert route.value.code == "INVALID_ROUTE"


def test_llm_proposal_majority_with_fenced_json(monkeypatch):
    payload = _confirmed_payload()
    base_policy = analyze_policy(payload)["policy"]
    proposal_a = _proposal(base_policy, "智能体复核：优先阻断该接口")
    proposal_b = _proposal(base_policy, "智能体复核：另一个备选")
    answer_a = "```json\n" + json.dumps(
        {"explanation": "说明A：针对 /api/user/info，阻断注入参数。", "policy": proposal_a}, ensure_ascii=False
    ) + "\n```"
    answer_b = json.dumps(
        {"explanation": "说明B", "policy": proposal_b}, ensure_ascii=False
    )
    with _llm_server(monkeypatch, [answer_a, answer_a, answer_b]) as captured:
        result = analyze_policy({**payload, "rounds": 3})
    analysis = result["analysis"]
    assert analysis["mode"] == "llm"
    assert analysis["policy_source"] == "llm-majority"
    assert analysis["model"] == "test-model"
    assert analysis["rounds"] == 3
    assert analysis["valid_rounds"] == 3
    assert analysis["agreement"] == 2
    assert analysis["stable"] is True
    assert analysis["explanation"] == "说明A：针对 /api/user/info，阻断注入参数。"
    assert analysis["fallback_reason"] is None
    assert analysis["round_errors"] is None
    assert result["policy"]["rules"] == proposal_a["rules"]
    assert len(captured) == 3
    assert captured[0]["path"] == "/v1/chat/completions"
    assert captured[0]["json"]["model"] == "test-model"
    prompt = captured[0]["json"]["messages"][0]["content"]
    assert "VULN-2026-0001" in prompt
    assert "基线策略" in prompt
    assert "禁止分析、评论、扩展或生成针对其它漏洞" in prompt


def test_llm_rounds_are_requested_concurrently(monkeypatch):
    payload = _draft_payload()
    barrier = threading.Barrier(3, timeout=10)
    seen: list[int] = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            with lock:
                seen.append(1)
            try:
                barrier.wait()  # 三轮必须同时在飞：串行实现会在超时后得到 500，测试失败
            except threading.BrokenBarrierError:
                self.send_response(500)
                self.end_headers()
                return
            content = json.dumps({"explanation": "并发轮次说明：仅解释不替换基线"}, ensure_ascii=False)
            body = json.dumps({"choices": [{"message": {"content": content}}]}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setenv("PG_AGENT_LLM_BASE_URL", f"http://127.0.0.1:{server.server_address[1]}/v1")
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "test-model")
    try:
        result = analyze_policy({**payload, "rounds": 3})
    finally:
        server.shutdown()
        server.server_close()
    analysis = result["analysis"]
    assert len(seen) == 3
    assert analysis["mode"] == "llm-explanation"
    assert analysis["rounds"] == 3
    assert analysis["valid_rounds"] == 0
    assert analysis["round_errors"] is None
    assert analysis["explanation"] == "并发轮次说明：仅解释不替换基线"


def test_llm_proposal_explanation_follows_chosen_policy(monkeypatch):
    payload = _confirmed_payload()
    base_policy = analyze_policy(payload)["policy"]
    proposal = _proposal(base_policy, "智能体提案：收窄规则")
    proposal_answer = json.dumps({
        "explanation": "提案说明：采用更窄条件并保留 RASP 兜底。",
        "policy": proposal,
    }, ensure_ascii=False)
    explanation_only = json.dumps({"explanation": "仅解释：当前不建议替换基线。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [proposal_answer, explanation_only, explanation_only]):
        result = analyze_policy({**payload, "rounds": 3})
    analysis = result["analysis"]
    assert analysis["mode"] == "llm"
    assert analysis["policy_source"] == "llm-proposal"
    assert analysis["valid_rounds"] == 1
    assert analysis["explanation"] == "提案说明：采用更窄条件并保留 RASP 兜底。"
    assert result["policy"]["rules"] == proposal["rules"]


def test_llm_split_json_objects_are_merged(monkeypatch):
    payload = _confirmed_payload()
    base_policy = analyze_policy(payload)["policy"]
    proposal = _proposal(base_policy, "智能体分体输出")
    answer = (
        json.dumps({"explanation": "分体说明：针对 /api/user/info"}, ensure_ascii=False)
        + "\n前文说明\n"
        + json.dumps({"policy": proposal}, ensure_ascii=False)
    )
    with _llm_server(monkeypatch, [answer]):
        result = analyze_policy(payload)
    analysis = result["analysis"]
    assert analysis["mode"] == "llm"
    assert analysis["policy_source"] == "llm-proposal"
    assert analysis["explanation"] == "分体说明：针对 /api/user/info"
    assert analysis["valid_rounds"] == 1
    assert result["policy"]["rules"] == proposal["rules"]


def test_llm_timeout_env_default_and_override(monkeypatch):
    from policyguard_agent.analysis import _llm_timeout

    monkeypatch.delenv("PG_AGENT_LLM_TIMEOUT_SECONDS", raising=False)
    assert _llm_timeout() == 60.0
    monkeypatch.setenv("PG_AGENT_LLM_TIMEOUT_SECONDS", "240")
    assert _llm_timeout() == 240.0
    for bad in ("bad", "0", "-5"):
        monkeypatch.setenv("PG_AGENT_LLM_TIMEOUT_SECONDS", bad)
        assert _llm_timeout() == 60.0


def test_llm_prompt_includes_source_context_and_call_chain(monkeypatch):
    payload = _draft_payload()
    payload["finding"] = {
        **payload["finding"],
        "related_locations": [{"role": "sql_sink", "file": "app.py", "line": 7}],
        "summary_trace": ["handler -> db.execute (app.py:7)"],
    }
    payload["source_context"] = {
        "file": "app.py", "line": 7, "start_line": 4, "end_line": 10,
        "code": "   7: db.execute(user_input)",
    }
    answer = json.dumps({"explanation": "结合 app.py:7 的 db.execute(user_input)，阻断危险 SQL 拼接参数。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        result = analyze_policy(payload)
    prompt = captured[0]["json"]["messages"][0]["content"]
    assert "source_context" in prompt
    assert "db.execute(user_input)" in prompt
    assert "summary_trace" in prompt
    assert "sql_sink" in prompt
    assert "app.py:7" in result["analysis"]["explanation"]
    assert result["analysis"]["mode"] == "llm-explanation"


def test_source_context_from_finding_and_invalid_values(monkeypatch):
    payload = _draft_payload()
    payload["finding"] = {**payload["finding"], "source_context": "   7: db.execute(user_input)"}
    answer = json.dumps({"explanation": "使用 finding 内 source_context。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        analyze_policy(payload)
    assert "db.execute(user_input)" in captured[0]["json"]["messages"][0]["content"]

    bad_type = {**_draft_payload(), "source_context": 123}
    with pytest.raises(ValueError, match="source_context"):
        analyze_policy(bad_type)
    bad_code = {**_draft_payload(), "source_context": {"code": 123}}
    with pytest.raises(ValueError, match="source_context.code"):
        analyze_policy(bad_code)
    for key in ("PG_AGENT_LLM_BASE_URL", "PG_AGENT_LLM_MODEL", "PG_AGENT_LLM_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    empty = {**_draft_payload(), "source_context": {"code": "   "}}
    result = analyze_policy(empty)
    assert result["analysis"]["mode"] == "engine"


def test_llm_proposal_rejected_by_validator_falls_back_to_explanation(monkeypatch):
    payload = _confirmed_payload()
    base_policy = analyze_policy(payload)["policy"]
    invalid = _proposal(base_policy, "x")
    invalid["rules"][0]["conditions"] = [{"field": "param:id", "op": "regex", "value": "^never_match$"}]
    answer = json.dumps({"explanation": "仅给出解释", "policy": invalid}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]):
        result = analyze_policy(payload)
    analysis = result["analysis"]
    assert analysis["mode"] == "llm-explanation"
    assert analysis["policy_source"] == "engine-baseline"
    assert analysis["valid_rounds"] == 0
    assert analysis["explanation"] == "仅给出解释"
    assert analysis["fallback_reason"] is None
    assert analysis["round_errors"] == ["invalid-policy"]
    assert _normalize(result["policy"]) == _normalize(base_policy)


def test_llm_proposal_unknown_rule_type_rejected_by_validator(monkeypatch):
    payload = _confirmed_payload()
    base_policy = analyze_policy(payload)["policy"]
    invalid = _proposal(base_policy, "智能体建议：参数净化")
    invalid["rules"][0]["type"] = "xss_param_sanitize"
    answer = json.dumps({"explanation": "仅说明：添加参数净化", "policy": invalid}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        result = analyze_policy(payload)
    analysis = result["analysis"]
    assert analysis["mode"] == "llm-explanation"
    assert analysis["policy_source"] == "engine-baseline"
    assert analysis["valid_rounds"] == 0
    assert analysis["round_errors"] == ["invalid-policy"]
    assert analysis["explanation"] == "仅说明：添加参数净化"
    assert _normalize(result["policy"]) == _normalize(base_policy)
    prompt = captured[0]["json"]["messages"][0]["content"]
    assert "rule.type 仅限内置策略类型" in prompt
    for rule_type in (
        "block_ip", "block_uri", "param_validate", "header_validate",
        "rate_limit", "rasp_hook", "response_filter", "allowlist",
    ):
        assert rule_type in prompt


def test_llm_invalid_json_and_empty_rounds_fall_back(monkeypatch):
    payload = _draft_payload()
    base_policy = analyze_policy(payload)["policy"]
    with _llm_server(monkeypatch, ["not-json-at-all", json.dumps({"policy": {"rules": []}})]) as captured:
        result = analyze_policy({**payload, "rounds": 2})
    analysis = result["analysis"]
    assert len(captured) == 2
    assert analysis["mode"] == "engine-fallback"
    assert analysis["policy_source"] == "engine-baseline"
    assert analysis["fallback_reason"] == "invalid-proposals"
    assert sorted(analysis["round_errors"] or []) == ["invalid-json", "invalid-policy"]
    assert _normalize(result["policy"]) == _normalize(base_policy)


def test_llm_http_error_falls_back(monkeypatch):
    payload = _draft_payload()
    base_policy = analyze_policy(payload)["policy"]
    with _llm_server(monkeypatch, [500]) as captured:
        result = analyze_policy({**payload, "rounds": 2})
    assert len(captured) == 2
    analysis = result["analysis"]
    assert analysis["mode"] == "engine-fallback"
    assert analysis["fallback_reason"] == "llm-error"
    assert analysis["round_errors"] == ["llm-error", "llm-error"]
    assert _normalize(result["policy"]) == _normalize(base_policy)


def test_llm_explanation_only_keeps_baseline_and_rounds_env(monkeypatch):
    payload = _draft_payload()
    base_policy = analyze_policy(payload)["policy"]
    answer = json.dumps({"explanation": "静态候选：建议先隔离 /api/login"}, ensure_ascii=False)
    monkeypatch.setenv("PG_AGENT_ANALYSIS_ROUNDS", "2")
    with _llm_server(monkeypatch, [answer]) as captured:
        result = analyze_policy(payload)
    assert len(captured) == 2
    analysis = result["analysis"]
    assert analysis["mode"] == "llm-explanation"
    assert analysis["rounds"] == 2
    assert analysis["explanation"] == "静态候选：建议先隔离 /api/login"
    assert _normalize(result["policy"]) == _normalize(base_policy)


def test_analysis_mode_engine_skips_llm_and_llm_requires_config(monkeypatch):
    payload = _draft_payload()
    with _llm_server(monkeypatch, []) as captured:
        monkeypatch.setenv("PG_AGENT_ANALYSIS_MODE", "engine")
        result = analyze_policy({**payload, "rounds": 3})
    assert captured == []
    assert result["analysis"]["mode"] == "engine"
    assert result["analysis"]["requested_mode"] == "engine"
    assert result["analysis"]["rounds"] == 1

    monkeypatch.setenv("PG_AGENT_ANALYSIS_MODE", "llm")
    monkeypatch.delenv("PG_AGENT_LLM_BASE_URL", raising=False)
    monkeypatch.delenv("PG_AGENT_LLM_MODEL", raising=False)
    with pytest.raises(ValueError, match="PG_AGENT_LLM_BASE_URL"):
        analyze_policy(payload)

    monkeypatch.setenv("PG_AGENT_ANALYSIS_MODE", "bogus")
    with pytest.raises(ValueError, match="PG_AGENT_ANALYSIS_MODE"):
        analyze_policy(payload)


def test_llm_api_key_header_is_forwarded(monkeypatch):
    payload = _draft_payload()
    answer = json.dumps({"explanation": "ok"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        monkeypatch.setenv("PG_AGENT_LLM_API_KEY", "secret-key")
        analyze_policy(payload)
    assert captured[0]["auth"] == "Bearer secret-key"


def test_analyze_route_bucket():
    assert route_bucket("POST", "/api/v1/analyze/policy") == "generate"
    assert route_bucket("GET", "/api/v1/analyze/policy") == "read"


def _unmapped_payload() -> dict:
    payload = _draft_payload()
    payload["finding"] = {**payload["finding"], "vuln_type": "buffer_overflow", "message": "缓冲区写入未校验长度"}
    return payload


def test_unmapped_finding_uses_generic_draft_baseline_with_llm(monkeypatch):
    payload = _unmapped_payload()
    payload["source_context"] = {
        "file": "X.java", "line": 10, "start_line": 8, "end_line": 12,
        "code": "  10: int n = a + b;",
    }
    answer = json.dumps({"explanation": "该类型无专门映射，基线采用通用路由隔离与 RASP 检测点。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        result = analyze_policy(payload)
    analysis = result["analysis"]
    policy = result["policy"]
    assert analysis["mode"] == "llm-explanation"
    assert analysis["policy_source"] == "engine-baseline"
    assert analysis["generic_baseline"] is True
    assert analysis["explanation"] == "该类型无专门映射，基线采用通用路由隔离与 RASP 检测点。"
    assert [rule["type"] for rule in policy["rules"]] == ["block_uri", "rasp_hook"]
    assert policy["vuln_type"] == "buffer_overflow"
    assert policy["policy_id"] == f"CODE-{'a' * 20}-{'b' * 20}"
    assert policy["target_path"] == "/api/login"
    assert policy["target_method"] == "POST"
    assert all(rule["ttl_hours"] == 48 for rule in policy["rules"])
    assert len(captured) == 1
    prompt = captured[0]["json"]["messages"][0]["content"]
    assert "generic-draft" in prompt
    assert "暂无专门策略映射" in prompt
    assert "通用 draft" in prompt
    assert "X.java" in prompt


def test_unmapped_finding_llm_proposal_and_fallback(monkeypatch):
    payload = _unmapped_payload()
    with _llm_server(monkeypatch, [json.dumps({"explanation": "仅解释"}, ensure_ascii=False)]):
        baseline = analyze_policy(payload)["policy"]
    assert [rule["type"] for rule in baseline["rules"]] == ["block_uri", "rasp_hook"]

    proposal = json.loads(json.dumps(baseline))
    proposal["rules"][0]["note"] = "智能体建议：优先路由隔离并复核缓冲区边界"
    answer = json.dumps({"explanation": "提案说明", "policy": proposal}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]):
        result = analyze_policy(payload)
    analysis = result["analysis"]
    assert analysis["mode"] == "llm"
    assert analysis["policy_source"] == "llm-proposal"
    assert analysis["generic_baseline"] is True
    assert analysis["explanation"] == "提案说明"
    assert result["policy"]["rules"][0]["note"] == "智能体建议：优先路由隔离并复核缓冲区边界"
    assert result["policy"]["rules"][0]["rule_id"] == baseline["rules"][0]["rule_id"]

    with _llm_server(monkeypatch, [500]):
        fallback = analyze_policy(payload)
    assert fallback["analysis"]["mode"] == "engine-fallback"
    assert fallback["analysis"]["generic_baseline"] is True
    assert fallback["analysis"]["fallback_reason"] == "llm-error"
    assert _normalize(fallback["policy"]) == _normalize(baseline)


def test_unmapped_finding_llm_keeps_engine_gates_and_unsupported_contracts(monkeypatch):
    with _llm_server(monkeypatch, ["{}"]) as captured:
        monkeypatch.setenv("PG_AGENT_ANALYSIS_MODE", "engine")
        with pytest.raises(AnalysisFailure) as inactive:
            analyze_policy(_unmapped_payload())
    assert inactive.value.code == "UNSUPPORTED_VULNERABILITY"
    assert captured == []
    monkeypatch.delenv("PG_AGENT_ANALYSIS_MODE", raising=False)

    bad_route = _unmapped_payload()
    bad_route["finding"]["route"] = "api/login"
    with _llm_server(monkeypatch, ["{}"]) as captured:
        with pytest.raises(AnalysisFailure) as route:
            analyze_policy(bad_route)
    assert route.value.code == "INVALID_ROUTE"
    assert captured == []

    confirmed = _confirmed_payload()
    confirmed["finding"]["vuln_type"] = "buffer_overflow"
    with _llm_server(monkeypatch, ["{}"]) as captured:
        with pytest.raises(AnalysisFailure) as unsupported_confirmed:
            analyze_policy(confirmed)
    assert unsupported_confirmed.value.code == "UNSUPPORTED_VULNERABILITY"
    assert captured == []

def test_llm_profile_routes_model_and_api_key(monkeypatch):
    payload = _draft_payload()
    answer = json.dumps({"explanation": "profile ok"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]) as captured:
        base = os.environ["PG_AGENT_LLM_BASE_URL"]
        monkeypatch.setenv("PG_AGENT_LLM_PROFILES", json.dumps({
            "fast": {"base_url": base, "model": "profile-model", "api_key_env": "PROFILE_KEY"},
        }))
        monkeypatch.setenv("PROFILE_KEY", "profile-secret")
        monkeypatch.delenv("PG_AGENT_LLM_BASE_URL", raising=False)
        monkeypatch.delenv("PG_AGENT_LLM_MODEL", raising=False)
        monkeypatch.delenv("PG_AGENT_ANALYSIS_MODE", raising=False)
        result = analyze_policy({**payload, "llm_profile": "fast"})
    assert result["analysis"]["mode"] == "llm-explanation"
    assert result["analysis"]["model"] == "profile-model"
    assert captured[0]["json"]["model"] == "profile-model"
    assert captured[0]["auth"] == "Bearer profile-secret"


def test_llm_profile_validation(monkeypatch):
    payload = _draft_payload()
    monkeypatch.setenv("PG_AGENT_LLM_PROFILES", json.dumps({
        "fast": {"base_url": "http://127.0.0.1:9/v1", "model": "m"},
    }))
    with pytest.raises(ValueError, match="未知的 llm_profile"):
        analyze_policy({**payload, "llm_profile": "missing"})
    with pytest.raises(ValueError, match="llm_profile"):
        analyze_policy({**payload, "llm_profile": 123})
    monkeypatch.setenv("PG_AGENT_LLM_PROFILES", "not-json")
    with pytest.raises(ValueError, match="PG_AGENT_LLM_PROFILES"):
        analyze_policy({**payload, "llm_profile": "fast"})
    monkeypatch.setenv("PG_AGENT_LLM_PROFILES", json.dumps({"bad": {"model": "m"}}))
    with pytest.raises(ValueError, match="base_url"):
        analyze_policy({**payload, "llm_profile": "bad"})


def _thinking(result: dict) -> list[dict[str, Any]]:
    thinking = result["analysis"]["thinking"]
    assert isinstance(thinking, list) and thinking
    return thinking


def test_thinking_trace_engine_mode_records_harness_steps(monkeypatch):
    result = analyze_policy(_draft_payload())
    thinking = _thinking(result)
    assert [step["stage"] for step in thinking] == ["input", "facts", "baseline", "decide"]
    assert all(step["actor"] == "harness" for step in thinking)
    assert thinking[0]["title"] == "接收分析请求"
    assert "代码发现 app.py:7" in thinking[0]["detail"]
    assert "finding_id=" + "b" * 20 in thinking[0]["detail"]
    assert thinking[0]["status"] == "info"
    assert "未提供源码上下文" in thinking[1]["detail"]
    assert thinking[2]["title"] == "生成规则引擎基线"
    assert "policy_id=" in thinking[2]["detail"]
    assert thinking[3]["title"] == "采用规则引擎基线"
    assert thinking[3]["status"] == "info"
    assert "未检测到可用 LLM 配置" in thinking[3]["detail"]

    monkeypatch.setenv("PG_AGENT_ANALYSIS_MODE", "engine")
    pointing = _thinking(analyze_policy(_draft_payload()))
    assert "分析模式为 engine，未启用 LLM" in pointing[-1]["detail"]


def test_thinking_trace_vulnerability_kind_and_source_context(monkeypatch):
    by_vuln = _thinking(analyze_policy({"kind": "vulnerability", "vuln": _vuln()}))
    assert [step["stage"] for step in by_vuln] == ["input", "facts", "baseline", "decide"]
    assert "VULN-2026-0001" in by_vuln[0]["detail"]
    assert "CWE" in by_vuln[1]["detail"]
    assert by_vuln[2]["detail"].startswith("规则引擎按漏洞类型映射生成基线策略")

    payload = _draft_payload()
    payload["source_context"] = {
        "file": "app.py", "line": 7, "start_line": 4, "end_line": 10,
        "code": "   7: db.execute(user_input)",
    }
    facts = _thinking(analyze_policy(payload))[1]
    assert facts["stage"] == "facts"
    assert "源码上下文：app.py 行 4-10" in facts["detail"]
    assert "定位第 7 行" in facts["detail"]


def test_thinking_trace_llm_rounds_validate_and_decide(monkeypatch):
    payload = _confirmed_payload()
    base_policy = analyze_policy(payload)["policy"]
    proposal = _proposal(base_policy, "智能体复核：多轮思考")
    answer = json.dumps({"explanation": "提案说明：保持基线条件并补充复核备注。", "policy": proposal}, ensure_ascii=False)
    reply = {"content": answer, "reasoning_content": "先比对基线规则与参数条件，再决定是否收窄。"}
    with _llm_server(monkeypatch, [reply]) as captured:
        result = analyze_policy({**payload, "rounds": 2})
    assert len(captured) == 2
    thinking = _thinking(result)
    assert [step["stage"] for step in thinking] == [
        "input", "facts", "baseline", "prompt", "round", "validate", "round", "validate", "decide",
    ]
    assert [step["actor"] for step in thinking] == [
        "harness", "harness", "harness", "harness", "agent", "harness", "agent", "harness", "harness",
    ]
    prompt_step = thinking[3]
    assert prompt_step["title"] == "构造智能体提示词"
    assert prompt_step["status"] == "info"
    assert "rule.type 白名单" in prompt_step["detail"]
    assert prompt_step["output"] and "基线策略" in prompt_step["output"]
    for round_no, agent_index, gate_index in ((1, 4, 5), (2, 6, 7)):
        agent_step = thinking[agent_index]
        assert agent_step["title"] == f"第 {round_no} 轮 · 模型 test-model"
        assert agent_step["round"] == round_no
        assert agent_step["model"] == "test-model"
        assert isinstance(agent_step["duration_ms"], int) and agent_step["duration_ms"] >= 0
        assert agent_step["status"] == "ok"
        assert "有效提案" in agent_step["detail"]
        assert agent_step["output"].startswith(answer[:40])
        assert len(agent_step["output"]) <= 400
        assert agent_step["reasoning"] == reply["reasoning_content"]
        gate = thinking[gate_index]
        assert gate["title"] == f"第 {round_no} 轮 · 校验门"
        assert gate["actor"] == "harness" and gate["round"] == round_no
        assert gate["status"] == "ok"
        assert "采纳本轮提案" in gate["detail"]
    decide = thinking[-1]
    assert decide["title"] == "多轮多数决策"
    assert decide["status"] == "ok"
    assert "2 轮中 2 轮通过校验，2 轮提案一致" in decide["detail"]
    assert "达到严格过半" in decide["detail"]
    assert "LLM 多轮多数" in decide["detail"]


def test_thinking_trace_explanation_only_round(monkeypatch):
    payload = _draft_payload()
    answer = json.dumps({"explanation": "静态候选：建议先隔离 /api/login"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]):
        result = analyze_policy(payload)
    assert result["analysis"]["mode"] == "llm-explanation"
    thinking = _thinking(result)
    agent_step, gate = thinking[4], thinking[5]
    assert agent_step["status"] == "ok"
    assert "仅返回策略解释" in agent_step["detail"]
    assert gate["status"] == "info"
    assert "仅提取解释文本" in gate["detail"]
    assert thinking[-1]["title"] == "沿用基线并采纳解释"
    assert thinking[-1]["status"] == "info"


def test_thinking_trace_failed_rounds_and_fallback_decide(monkeypatch):
    payload = _draft_payload()
    with _llm_server(monkeypatch, ["not-json-at-all", 500]) as captured:
        result = analyze_policy({**payload, "rounds": 2})
    assert len(captured) == 2
    analysis = result["analysis"]
    assert analysis["mode"] == "engine-fallback"
    assert analysis["fallback_reason"] == "invalid-proposals"
    assert sorted(analysis["round_errors"] or []) == ["invalid-json", "llm-error"]
    thinking = _thinking(result)
    assert [step["stage"] for step in thinking] == [
        "input", "facts", "baseline", "prompt", "round", "validate", "round", "validate", "decide",
    ]
    # 各轮并发请求，响应与轮次号的对应不固定：按 error 归类校验两条失败轨迹。
    agents = {step["error"]: step for step in (thinking[4], thinking[6])}
    gates = {step["error"]: step for step in (thinking[5], thinking[7])}
    invalid_agent = agents["invalid-json"]
    assert invalid_agent["status"] == "warn"
    assert "不是有效 JSON" in invalid_agent["detail"]
    assert invalid_agent["output"] == "not-json-at-all"
    assert gates["invalid-json"]["status"] == "warn"
    assert gates["invalid-json"]["round"] == invalid_agent["round"]
    assert "本轮作废：模型输出无法解析为 JSON 对象" in gates["invalid-json"]["detail"]
    error_agent = agents["llm-error"]
    assert error_agent["status"] == "error"
    assert "output" not in error_agent and "reasoning" not in error_agent
    assert gates["llm-error"]["status"] == "error"
    assert gates["llm-error"]["round"] == error_agent["round"]
    assert "本轮作废：模型调用失败，未获得响应" in gates["llm-error"]["detail"]
    assert {invalid_agent["round"], error_agent["round"]} == {1, 2}
    decide = thinking[-1]
    assert decide["title"] == "回退规则引擎基线"
    assert decide["status"] == "warn"
    assert "invalid-proposals" in decide["detail"]


def test_thinking_trace_generic_draft_baseline_warns(monkeypatch):
    payload = _unmapped_payload()
    answer = json.dumps({"explanation": "通用 draft 基线仅做路由隔离。"}, ensure_ascii=False)
    with _llm_server(monkeypatch, [answer]):
        result = analyze_policy(payload)
    baseline_step = _thinking(result)[2]
    assert baseline_step["title"] == "生成通用 draft 隔离基线"
    assert baseline_step["status"] == "warn"
    assert "并非类型专用防护" in baseline_step["detail"]
    assert "block_uri" in baseline_step["detail"] and "rasp_hook" in baseline_step["detail"]
