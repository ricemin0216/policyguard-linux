"""pg-agent verify-llm: live OpenAI-compatible endpoint verification and exit codes."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest

from policyguard_agent import verify_llm as verify_module
from policyguard_agent.cli import main
from policyguard_agent.verify_llm import render_verify_text, verify_llm
from policyguard_engine.core.registry import STRATEGY_TYPES


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for key in (
        "PG_AGENT_ENV_FILE",
        "PG_AGENT_LLM_BASE_URL",
        "PG_AGENT_LLM_MODEL",
        "PG_AGENT_LLM_API_KEY",
        "PG_AGENT_ANALYSIS_MODE",
        "PG_AGENT_ANALYSIS_ROUNDS",
        "PG_AGENT_LLM_TIMEOUT_SECONDS",
    ):
        monkeypatch.delenv(key, raising=False)
    env_file = tmp_path / "empty.env"
    env_file.write_text("", encoding="utf-8")
    env_file.chmod(0o600)
    monkeypatch.setenv("PG_AGENT_ENV_FILE", str(env_file))


@contextmanager
def _fake_llm(monkeypatch, mode: str = "valid") -> Iterator[list[dict[str, Any]]]:
    captured: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            captured.append({"auth": self.headers.get("Authorization"), "json": body})
            if mode == "http_500":
                self.send_response(500)
                self.end_headers()
                return
            prompt = body["messages"][0]["content"]
            baseline = json.loads(prompt.split("规则引擎基线策略：\n", 1)[1])
            proposal = json.loads(json.dumps(baseline))
            if mode == "unknown_type":
                proposal["rules"][0]["type"] = "xss_param_sanitize"
            else:
                proposal["rules"][0]["note"] = "verify-llm fake proposal"
            content = json.dumps(
                {"explanation": "verify-llm 说明：引用源码上下文。", "policy": proposal},
                ensure_ascii=False,
            )
            payload = json.dumps(
                {"choices": [{"message": {"content": content}}]}, ensure_ascii=False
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
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "verify-model")
    monkeypatch.setenv("PG_AGENT_ANALYSIS_MODE", "auto")
    try:
        yield captured
    finally:
        server.shutdown()
        server.server_close()


def test_verify_llm_uses_openai_compatible_endpoint_and_checks_rules(monkeypatch):
    with _fake_llm(monkeypatch, "valid") as captured:
        monkeypatch.setenv("PG_AGENT_LLM_API_KEY", "verify-secret")
        report = verify_llm(rounds=1)
    assert report["ok"] is True
    assert report["summary"] == {"total": 2, "passed": 2, "failed": 0}
    assert report["model"] == "verify-model"
    assert report["rounds_requested"] == 1
    cases = report["cases"]
    assert [case["id"] for case in cases] == ["supported_xss", "unmapped_integer_overflow"]
    supported, unmapped = cases
    assert supported["ok"] is True
    assert supported["mode"] == "llm"
    assert supported["valid_rounds"] == 1
    assert supported["type_whitelist_ok"] is True
    assert supported["rule_types"]
    assert all(rule_type in STRATEGY_TYPES for rule_type in supported["rule_types"])
    assert unmapped["ok"] is True
    assert unmapped["generic_baseline"] is True
    assert all(rule_type in STRATEGY_TYPES for rule_type in unmapped["rule_types"])
    assert "verify-secret" not in json.dumps(report)
    assert len(captured) == 2
    assert captured[0]["auth"] == "Bearer verify-secret"
    prompt = captured[0]["json"]["messages"][0]["content"]
    assert "rule.type 仅限内置策略类型" in prompt
    for rule_type in STRATEGY_TYPES:
        assert rule_type in prompt
    text = render_verify_text(report)
    assert "LLM 验证：2/2 通过" in text
    assert "verify-model" in text
    assert "supported_xss" in text


def test_verify_llm_unknown_rule_type_is_rejected_by_validator_gate(monkeypatch):
    with _fake_llm(monkeypatch, "unknown_type") as captured:
        report = verify_llm(rounds=1)
    assert len(captured) == 2
    assert report["ok"] is True
    for case in report["cases"]:
        assert case["mode"] == "llm-explanation"
        assert case["policy_source"] == "engine-baseline"
        assert case["valid_rounds"] == 0
        assert case["round_errors"] == ["invalid-policy"]
        assert case["type_whitelist_ok"] is True
        assert all(rule_type in STRATEGY_TYPES for rule_type in case["rule_types"])
    assert report["cases"][1]["generic_baseline"] is True


def test_verify_llm_reports_llm_fallback_as_failure(monkeypatch):
    with _fake_llm(monkeypatch, "http_500"):
        report = verify_llm(rounds=1, cases="unmapped_integer_overflow")
    assert report["ok"] is False
    assert report["summary"] == {"total": 1, "passed": 0, "failed": 1}
    case = report["cases"][0]
    assert case["mode"] == "engine-fallback"
    assert case["ok"] is False
    assert "llm-fallback" in case["issues"]
    text = render_verify_text(report)
    assert "LLM 验证：0/1 通过" in text
    assert "[失败]" in text
    assert "LLM 调用失败并回退引擎基线" in text


def test_verify_llm_rejects_unknown_rule_type_in_returned_policy(monkeypatch):
    monkeypatch.setenv("PG_AGENT_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "m")
    fake = {
        "policy": {
            "rules": [
                {"rule_id": "r1", "type": "xss_param_sanitize"},
                {"rule_id": "r2", "type": "rasp_hook"},
            ]
        },
        "analysis": {
            "mode": "llm",
            "policy_source": "llm-proposal",
            "rounds": 1,
            "valid_rounds": 1,
            "agreement": 1,
            "stable": True,
            "explanation": "x",
            "round_errors": None,
        },
    }
    monkeypatch.setattr(verify_module, "analyze_policy", lambda payload: fake)
    report = verify_llm(rounds=1, cases="supported_xss")
    assert report["ok"] is False
    case = report["cases"][0]
    assert case["ok"] is False
    assert case["unknown_rule_types"] == ["xss_param_sanitize"]
    assert "unknown-rule-type" in case["issues"]


def test_verify_llm_validation_errors(monkeypatch):
    with pytest.raises(ValueError, match="未配置 LLM"):
        verify_llm()
    monkeypatch.setenv("PG_AGENT_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "m")
    with pytest.raises(ValueError, match="rounds"):
        verify_llm(rounds=0)
    with pytest.raises(ValueError, match="未找到用例"):
        verify_llm(cases="nope")
    monkeypatch.setenv("PG_AGENT_ANALYSIS_MODE", "engine")
    with pytest.raises(ValueError, match="ANALYSIS_MODE"):
        verify_llm()


def test_cli_verify_llm_text_json_out_and_exit_codes(monkeypatch, tmp_path, capsys):
    out_path = tmp_path / "verify.json"
    with _fake_llm(monkeypatch, "valid"):
        code = main(["verify-llm", "--rounds", "1", "--json", "--out", str(out_path)])
    captured = capsys.readouterr()
    assert code == 0
    data = json.loads(captured.out)
    assert data["ok"] is True
    assert data["model"] == "verify-model"
    saved = json.loads(out_path.read_text(encoding="utf-8"))
    assert saved["summary"] == {"total": 2, "passed": 2, "failed": 0}

    with _fake_llm(monkeypatch, "http_500"):
        code = main(["verify-llm", "--rounds", "1", "--case", "supported_xss"])
    captured = capsys.readouterr()
    assert code == 1
    assert "LLM 验证：0/1 通过" in captured.out
    assert "[失败]" in captured.out

    monkeypatch.setenv("PG_AGENT_LLM_BASE_URL", "http://127.0.0.1:9/v1")
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "m")
    code = main(["verify-llm", "--rounds", "0"])
    captured = capsys.readouterr()
    assert code == 1
    assert "rounds" in captured.err
