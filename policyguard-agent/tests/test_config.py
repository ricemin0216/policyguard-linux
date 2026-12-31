"""Agent configuration environment overrides and validation."""

from __future__ import annotations

import json

import pytest

from policyguard_agent.config import AgentConfig


def test_env_overrides_and_clamps(monkeypatch, tmp_path):
    monkeypatch.setenv("PG_AGENT_BASE_URL", "https://example.test")
    monkeypatch.setenv("PG_AGENT_TOKEN", "t" * 32)
    monkeypatch.setenv("PG_AGENT_WORKERS", "99")
    monkeypatch.setenv("PG_AGENT_VERIFY_TLS", "false")
    monkeypatch.setenv("PG_AGENT_APPROVAL", "report")
    monkeypatch.setenv("PG_AGENT_OUTPUT_DIR", str(tmp_path))
    config = AgentConfig.from_env()
    assert config.base_url == "https://example.test"
    assert config.api_base == "https://example.test/api/v1"
    assert config.token == "t" * 32
    assert config.workers == 32
    assert config.verify_tls is False
    assert config.approval == "report"
    assert config.output_dir == tmp_path


def test_runtime_config_file_controls_workers_16_and_32(monkeypatch, tmp_path):
    runtime = tmp_path / "runtime.json"
    monkeypatch.setenv("PG_AGENT_CONFIG_FILE", str(runtime))
    monkeypatch.setenv("PG_AGENT_WORKERS", "8")
    runtime.write_text(json.dumps({"agent_workers": 16, "task_workers": 32}), encoding="utf-8")
    assert AgentConfig.from_env().workers == 16
    runtime.write_text(json.dumps({"agent_workers": 32}), encoding="utf-8")
    assert AgentConfig.from_env().workers == 32  # 配置文件优先于 PG_AGENT_WORKERS
    assert AgentConfig.from_env(workers=16).workers == 16  # 命令行显式覆盖优先


def test_runtime_config_file_rejects_invalid_values(monkeypatch, tmp_path):
    runtime = tmp_path / "runtime.json"
    monkeypatch.setenv("PG_AGENT_CONFIG_FILE", str(runtime))
    for payload in ({"agent_workers": 33}, {"agent_workers": 0}, {"agent_workers": "16"},
                    {"agent_workers": True}, [32]):
        runtime.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError):
            AgentConfig.from_env()
    runtime.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON"):
        AgentConfig.from_env()


def test_runtime_config_disabled_by_env_value(monkeypatch, tmp_path):
    runtime = tmp_path / "runtime.json"
    runtime.write_text(json.dumps({"agent_workers": 32}), encoding="utf-8")
    monkeypatch.setenv("PG_AGENT_WORKERS", "16")
    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", str(runtime))
    assert AgentConfig.from_env().workers == 32  # PG_AGENT_CONFIG_FILE="" 禁用后回落，此处验证共享变量生效
    monkeypatch.delenv("PG_AGENT_CONFIG_FILE")
    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", "")
    assert AgentConfig.from_env().workers == 16


def test_invalid_approval_rejected():
    with pytest.raises(ValueError):
        AgentConfig(approval="everything")


def test_engine_defaults_to_local(monkeypatch):
    monkeypatch.delenv("PG_AGENT_ENGINE", raising=False)
    assert AgentConfig().engine == "local"
    assert AgentConfig.from_env().engine == "local"


def test_engine_env_override(monkeypatch):
    monkeypatch.setenv("PG_AGENT_ENGINE", "remote")
    assert AgentConfig.from_env().engine == "remote"
