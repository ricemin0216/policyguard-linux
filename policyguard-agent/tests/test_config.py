"""Agent configuration environment overrides and validation."""

from __future__ import annotations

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
    assert config.workers == 16
    assert config.verify_tls is False
    assert config.approval == "report"
    assert config.output_dir == tmp_path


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
