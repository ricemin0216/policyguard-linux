import pytest

from policyguard_agent.config import AgentConfig
from policyguard_agent.demo import build_demo_assets
from policyguard_agent.stub import start_stub, stop_stub


@pytest.fixture(autouse=True)
def _isolate_agent_env(monkeypatch):
    """Keep tests offline: never inherit the user's env file or LLM settings."""
    for key in (
        "PG_AGENT_LLM_BASE_URL",
        "PG_AGENT_LLM_MODEL",
        "PG_AGENT_LLM_API_KEY",
        "PG_AGENT_LLM_PROFILES",
        "PG_AGENT_ANALYSIS_MODE",
        "PG_AGENT_ANALYSIS_ROUNDS",
        "PG_AGENT_ENGINE",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PG_AGENT_ENV_FILE", "")
    monkeypatch.setenv("PG_AGENT_CONFIG_FILE", "")
    monkeypatch.delenv("POLICY_GUARD_CONFIG_FILE", raising=False)


@pytest.fixture
def stub():
    server, base_url, _thread = start_stub()
    try:
        yield base_url
    finally:
        stop_stub(server)


@pytest.fixture
def assets(tmp_path):
    return build_demo_assets(tmp_path / "assets")


@pytest.fixture
def config(stub, tmp_path):
    return AgentConfig(
        base_url=stub,
        engine="remote",
        workers=3,
        poll_initial=0.05,
        poll_max=0.2,
        task_timeout=3.0,
        retries=2,
        approval="strict",
        output_dir=tmp_path / "runs",
    )
