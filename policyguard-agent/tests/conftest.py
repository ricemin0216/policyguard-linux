import pytest

from policyguard_agent.config import AgentConfig
from policyguard_agent.demo import build_demo_assets
from policyguard_agent.stub import start_stub, stop_stub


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
        workers=3,
        poll_initial=0.05,
        poll_max=0.2,
        task_timeout=3.0,
        retries=2,
        approval="strict",
        output_dir=tmp_path / "runs",
    )
