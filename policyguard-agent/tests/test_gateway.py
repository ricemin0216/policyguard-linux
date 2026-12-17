import time

import httpx
import pytest

from policyguard_agent.gateway import GatewayConfig, start_gateway, stop_gateway
from policyguard_agent.stub import start_stub, stop_stub


def test_token_and_ip_rules():
    gate = GatewayConfig("http://127.0.0.1:27080", "t" * 32, allow=["127.0.0.1/32", "10.0.0.0/8"])
    assert gate.authorized("Bearer " + "t" * 32) is True
    assert gate.authorized("Bearer wrong") is False
    assert gate.authorized(None) is False
    assert gate.client_allowed("127.0.0.1") is True
    assert gate.client_allowed("10.1.2.3") is True
    assert gate.client_allowed("8.8.8.8") is False


def test_gateway_enforces_token_and_audits(tmp_path):
    stub, upstream, _ = start_stub()
    audit = tmp_path / "audit.jsonl"
    gateway, base, _ = start_gateway(upstream, "s" * 32, audit_path=audit)
    try:
        assert httpx.get(f"{base}/api/v1/task/__probe__/status", timeout=5).status_code == 401
        response = httpx.get(
            f"{base}/api/v1/task/__probe__/status",
            headers={"Authorization": "Bearer " + "s" * 32},
            timeout=5,
        )
        assert response.status_code == 404
        deadline = time.time() + 3
        lines = []
        while time.time() < deadline:
            lines = [line for line in audit.read_text(encoding="utf-8").splitlines() if line]
            if any('"status":401' in line for line in lines) and any('"status":404' in line for line in lines):
                break
            time.sleep(0.05)
        assert any('"status":401' in line for line in lines)
        assert any('"status":404' in line for line in lines)
    finally:
        stop_gateway(gateway)
        stop_stub(stub)
