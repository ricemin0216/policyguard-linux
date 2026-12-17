"""Fault-injection soak harness: proxy behavior and outcome classification."""

from __future__ import annotations

import importlib.util
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from policyguard_agent.models import Defect, TaskOutcome

ROOT = Path(__file__).resolve().parents[1]


def load_soak_module():
    spec = importlib.util.spec_from_file_location("soak_agent", ROOT / "scripts" / "soak_agent.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _UpstreamHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    seen: list[dict] = []

    def log_message(self, fmt, *args):
        pass

    def _reply(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length else b""
        type(self).seen.append({
            "method": self.command,
            "path": self.path,
            "body": body.decode("utf-8", "replace"),
        })
        payload = json.dumps({"status": "SUCCESS", "path": self.path}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _reply
    do_POST = _reply


@pytest.fixture
def fault_proxy():
    soak = load_soak_module()
    _UpstreamHandler.seen = []
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), _UpstreamHandler)
    upstream.daemon_threads = True
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{upstream.server_address[1]}"
    proxy = soak.FaultProxy(target, verify_tls=True, fail_every=2, reset_every=3).start()
    try:
        yield soak, proxy
    finally:
        proxy.stop()
        upstream.shutdown()
        upstream.server_close()


def _outcome(defect_id: str, status: str, error_kind: str = "", package_dir: str | None = None):
    defect = Defect.from_mapping({
        "defectId": defect_id,
        "filePath": "app.py",
        "lineNum": 11,
        "ruleName": "sql_injection",
        "cweId": "CWE-89",
    })
    return TaskOutcome(defect=defect, status=status, error_kind=error_kind, package_dir=package_dir)


def test_make_defects_injects_unsupported_only_when_flagged():
    soak = load_soak_module()
    plain = soak.make_defects(1, 4, False)
    assert [d.defect_id for d in plain] == [f"SOAK-001-{i:03d}" for i in range(4)]
    injected = soak.make_defects(7, 4, True)
    assert len(injected) == 5
    assert injected[-1].defect_id == "FAULT-UNSUP-007"
    assert injected[-1].cwe_id == "CWE-9998"


def test_fault_proxy_injects_503_and_reset_and_skips_probe(fault_proxy):
    soak, proxy = fault_proxy
    with httpx.Client(base_url=proxy.base_url, timeout=5.0) as client:
        first = client.get("/api/v1/task/T1/status")
        assert first.status_code == 200
        assert first.json()["path"] == "/api/v1/task/T1/status"

        second = client.get("/api/v1/task/T2/status")
        assert second.status_code == 503

        with pytest.raises(httpx.HTTPError):
            client.get("/api/v1/task/T3/status")

        probe = client.get("/api/v1/task/__pg_agent_probe__/status")
        assert probe.status_code == 200

        created = client.post("/api/v1/task/T4/create", json={"defectId": "D1"})
        assert created.status_code == 200

    stats = proxy.snapshot()
    assert stats["status_requests"] == 3
    assert stats["injected_503"] == 1
    assert stats["injected_reset"] == 1
    assert stats["upstream_errors"] == 0

    paths = [item["path"] for item in _UpstreamHandler.seen]
    assert "/api/v1/task/T1/status" in paths
    assert "/api/v1/task/T2/status" not in paths
    assert "/api/v1/task/__pg_agent_probe__/status" in paths
    create = [item for item in _UpstreamHandler.seen if item["path"].endswith("/create")]
    assert create and json.loads(create[0]["body"])["defectId"] == "D1"


def test_classify_outcomes_separates_expected_from_unexpected(tmp_path):
    soak = load_soak_module()
    p1, p2 = tmp_path / "p1", tmp_path / "p2"
    p1.mkdir()
    p2.mkdir()
    outcomes = [
        _outcome("FAULT-UNSUP-001", "FAILED", "permanent"),
        _outcome("FAULT-UNSUP-002", "SUCCESS", "", str(p2)),
        _outcome("SOAK-001-000", "TEMPLATE", "", str(p1)),
        _outcome("SOAK-001-001", "ERROR", "unexpected"),
    ]
    result = soak.classify_outcomes(outcomes)
    assert [o.defect.defect_id for o in result["expected"]] == ["FAULT-UNSUP-001"]
    assert [o.defect.defect_id for o in result["mismatches"]] == ["FAULT-UNSUP-002"]
    assert [o.defect.defect_id for o in result["unexpected"]] == ["SOAK-001-001"]
    assert result["packages"] == 2
