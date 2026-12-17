"""Client retry/transport behavior against a tiny local HTTP server."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from policyguard_agent.client import PolicyGuardClient
from policyguard_agent.config import AgentConfig
from policyguard_agent.errors import PolicyGuardError


class Handler(BaseHTTPRequestHandler):
    counts = {"T1": 0, "BAD": 0}

    def do_GET(self):
        task = "BAD" if "/BAD/" in self.path else "T1"
        Handler.counts[task] += 1
        if task == "BAD":
            body = {"message": "bad request"}
            code = 400
        elif Handler.counts[task] == 1:
            body = {"message": "temporary"}
            code = 500
        else:
            body = {"status": "SUCCESS", "data": {"ok": True}}
            code = 200
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        return


def test_task_status_retries_500(monkeypatch):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr("time.sleep", lambda _x: None)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with PolicyGuardClient(AgentConfig(base_url=base, timeout=5)) as client:
            result = client.task_status("T1")
        assert result["status"] == "SUCCESS"
        assert Handler.counts["T1"] == 2
    finally:
        server.shutdown()
        server.server_close()


def test_task_status_does_not_retry_4xx():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with PolicyGuardClient(AgentConfig(base_url=base, timeout=5)) as client:
            try:
                client.task_status("BAD")
                raise AssertionError("expected PolicyGuardError")
            except PolicyGuardError as exc:
                assert exc.status == 400
        assert Handler.counts["BAD"] == 1
    finally:
        server.shutdown()
        server.server_close()
