"""DSH scheduling layer tests: store, router, scheduler, HTTP API and MCP proxy."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from policyguard_agent.dsh import (
    DshScheduler,
    DshTaskStore,
    DshWorker,
    DshWorkerRouter,
)
from policyguard_agent.dsh_api import DshApiServer, allowed_tool_names


class WorkerState:
    def __init__(self, *, health: dict | None = None, delay: float = 0.0,
                 tool_handler: Callable[[str, dict, dict], tuple[int, object]] | None = None,
                 analyze_handler: Callable[[dict, dict], tuple[int, object]] | None = None) -> None:
        self.health = health or {
            "status": "ok", "engine": "local", "engineVersion": "0.5.7",
            "scanScheduler": {"active": 0, "waiting": 0},
        }
        self.delay = delay
        self.tool_handler = tool_handler
        self.analyze_handler = analyze_handler
        self.calls: list[dict] = []
        self.analyze_calls: list[dict] = []
        self.active = 0
        self.max_active = 0
        self.lock = threading.Lock()


@contextmanager
def _worker(state: WorkerState) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: object) -> None:
            pass

        def _send(self, status: int, body: object) -> None:
            data = json.dumps(body, ensure_ascii=False).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self) -> None:
            if self.path == "/healthz":
                self._send(200, state.health)
            else:
                self._send(404, {"message": "not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            body = json.loads(raw.decode("utf-8"))
            headers = {key.lower(): value for key, value in self.headers.items()}
            if self.path.startswith("/api/v1/tools/"):
                name = self.path[len("/api/v1/tools/"):]
                with state.lock:
                    state.calls.append({"tool": name, "arguments": body, "headers": headers})
                    state.active += 1
                    state.max_active = max(state.max_active, state.active)
                try:
                    if state.delay:
                        time.sleep(state.delay)
                    if state.tool_handler is not None:
                        status, payload = state.tool_handler(name, body, headers)
                    else:
                        status, payload = 200, {"ok": True, "tool": name, "data": {"echo": body}}
                finally:
                    with state.lock:
                        state.active -= 1
                self._send(status, payload)
                return
            if self.path == "/api/v1/analyze/policy":
                with state.lock:
                    state.analyze_calls.append({"payload": body, "headers": headers})
                status, payload = (state.analyze_handler(body, headers) if state.analyze_handler
                                   else (200, {"policy": {"policy_id": "P"}, "analysis": {"mode": "engine"}}))
                self._send(status, payload)
                return
            self._send(404, {"message": "not found"})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def test_router_prefers_least_loaded_healthy_worker():
    busy_health = {"status": "ok", "engine": "local",
                   "scanScheduler": {"active": 3, "waiting": 1}}
    idle_health = {"status": "ok", "engine": "local",
                   "scanScheduler": {"active": 0, "waiting": 0}}
    with _worker(WorkerState(health=idle_health)) as idle, _worker(WorkerState(health=busy_health)) as busy:
        router = DshWorkerRouter([DshWorker(busy), DshWorker(idle)], health_interval_seconds=0)
        for _ in range(4):
            picked = router.pick()
            assert picked is not None and picked.url == idle
        snapshot = router.workers_snapshot()
        assert len(snapshot) == 2 and all(item["healthy"] for item in snapshot)
        assert {item["url"] for item in snapshot} == {idle, busy}


def test_scheduler_retries_transient_worker_and_deduplicates_idempotent(tmp_path):
    fail_state = WorkerState(
        health={"status": "ok", "scanScheduler": {"active": 0, "waiting": 0}},
        tool_handler=lambda name, args, headers: (503, {"message": "busy"}),
    )
    ok_state = WorkerState(
        health={"status": "ok", "scanScheduler": {"active": 5, "waiting": 0}},
        tool_handler=lambda name, args, headers: (200, {"ok": True, "tool": name, "data": {"worker": "w2"}}),
    )
    with _worker(fail_state) as url1, _worker(ok_state) as url2:
        store = DshTaskStore(tmp_path / "dsh.sqlite3")
        router = DshWorkerRouter([DshWorker(url1), DshWorker(url2)], health_interval_seconds=0)
        scheduler = DshScheduler(store, router, max_tasks=2, task_timeout_seconds=5, retries=1,
                                 allowed_tools={"pg_scan_source"})
        try:
            task = scheduler.submit("pg_scan_source", {"source_path": "/tmp/a.zip"}, idempotency_key="same-key")
            done = scheduler.wait(task["taskId"], 5)
            assert done is not None
            assert done["status"] == "SUCCESS"
            assert done["result"] == {"ok": True, "tool": "pg_scan_source", "data": {"worker": "w2"}}
            assert done["attempts"] == 2
            assert len(fail_state.calls) == 1 and len(ok_state.calls) == 1
            assert done["worker"] == url2

            again = scheduler.submit("pg_scan_source", {"source_path": "/tmp/a.zip"}, idempotency_key="same-key")
            assert again["taskId"] == task["taskId"]
            assert scheduler.wait(again["taskId"], 5)["status"] == "SUCCESS"
            assert len(fail_state.calls) == 1 and len(ok_state.calls) == 1
        finally:
            scheduler.close()


def test_scheduler_does_not_retry_terminal_tool_error(tmp_path):
    state = WorkerState(tool_handler=lambda name, args, headers: (
        200, {"ok": False, "tool": name, "error": {"type": "InvalidArguments", "message": "bad args"}}))
    with _worker(state) as url:
        store = DshTaskStore(tmp_path / "dsh.sqlite3")
        scheduler = DshScheduler(store, DshWorkerRouter([DshWorker(url)], health_interval_seconds=0),
                                 max_tasks=1, task_timeout_seconds=5, retries=2)
        try:
            task = scheduler.submit("pg_scan_source", {"source_path": "x"})
            done = scheduler.wait(task["taskId"], 5)
            assert done is not None and done["status"] == "FAILED"
            assert done["attempts"] == 1
            assert done["error"]["message"] == "bad args"
            assert done["error"]["code"] == "InvalidArguments"
            assert len(state.calls) == 1
        finally:
            scheduler.close()


def test_scheduler_timeout_and_cancel_keep_terminal_state(tmp_path):
    state = WorkerState(delay=0.5)
    with _worker(state) as url:
        store = DshTaskStore(tmp_path / "dsh.sqlite3")
        scheduler = DshScheduler(store, DshWorkerRouter([DshWorker(url)], health_interval_seconds=0),
                                 max_tasks=2, task_timeout_seconds=5, retries=0)
        try:
            timed = scheduler.submit("pg_scan_source", {"source_path": "slow"}, timeout_seconds=0.15)
            done = scheduler.wait(timed["taskId"], 5)
            assert done is not None and done["status"] == "FAILED"
            assert done["error"]["code"] == "DSH_WORKER_UNAVAILABLE"

            state.delay = 0.7
            running = scheduler.submit("pg_scan_source", {"source_path": "cancel-me"}, timeout_seconds=3)
            deadline = time.time() + 2
            while time.time() < deadline and store.get(running["taskId"])["status"] != "RUNNING":
                time.sleep(0.02)
            assert store.get(running["taskId"])["status"] == "RUNNING"
            cancelled = scheduler.cancel(running["taskId"])
            assert cancelled is not None and cancelled["status"] == "CANCELED"
            time.sleep(0.85)
            assert store.get(running["taskId"])["status"] == "CANCELED"
        finally:
            scheduler.close()


def test_scheduler_limits_parallel_tasks(tmp_path):
    state = WorkerState(delay=0.25)
    with _worker(state) as url:
        store = DshTaskStore(tmp_path / "dsh.sqlite3")
        scheduler = DshScheduler(store, DshWorkerRouter([DshWorker(url)], health_interval_seconds=0),
                                 max_tasks=2, task_timeout_seconds=5, retries=0)
        try:
            tasks = [scheduler.submit("pg_scan_source", {"index": index}) for index in range(4)]
            results = [scheduler.wait(task["taskId"], 5) for task in tasks]
            assert all(item is not None and item["status"] == "SUCCESS" for item in results)
            assert state.max_active <= 2
            assert len(state.calls) == 4
        finally:
            scheduler.close()


def test_store_recover_marks_running_tasks_failed(tmp_path):
    db = tmp_path / "recover.sqlite3"
    store = DshTaskStore(db)
    task, created = store.create("pg_scan_source", {}, priority=0, timeout_seconds=5,
                                 request_id="req", idempotency_key=None)
    assert created and store.mark_running(task["taskId"], "http://worker")
    reopened = DshTaskStore(db)
    assert reopened.recover() == 1
    row = reopened.get(task["taskId"])
    assert row is not None and row["status"] == "FAILED"
    assert row["error"]["code"] == "DSH_RESTARTED"
    reopened.close()
    store.close()


def test_dsh_http_api_and_mcp_proxy(tmp_path):
    def tool_handler(name: str, args: dict, headers: dict) -> tuple[int, object]:
        return 200, {"ok": True, "tool": name,
                     "data": {"args": args, "requestId": headers.get("x-request-id")}}

    state = WorkerState(tool_handler=tool_handler)
    with _worker(state) as worker_url:
        store = DshTaskStore(tmp_path / "api.sqlite3")
        router = DshWorkerRouter([DshWorker(worker_url)], health_interval_seconds=0)
        scheduler = DshScheduler(store, router, max_tasks=2, task_timeout_seconds=5, retries=0,
                                 allowed_tools=allowed_tool_names())
        server = DshApiServer(("127.0.0.1", 0), scheduler, router, token="secret-token")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            with httpx.Client(base_url=base, timeout=10.0, trust_env=False) as client:
                assert client.get("/healthz").status_code == 200
                assert client.get("/api/v1/dsh/tools").status_code == 401
                headers = {"Authorization": "Bearer secret-token", "X-Request-Id": "req-dsh-1"}
                tools = client.get("/api/v1/dsh/tools", headers=headers).json()["tools"]
                assert any(tool["name"] == "pg_scan_source" for tool in tools)
                assert any(tool["name"] == "pg_analyze_policy" for tool in tools)
                workers = client.get("/api/v1/dsh/workers", headers=headers).json()["workers"]
                assert workers[0]["healthy"] is True

                response = client.post("/api/v1/dsh/tasks", headers=headers, json={
                    "tool": "pg_scan_source", "arguments": {"source_path": "/tmp/a.zip"},
                    "wait": True, "wait_seconds": 5, "idempotency_key": "idem-1",
                })
                assert response.status_code == 200
                body = response.json()
                assert body["status"] == "SUCCESS"
                assert body["result"]["ok"] is True
                assert body["result"]["data"] == {"args": {"source_path": "/tmp/a.zip"}, "requestId": "req-dsh-1"}
                task_id = body["taskId"]

                again = client.post("/api/v1/dsh/tasks", headers=headers, json={
                    "tool": "pg_scan_source", "arguments": {"source_path": "/tmp/a.zip"},
                    "wait": True, "wait_seconds": 5, "idempotency_key": "idem-1",
                })
                assert again.json()["taskId"] == task_id
                assert len(state.calls) == 1

                assert client.get(f"/api/v1/dsh/tasks/{task_id}", headers=headers).json()["status"] == "SUCCESS"
                listed = client.get("/api/v1/dsh/tasks", headers=headers).json()["tasks"]
                assert any(item["taskId"] == task_id for item in listed)
                cancel_finished = client.post(f"/api/v1/dsh/tasks/{task_id}/cancel", headers=headers, json={})
                assert cancel_finished.status_code == 409
                assert client.post("/api/v1/dsh/tasks", headers=headers, json={"tool": "unknown"}).status_code == 422
                assert client.get("/api/v1/dsh/tasks/missing", headers=headers).status_code == 404

                analyze = client.post("/api/v1/analyze/policy", headers=headers,
                                      json={"kind": "finding", "llm_profile": "fast"})
                assert analyze.status_code == 200
                assert analyze.json()["analysis"]["mode"] == "engine"
                assert state.analyze_calls[0]["headers"].get("x-request-id") == "req-dsh-1"

            code = (
                "from policyguard_agent.cli import main; "
                f"raise SystemExit(main(['dsh-mcp', '--dsh-url', {base!r}, '--dsh-token', 'secret-token']))"
            )
            env = {**os.environ, "NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
            proc = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, text=True, env=env)
            try:
                assert proc.stdin is not None and proc.stdout is not None

                def send(payload: dict) -> None:
                    proc.stdin.write(json.dumps(payload) + "\n")
                    proc.stdin.flush()

                def read_for(request_id: int) -> dict:
                    line = proc.stdout.readline()
                    assert line, proc.stderr.read() if proc.stderr else ""
                    message = json.loads(line)
                    assert message["id"] == request_id
                    return message

                send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                init = read_for(1)
                assert init["result"]["serverInfo"]["name"] == "policyguard-dsh"
                send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                listed_tools = read_for(2)["result"]["tools"]
                assert any(tool["name"] == "pg_scan_source" for tool in listed_tools)
                assert any(tool["name"] == "pg_analyze_policy" for tool in listed_tools)
                send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                    "name": "pg_scan_source", "arguments": {"source_path": "/tmp/b.zip"}}})
                called = read_for(3)
                result = called["result"]["structuredContent"]
                assert called["result"]["isError"] is False
                assert result["ok"] is True
                assert result["data"]["args"] == {"source_path": "/tmp/b.zip"}
                assert result["data"]["requestId"] == "mcp-3"
                proc.stdin.close()
                assert proc.wait(timeout=5) == 0
            finally:
                if proc.poll() is None:
                    proc.kill()
        finally:
            server.shutdown()
            server.server_close()
            scheduler.close()
