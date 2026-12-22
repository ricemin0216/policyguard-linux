"""HTTP control plane and stdio MCP proxy for the DSH scheduling layer."""

from __future__ import annotations

import json
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import TextIO, cast
from urllib.parse import parse_qs, quote, urlparse

import httpx

from . import __version__
from .dsh import (
    TERMINAL_STATUSES,
    DshScheduler,
    DshTaskStore,
    DshWorker,
    DshWorkerError,
    DshWorkerRouter,
    _http_client,
    worker_post_json,
)
from .tools import TOOL_SPECS
from .type_aliases import JsonDict

MCP_PROTOCOL_VERSION = "2024-11-05"
DSH_SERVICE = "policyguard-dsh"


class _DshHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PolicyGuardDSH/0.1"

    @property
    def dsh(self) -> "DshApiServer":
        return cast("DshApiServer", self.server)

    def log_message(self, fmt: str, *args: object) -> None:
        if self.dsh.verbose:
            print(f"[dsh] {self.address_string()} - {fmt % args}", file=sys.stderr, flush=True)

    def _send(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        request_id = getattr(self, "_request_id", "")
        if request_id:
            self.send_header("X-Request-Id", request_id)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: object) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _error(self, status: int, message: str, code: str | None = None) -> None:
        payload: JsonDict = {"message": message}
        if code:
            payload["code"] = code
        self._json(status, payload)

    def _read_json(self) -> object:
        length = int(self.headers.get("Content-Length") or 0)
        if length < 0 or length > 16 * 1024 * 1024:
            raise ValueError("请求体大小无效")
        raw = self.rfile.read(length) if length else b""
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeError) as exc:
            raise ValueError("请求体必须是有效 JSON") from exc

    def _authorized(self, path: str) -> bool:
        token = self.dsh.token
        if not token or path == "/healthz":
            return True
        header = self.headers.get("Authorization", "")
        return header == f"Bearer {token}"

    def do_GET(self) -> None:
        self._request_id = (self.headers.get("X-Request-Id") or "").strip()[:128]
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if not self._authorized(path):
            self._error(401, "unauthorized", "DSH_UNAUTHORIZED")
            return
        if path == "/healthz":
            self._json(200, {
                "status": "ok", "service": DSH_SERVICE, "version": __version__,
                "workers": [worker.url for worker in self.dsh.router.workers],
                "tasks": self.dsh.scheduler.store.counts(),
            })
            return
        if path == "/api/v1/dsh/workers":
            self._json(200, {"workers": self.dsh.router.workers_snapshot()})
            return
        if path == "/api/v1/dsh/tools":
            self._json(200, {"tools": TOOL_SPECS})
            return
        if path == "/api/v1/dsh/tasks":
            query = parse_qs(parsed.query)
            raw_status = query.get("status")
            status: str | None = raw_status[0] if raw_status else None
            try:
                limit = int((query.get("limit") or ["50"])[0])
            except ValueError:
                limit = 50
            self._json(200, {"tasks": self.dsh.scheduler.store.list(limit=limit, status=status)})
            return
        if path.startswith("/api/v1/dsh/tasks/"):
            task_id = path[len("/api/v1/dsh/tasks/"):]
            task = self.dsh.scheduler.store.get(task_id)
            if task is None:
                self._error(404, "任务不存在", "DSH_TASK_NOT_FOUND")
                return
            self._json(200, task)
            return
        self._error(404, "not found")

    def do_POST(self) -> None:
        self._request_id = (self.headers.get("X-Request-Id") or self.headers.get("X-DSH-Task-Id") or "").strip()[:128] or ("dsh-" + uuid.uuid4().hex[:12])
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if not self._authorized(path):
            self._error(401, "unauthorized", "DSH_UNAUTHORIZED")
            return
        try:
            if path == "/api/v1/dsh/tasks":
                self._submit_task()
                return
            if path.startswith("/api/v1/dsh/tasks/") and path.endswith("/cancel"):
                task_id = path[len("/api/v1/dsh/tasks/"):-len("/cancel")]
                self._cancel_task(task_id)
                return
            if path == "/api/v1/analyze/policy":
                self._analyze_policy()
                return
        except ValueError as exc:
            self._error(422, str(exc), "DSH_INVALID_REQUEST")
            return
        self._error(404, "not found")

    def _submit_task(self) -> None:
        body = self._read_json()
        if not isinstance(body, dict):
            raise ValueError("请求体必须是 JSON 对象")
        wait = bool(body.get("wait", False))
        wait_seconds = body.get("wait_seconds")
        if wait_seconds is not None:
            try:
                wait_seconds = float(wait_seconds)
            except (TypeError, ValueError) as exc:
                raise ValueError("wait_seconds 必须是数字") from exc
            if not 0 < wait_seconds <= 3600:
                raise ValueError("wait_seconds 必须在 (0, 3600] 内")
        task = self.dsh.scheduler.submit(
            body.get("tool"), body.get("arguments"),
            priority=int(body.get("priority") or 0),
            timeout_seconds=body.get("timeout_seconds"),
            request_id=str(body.get("request_id") or self._request_id),
            idempotency_key=(str(body["idempotency_key"]) if body.get("idempotency_key") else None),
        )
        task_id = str(task["taskId"])
        if wait:
            timeout = float(wait_seconds) if wait_seconds is not None else float(task.get("timeoutSeconds") or self.dsh.scheduler.task_timeout_seconds) + 5.0
            finished = self.dsh.scheduler.wait(task_id, timeout)
            if finished is not None:
                task = finished
        status_code = 202 if task.get("status") not in TERMINAL_STATUSES else 200
        self._json(status_code, task)

    def _cancel_task(self, task_id: str) -> None:
        if self._read_json() is None:  # drain optional body
            pass
        task = self.dsh.scheduler.cancel(task_id)
        if task is None:
            self._error(404, "任务不存在", "DSH_TASK_NOT_FOUND")
            return
        if task.get("status") == "CANCELED":
            self._json(200, task)
            return
        self._json(409, {"message": "任务已结束，无法取消", "code": "DSH_TASK_FINISHED", "task": task})

    def _analyze_policy(self) -> None:
        body = self._read_json()
        if not isinstance(body, dict):
            raise ValueError("请求体必须是 JSON 对象")
        timeout = self.dsh.analysis_timeout_seconds
        exclude: set[str] = set()
        last_error = "没有可用的 Agent worker"
        for _ in range(len(self.dsh.router.workers)):
            worker = self.dsh.router.pick(exclude)
            if worker is None:
                break
            try:
                status_code, payload, _headers = worker_post_json(
                    worker, "/api/v1/analyze/policy", body, self._request_id, timeout
                )
            except DshWorkerError as exc:
                last_error = str(exc)
                exclude.add(worker.url)
                continue
            if status_code in {429, 500, 502, 503, 504}:
                last_error = f"worker {worker.url} HTTP {status_code}"
                exclude.add(worker.url)
                continue
            self._json(status_code, payload)
            return
        self._error(503, last_error, "DSH_NO_WORKER")


class DshApiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], scheduler: DshScheduler, router: DshWorkerRouter,
                 token: str | None = None, verbose: bool = False, analysis_timeout_seconds: float = 600.0) -> None:
        super().__init__(address, _DshHandler)
        self.scheduler = scheduler
        self.router = router
        self.token = token
        self.verbose = verbose
        self.analysis_timeout_seconds = max(0.1, float(analysis_timeout_seconds))


def allowed_tool_names() -> set[str]:
    names: set[str] = set()
    for spec in TOOL_SPECS:
        if isinstance(spec, dict) and isinstance(spec.get("name"), str):
            names.add(spec["name"])
    return names


def run_dsh_server(workers: list[DshWorker], *, host: str = "127.0.0.1", port: int = 27090,
                   db_path: str = "pg_agent_dsh.sqlite3", max_tasks: int = 4,
                   task_timeout_seconds: float = 600.0, retries: int = 2,
                   token: str | None = None, verbose: bool = False,
                   analysis_timeout_seconds: float = 600.0) -> int:
    store = DshTaskStore(db_path)
    router = DshWorkerRouter(workers)
    scheduler = DshScheduler(store, router, max_tasks=max_tasks, task_timeout_seconds=task_timeout_seconds,
                             retries=retries, allowed_tools=allowed_tool_names())
    server = DshApiServer((host, port), scheduler, router, token=token, verbose=verbose,
                          analysis_timeout_seconds=analysis_timeout_seconds)
    print(f"PolicyGuard DSH scheduler: http://{host}:{port}  workers={len(workers)}  max_tasks={scheduler.max_tasks}  db={db_path}", flush=True)
    print("按 Ctrl+C 停止 DSH 调度层", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        scheduler.close()
    return 0


class DshMcpProxy:
    """Stdio MCP proxy: tools/call becomes a DSH task, allowing concurrent calls."""

    def __init__(self, dsh_url: str, token: str | None = None, timeout_seconds: float = 900.0,
                 poll_interval_seconds: float = 0.25, stdin: TextIO | None = None, stdout: TextIO | None = None) -> None:
        self.dsh_url = dsh_url.rstrip("/")
        self.token = token
        self.timeout_seconds = max(1.0, float(timeout_seconds))
        self.poll_interval_seconds = max(0.05, float(poll_interval_seconds))
        self.stdin: TextIO = stdin or sys.stdin
        self.stdout: TextIO = stdout or sys.stdout
        self._write_lock = threading.Lock()

    def send(self, payload: JsonDict) -> None:
        with self._write_lock:
            self.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
            self.stdout.flush()

    def respond(self, request_id: object, result: JsonDict) -> None:
        self.send({"jsonrpc": "2.0", "id": request_id, "result": result})

    def error(self, request_id: object, code: int, message: str) -> None:
        self.send({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}})

    def _headers(self, request_id: str | None = None) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if request_id:
            headers["X-Request-Id"] = request_id
        return headers

    def _get(self, path: str) -> tuple[int, object]:
        with _http_client(self.dsh_url, self.timeout_seconds) as client:
            response = client.get(self.dsh_url + path, headers=self._headers())
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, {"message": response.text[:300]}

    def _post(self, path: str, payload: JsonDict, request_id: str | None = None) -> tuple[int, object]:
        with _http_client(self.dsh_url, self.timeout_seconds) as client:
            response = client.post(self.dsh_url + path, json=payload, headers=self._headers(request_id))
        try:
            return response.status_code, response.json()
        except ValueError:
            return response.status_code, {"message": response.text[:300]}

    def _call_tool(self, request_id: object, name: str, arguments: JsonDict) -> None:
        tool_result: JsonDict
        try:
            status, body = self._post("/api/v1/dsh/tasks", {
                "tool": name, "arguments": arguments, "wait": False,
                "request_id": f"mcp-{request_id}",
            })
            if status not in {200, 202} or not isinstance(body, dict) or not body.get("taskId"):
                message = ""
                if isinstance(body, dict):
                    message = str(body.get("message") or body.get("detail") or "")
                tool_result = {"ok": False, "tool": name, "error": {"type": "DshApiError", "message": message or f"DSH HTTP {status}"}}
                self.respond(request_id, self._mcp_result(tool_result))
                return
            task_id = str(body["taskId"])
            deadline = time.monotonic() + self.timeout_seconds
            task: JsonDict = body
            while task.get("status") not in TERMINAL_STATUSES:
                if time.monotonic() >= deadline:
                    break
                time.sleep(self.poll_interval_seconds)
                get_status, get_body = self._get(f"/api/v1/dsh/tasks/{quote(task_id, safe='')}")
                if get_status == 200 and isinstance(get_body, dict):
                    task = get_body
                elif get_status == 404:
                    break
            if task.get("status") == "SUCCESS" and isinstance(task.get("result"), dict):
                tool_result = cast(JsonDict, task["result"])
            elif task.get("status") in TERMINAL_STATUSES and task.get("error"):
                tool_result = {"ok": False, "tool": name, "taskId": task_id,
                               "error": task.get("error") if isinstance(task.get("error"), dict) else {"message": str(task.get("error"))}}
            else:
                tool_result = {"ok": False, "tool": name, "taskId": task_id,
                               "error": {"code": "DSH_TASK_TIMEOUT" if task.get("status") not in TERMINAL_STATUSES else "DSH_TASK_FAILED",
                                         "message": f"DSH 任务未在 {self.timeout_seconds:g}s 内完成（status={task.get('status')}）"}}
            self.respond(request_id, self._mcp_result(tool_result))
        except Exception as exc:  # noqa: BLE001 - proxy must keep serving harness requests
            self.respond(request_id, self._mcp_result({"ok": False, "tool": name, "error": {"type": "DshProxyError", "message": f"{type(exc).__name__}: {exc}"}}))

    @staticmethod
    def _mcp_result(result: JsonDict) -> JsonDict:
        return {
            "content": [{"type": "text", "text": json.dumps(result, ensure_ascii=False, indent=2)}],
            "structuredContent": result,
            "isError": not bool(result.get("ok")),
        }

    def handle(self, message: object) -> None:
        if not isinstance(message, dict):
            self.error(None, -32600, "invalid request")
            return
        method = message.get("method")
        request_id = message.get("id")
        if method == "initialize":
            self.respond(request_id, {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "policyguard-dsh", "version": __version__},
                "instructions": "PolicyGuard DSH 调度层：MCP 工具调用转 DSH 任务队列，按负载路由到 Agent workers 并支持重试/幂等/取消。",
            })
        elif method in ("notifications/initialized", "initialized", "notifications/cancelled"):
            return
        elif method == "ping":
            self.respond(request_id, {})
        elif method == "tools/list":
            try:
                status, body = self._get("/api/v1/dsh/tools")
                tools = body.get("tools", []) if isinstance(body, dict) else []
                if status != 200:
                    self.error(request_id, -32000, f"DSH tools/list 失败（HTTP {status}）")
                    return
                self.respond(request_id, {"tools": tools})
            except Exception as exc:  # noqa: BLE001
                self.error(request_id, -32000, f"DSH 不可达: {type(exc).__name__}: {exc}")
        elif method == "tools/call":
            params = message.get("params") or {}
            if not isinstance(params, dict) or not params.get("name"):
                self.error(request_id, -32602, "missing tool name")
                return
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                self.error(request_id, -32602, "tool arguments must be an object")
                return
            thread = threading.Thread(target=self._call_tool, args=(request_id, str(params["name"]), arguments), daemon=True)
            thread.start()
        elif "id" not in message:
            return
        else:
            self.error(request_id, -32601, f"method not found: {method}")

    def serve(self) -> None:
        for line in self.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                self.error(None, -32700, "parse error")
                continue
            self.handle(message)


def run_dsh_mcp_stdio(dsh_url: str, token: str | None = None, timeout_seconds: float = 900.0,
                      stdin: TextIO | None = None, stdout: TextIO | None = None) -> int:
    DshMcpProxy(dsh_url, token=token, timeout_seconds=timeout_seconds, stdin=stdin, stdout=stdout).serve()
    return 0
