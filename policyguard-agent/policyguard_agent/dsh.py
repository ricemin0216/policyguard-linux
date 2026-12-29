"""DSH scheduling layer: durable task queue, worker routing and retries for PolicyGuard Agent workers."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlparse

import httpx

from .type_aliases import JsonDict

TERMINAL_STATUSES = frozenset({"SUCCESS", "FAILED", "CANCELED"})
_TRANSIENT_STATUS = frozenset({429, 500, 502, 503, 504})
_TRANSIENT_ERROR_CODES = frozenset({"scan_timeout", "scan_queue_timeout"})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class DshWorker:
    url: str
    token: str | None = None

    @property
    def headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}


class DshWorkerError(RuntimeError):
    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _http_client(url: str, timeout: float) -> httpx.Client:
    host = (urlparse(url).hostname or "").lower()
    return httpx.Client(timeout=timeout, trust_env=host not in {"127.0.0.1", "localhost", "::1"})


def _post_worker(worker: DshWorker, url: str, payload: JsonDict, request_id: str | None,
                 timeout: float) -> httpx.Response:
    headers = dict(worker.headers)
    if request_id:
        headers["X-Request-Id"] = request_id
    with _http_client(worker.url, timeout) as client:
        return client.post(url, json=payload, headers=headers)


def _response_body(response: httpx.Response) -> object:
    try:
        return response.json()
    except ValueError:
        return {"message": response.text[:300]}


def worker_health(worker: DshWorker, timeout: float = 3.0) -> JsonDict:
    try:
        with _http_client(worker.url, timeout) as client:
            response = client.get(worker.url.rstrip("/") + "/healthz", headers=worker.headers)
        healthy = response.status_code == 200
        data: JsonDict = {}
        try:
            body = response.json()
            if isinstance(body, dict):
                data = body
        except ValueError:
            pass
        result: JsonDict = {
            "url": worker.url, "healthy": healthy, "statusCode": response.status_code,
            "engine": data.get("engine"), "version": data.get("engineVersion") or data.get("version"),
            "instanceId": data.get("instanceId"), "scanScheduler": data.get("scanScheduler"),
        }
        if not healthy:
            result["error"] = f"HTTP {response.status_code}"
        return result
    except Exception as exc:  # noqa: BLE001 - health probe must never crash the scheduler
        return {"url": worker.url, "healthy": False, "error": f"{type(exc).__name__}: {exc}"}


def worker_call_tool(worker: DshWorker, tool: str, arguments: JsonDict, request_id: str | None,
                     timeout: float) -> tuple[int, object]:
    url = f"{worker.url.rstrip('/')}/api/v1/tools/{quote(tool, safe='')}"
    try:
        response = _post_worker(worker, url, arguments, request_id, timeout)
    except httpx.TimeoutException as exc:
        raise DshWorkerError(f"worker timeout: {type(exc).__name__}") from exc
    except Exception as exc:  # noqa: BLE001 - transport failures are retryable
        raise DshWorkerError(f"worker unavailable: {type(exc).__name__}: {exc}") from exc
    return response.status_code, _response_body(response)


def worker_post_json(worker: DshWorker, path: str, payload: JsonDict, request_id: str | None,
                     timeout: float) -> tuple[int, object, dict[str, str]]:
    url = worker.url.rstrip("/") + "/" + path.lstrip("/")
    try:
        response = _post_worker(worker, url, payload, request_id, timeout)
    except Exception as exc:  # noqa: BLE001 - transport failures are retryable by caller
        raise DshWorkerError(f"worker unavailable: {type(exc).__name__}: {exc}") from exc
    return response.status_code, _response_body(response), dict(response.headers)


class DshWorkerRouter:
    """Least-loaded worker selection using /healthz scanScheduler snapshots."""

    def __init__(self, workers: list[DshWorker], *, health_interval_seconds: float = 2.0) -> None:
        if not workers:
            raise ValueError("至少需要一个 Agent worker URL")
        self.workers = list(workers)
        self.health_interval_seconds = max(0.0, float(health_interval_seconds))
        self._lock = threading.Lock()
        self._snapshot: list[JsonDict] = []
        self._refreshed_at = 0.0
        self._rr = 0

    def _refresh(self, *, force: bool = False) -> list[JsonDict]:
        now = time.monotonic()
        with self._lock:
            if not force and self._snapshot and self.health_interval_seconds > 0 and now - self._refreshed_at < self.health_interval_seconds:
                return list(self._snapshot)
        fresh = [worker_health(worker) for worker in self.workers]
        with self._lock:
            self._snapshot = fresh
            self._refreshed_at = time.monotonic()
        return fresh

    def workers_snapshot(self) -> list[JsonDict]:
        return self._refresh(force=True)

    @staticmethod
    def _load(info: JsonDict) -> tuple[int, int]:
        raw_scheduler = info.get("scanScheduler")
        scheduler: JsonDict = raw_scheduler if isinstance(raw_scheduler, dict) else {}
        active = int(scheduler.get("active") or 0)
        waiting = int(scheduler.get("waiting") or 0)
        return active + waiting, 0

    def pick(self, exclude: set[str] | None = None) -> DshWorker | None:
        exclude = exclude or set()
        infos: dict[str, JsonDict] = {}
        for worker_info in self._refresh():
            raw_url = worker_info.get("url")
            if isinstance(raw_url, str):
                infos[raw_url] = worker_info
        candidates: list[tuple[int, int, int, int, DshWorker]] = []
        with self._lock:
            self._rr += 1
            rr = self._rr
        for index, worker in enumerate(self.workers):
            if worker.url in exclude:
                continue
            info: JsonDict = infos.get(worker.url) or {}
            healthy = bool(info.get("healthy"))
            active_waiting, _ = self._load(info)
            candidates.append((0 if healthy else 1, active_waiting, (index - rr) % len(self.workers), index, worker))
        if not candidates:
            return None
        candidates.sort(key=lambda item: item[:4])
        return candidates[0][4]


class DshTaskStore:
    """SQLite-backed task store safe for scheduler worker threads."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute(
                """CREATE TABLE IF NOT EXISTS dsh_tasks (
                    task_id TEXT PRIMARY KEY,
                    tool TEXT NOT NULL,
                    arguments TEXT NOT NULL,
                    status TEXT NOT NULL,
                    priority INTEGER NOT NULL DEFAULT 0,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    worker TEXT,
                    result TEXT,
                    error TEXT,
                    request_id TEXT,
                    idempotency_key TEXT UNIQUE,
                    timeout_seconds REAL NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT
                )"""
            )
            self._conn.commit()

    @staticmethod
    def _row(row: sqlite3.Row) -> JsonDict:
        return {
            "taskId": row["task_id"], "tool": row["tool"],
            "arguments": json.loads(row["arguments"]), "status": row["status"],
            "priority": int(row["priority"]), "attempts": int(row["attempts"]),
            "worker": row["worker"],
            "result": json.loads(row["result"]) if row["result"] else None,
            "error": json.loads(row["error"]) if row["error"] else None,
            "requestId": row["request_id"], "idempotencyKey": row["idempotency_key"],
            "timeoutSeconds": float(row["timeout_seconds"]), "createdAt": row["created_at"],
            "startedAt": row["started_at"], "finishedAt": row["finished_at"],
        }

    def create(self, tool: str, arguments: JsonDict, *, priority: int, timeout_seconds: float,
               request_id: str | None, idempotency_key: str | None) -> tuple[JsonDict, bool]:
        with self._lock:
            if idempotency_key:
                existing = self._conn.execute("SELECT * FROM dsh_tasks WHERE idempotency_key = ?", (idempotency_key,)).fetchone()
                if existing is not None:
                    return self._row(existing), False
            task_id = "dsh-" + uuid.uuid4().hex[:16]
            self._conn.execute(
                "INSERT INTO dsh_tasks (task_id, tool, arguments, status, priority, attempts, request_id, idempotency_key, timeout_seconds, created_at) "
                "VALUES (?, ?, ?, 'PENDING', ?, 0, ?, ?, ?, ?)",
                (task_id, tool, json.dumps(arguments, ensure_ascii=False), int(priority), request_id, idempotency_key,
                 float(timeout_seconds), _now()),
            )
            self._conn.commit()
            return self.get(task_id) or {}, True

    def get(self, task_id: str) -> JsonDict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM dsh_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row(row) if row is not None else None

    def list(self, *, limit: int = 50, status: str | None = None) -> list[JsonDict]:
        limit = max(1, min(500, int(limit)))
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT * FROM dsh_tasks WHERE status = ? ORDER BY created_at DESC LIMIT ?", (status, limit)
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM dsh_tasks ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            return [self._row(row) for row in rows]

    def counts(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute("SELECT status, COUNT(*) AS n FROM dsh_tasks GROUP BY status").fetchall()
            return {str(row["status"]): int(row["n"]) for row in rows}

    def mark_running(self, task_id: str, worker_url: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE dsh_tasks SET status = 'RUNNING', worker = ?, attempts = attempts + 1, started_at = ? "
                "WHERE task_id = ? AND status = 'PENDING'",
                (worker_url, _now(), task_id),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def record_attempt(self, task_id: str, worker_url: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE dsh_tasks SET worker = ?, attempts = attempts + 1 WHERE task_id = ? AND status = 'RUNNING'",
                (worker_url, task_id),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def mark_success(self, task_id: str, result: object) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE dsh_tasks SET status = 'SUCCESS', result = ?, error = NULL, finished_at = ? "
                "WHERE task_id = ? AND status = 'RUNNING'",
                (json.dumps(result, ensure_ascii=False), _now(), task_id),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def mark_failed(self, task_id: str, error: JsonDict) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE dsh_tasks SET status = 'FAILED', error = ?, finished_at = ? WHERE task_id = ? AND status = 'RUNNING'",
                (json.dumps(error, ensure_ascii=False), _now(), task_id),
            )
            self._conn.commit()
            return cur.rowcount == 1

    def cancel(self, task_id: str) -> JsonDict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM dsh_tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                return None
            if row["status"] in ("PENDING", "RUNNING"):
                self._conn.execute(
                    "UPDATE dsh_tasks SET status = 'CANCELED', finished_at = ? WHERE task_id = ?", (_now(), task_id)
                )
                self._conn.commit()
                row = self._conn.execute("SELECT * FROM dsh_tasks WHERE task_id = ?", (task_id,)).fetchone()
            return self._row(row) if row is not None else None

    def recover(self) -> int:
        with self._lock:
            cur = self._conn.execute(
                "UPDATE dsh_tasks SET status = 'FAILED', error = ?, finished_at = ? WHERE status = 'RUNNING'",
                (json.dumps({"code": "DSH_RESTARTED", "message": "DSH 重启时任务仍在运行，已标记失败"}, ensure_ascii=False), _now()),
            )
            self._conn.commit()
            return cur.rowcount

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class DshScheduler:
    """Routes queued tool tasks to Agent workers with retries, timeouts and idempotency."""

    def __init__(self, store: DshTaskStore, router: DshWorkerRouter, *, max_tasks: int = 4,
                 task_timeout_seconds: float = 600.0, retries: int = 2,
                 allowed_tools: set[str] | None = None) -> None:
        self.store = store
        self.router = router
        self.max_tasks = max(1, int(max_tasks))
        self.task_timeout_seconds = max(0.1, float(task_timeout_seconds))
        self.retries = max(0, int(retries))
        self.allowed_tools = set(allowed_tools) if allowed_tools else None
        self._cond = threading.Condition()
        self._inflight: set[str] = set()
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=self.max_tasks, thread_name_prefix="dsh-task")
        self.store.recover()
        for row in self.store.list(limit=500, status="PENDING"):
            task_id = row.get("taskId")
            if isinstance(task_id, str):
                self._dispatch(task_id)

    def validate_tool(self, tool: object) -> str:
        if not isinstance(tool, str) or not tool.strip():
            raise ValueError("tool 必须是非空字符串")
        name = tool.strip()
        if self.allowed_tools is not None and name not in self.allowed_tools:
            raise ValueError(f"未知工具: {name}")
        return name

    def submit(self, tool: object, arguments: object = None, *, priority: int = 0,
               timeout_seconds: float | None = None, request_id: str | None = None,
               idempotency_key: str | None = None, validate_arguments: bool = True) -> JsonDict:
        name = self.validate_tool(tool)
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            raise ValueError("arguments 必须是 JSON 对象")
        if timeout_seconds is None:
            timeout = self.task_timeout_seconds
        else:
            timeout = float(timeout_seconds)
            if not 0 < timeout <= 3600:
                raise ValueError("timeout_seconds 必须在 (0, 3600] 内")
        if priority is None:
            priority = 0
        task, created = self.store.create(
            name, arguments, priority=int(priority), timeout_seconds=timeout,
            request_id=request_id, idempotency_key=idempotency_key,
        )
        if created:
            self._dispatch(str(task["taskId"]))
        return task

    def _dispatch(self, task_id: str) -> None:
        with self._lock:
            if task_id in self._inflight:
                return
            self._inflight.add(task_id)
        self._executor.submit(self._run, task_id)

    @staticmethod
    def _interpret(status_code: int, body: object) -> tuple[bool, bool, JsonDict | None, object]:
        """Return (ok, transient, error, result)."""
        if status_code != 200:
            detail = ""
            if isinstance(body, dict):
                detail = str(body.get("message") or body.get("detail") or "")[:300]
            error: JsonDict = {"code": f"DSH_WORKER_HTTP_{status_code}", "message": detail or f"worker 返回 HTTP {status_code}",
                               "httpStatus": status_code}
            return False, status_code in _TRANSIENT_STATUS, error, None
        if not isinstance(body, dict):
            return False, False, {"code": "DSH_INVALID_WORKER_RESPONSE", "message": "worker 返回非 JSON 对象"}, None
        if body.get("ok") is True:
            return True, False, None, body
        raw_error = body.get("error") if isinstance(body.get("error"), dict) else {}
        error = dict(raw_error) if raw_error else {"code": "DSH_TOOL_FAILED", "message": "工具返回失败"}
        if "code" not in error:
            code = error.get("type") or error.get("code") or "DSH_TOOL_FAILED"
            error["code"] = str(code)
        transient = (str(error.get("type") or "") == "RateLimited"
                     or str(error.get("code") or "") in _TRANSIENT_ERROR_CODES)
        return False, transient, error, None

    def _run(self, task_id: str) -> None:
        try:
            row = self.store.get(task_id)
            if row is None or row["status"] != "PENDING":
                return
            tool = str(row["tool"])
            arguments: JsonDict = row["arguments"] if isinstance(row["arguments"], dict) else {}
            request_id = row.get("requestId") if isinstance(row.get("requestId"), str) else None
            timeout = float(row.get("timeoutSeconds") or self.task_timeout_seconds)
            last_error: JsonDict = {"code": "DSH_TASK_FAILED", "message": "任务执行失败"}
            exclude: set[str] = set()
            for attempt in range(self.retries + 1):
                current = self.store.get(task_id)
                if current is None or current["status"] == "CANCELED":
                    return
                worker = self.router.pick(exclude)
                if worker is None and exclude:
                    exclude.clear()
                    worker = self.router.pick(exclude)
                if worker is None:
                    last_error = {"code": "DSH_NO_WORKER", "message": "没有可用的 Agent worker"}
                    break
                if attempt == 0:
                    if not self.store.mark_running(task_id, worker.url):
                        return
                elif not self.store.record_attempt(task_id, worker.url):
                    return
                try:
                    status_code, body = worker_call_tool(worker, tool, arguments, request_id, timeout)
                except DshWorkerError as exc:
                    last_error = {"code": "DSH_WORKER_UNAVAILABLE", "message": str(exc),
                                  "worker": worker.url, "workerStatus": exc.status}
                    exclude.add(worker.url)
                    continue
                ok, transient, error, result = self._interpret(status_code, body)
                if ok:
                    self.store.mark_success(task_id, result)
                    return
                last_error = error or last_error
                last_error.setdefault("attempt", attempt + 1)
                if transient and attempt < self.retries:
                    if error and error.get("type") == "RateLimited":
                        time.sleep(min(0.2 * (attempt + 1), 1.0))
                    else:
                        exclude.add(worker.url)
                    continue
                break
            self.store.mark_failed(task_id, last_error)
        finally:
            with self._lock:
                self._inflight.discard(task_id)
            with self._cond:
                self._cond.notify_all()

    def wait(self, task_id: str, timeout: float) -> JsonDict | None:
        deadline = time.monotonic() + max(0.0, float(timeout))
        with self._cond:
            while True:
                task = self.store.get(task_id)
                if task is None or task["status"] in TERMINAL_STATUSES:
                    return task
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return task
                self._cond.wait(min(remaining, 0.5))

    def cancel(self, task_id: str) -> JsonDict | None:
        task = self.store.cancel(task_id)
        with self._cond:
            self._cond.notify_all()
        return task

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
        self.store.close()
