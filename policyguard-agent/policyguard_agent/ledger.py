"""SQLite idempotency ledger: one row per (project, defect, source snapshot)."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .models import Defect
from .type_aliases import JsonDict


def run_key(project_id: str, defect: Defect, source_sha256: str) -> str:
    material = "\x1e".join([project_id, defect.canonical(), source_sha256])
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Ledger:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self.path.name != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tasks (
                    run_key TEXT PRIMARY KEY,
                    project_id TEXT NOT NULL,
                    defect_id TEXT NOT NULL,
                    task_id TEXT,
                    status TEXT NOT NULL,
                    package_dir TEXT,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    result_json TEXT,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get(self, key: str) -> JsonDict | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM tasks WHERE run_key = ?", (key,)).fetchone()
        return dict(row) if row else None

    def upsert(
        self,
        key: str,
        project_id: str,
        defect: Defect,
        *,
        task_id: str | None = None,
        status: str,
        package_dir: str | None = None,
        attempts: int = 0,
        result_json: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO tasks (run_key, project_id, defect_id, task_id, status, package_dir, attempts, result_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(run_key) DO UPDATE SET
                    task_id = COALESCE(excluded.task_id, tasks.task_id),
                    status = excluded.status,
                    package_dir = COALESCE(excluded.package_dir, tasks.package_dir),
                    attempts = excluded.attempts,
                    result_json = COALESCE(excluded.result_json, tasks.result_json),
                    updated_at = excluded.updated_at
                """,
                (key, project_id, defect.defect_id, task_id, status, package_dir, attempts, result_json, _now()),
            )
            self._conn.commit()

    def entries(self) -> list[JsonDict]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM tasks ORDER BY defect_id").fetchall()
        return [dict(row) for row in rows]
