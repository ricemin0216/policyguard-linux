"""Transactional project snapshots and a durable, single-host work queue."""

from collections.abc import Iterator
from contextlib import contextmanager
import json
from pathlib import Path
import re
import sqlite3
import uuid

from policyguard_engine.models.integration import IntegrationError
from policyguard_engine.type_aliases import JsonDict


def integration_root() -> Path:
    from policyguard_engine.core.code_workflow import data_dir
    return data_dir() / "integration"


class Store:
    def __init__(self, root: Path | str):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS projects (
                    external_id TEXT COLLATE BINARY PRIMARY KEY, revision TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS revisions (
                    revision TEXT PRIMARY KEY, archive TEXT NOT NULL, file_index TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY, external_id TEXT NOT NULL, revision TEXT NOT NULL,
                    defect TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING',
                    message TEXT NOT NULL DEFAULT '', result TEXT NOT NULL DEFAULT '{}',
                    run_token TEXT, created_order INTEGER);
                CREATE INDEX IF NOT EXISTS task_status ON tasks(status, created_order);
            """)

    @contextmanager
    def connection(self, write: bool = False) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.root / "integration.sqlite3", timeout=15)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=15000")
        try:
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def register_project(self, external_id: str, revision: str, archive: Path | str, file_index: JsonDict) -> None:
        with self.connection(write=True) as db:
            db.execute("INSERT OR IGNORE INTO revisions VALUES (?,?,?)",
                       (revision, str(archive), json.dumps(file_index, ensure_ascii=False)))
            db.execute("INSERT INTO projects VALUES (?,?) ON CONFLICT(external_id) DO UPDATE SET revision=excluded.revision",
                       (external_id, revision))

    def create_task(self, external_id: str, defect: JsonDict) -> str:
        task_id = "T" + uuid.uuid4().hex
        with self.connection(write=True) as db:
            project = db.execute("SELECT revision FROM projects WHERE external_id=?", (external_id,)).fetchone()
            if project is None:
                raise IntegrationError(404, "project not found")
            order = db.execute("SELECT COALESCE(MAX(created_order),0)+1 FROM tasks").fetchone()[0]
            db.execute("INSERT INTO tasks(task_id,external_id,revision,defect,created_order) VALUES (?,?,?,?,?)",
                       (task_id, external_id, project[0], json.dumps(defect, ensure_ascii=False), order))
        return task_id

    def task(self, task_id: str) -> JsonDict:
        if not re.fullmatch(r"T[0-9a-f]{32}", task_id):
            raise IntegrationError(404, "task not found")
        with self.connection() as db:
            row = db.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            raise IntegrationError(404, "task not found")
        value = dict(row)
        value["defect"] = json.loads(value["defect"])
        value["result"] = json.loads(value["result"])
        return value

    def snapshot(self, revision: str) -> tuple[Path, JsonDict]:
        with self.connection() as db:
            row = db.execute("SELECT * FROM revisions WHERE revision=?", (revision,)).fetchone()
        if row is None:
            raise RuntimeError("source snapshot missing")
        return Path(row["archive"]), json.loads(row["file_index"])

    def status(self, task_id: str) -> JsonDict:
        task = self.task(task_id)
        status = task["status"]
        return {"status": status, "message": task["message"] if status == "FAILED" else "",
                "data": task["result"] if status == "SUCCESS" else {}}

    def cancel(self, task_id: str) -> None:
        self.task(task_id)
        with self.connection(write=True) as db:
            status = db.execute("SELECT status FROM tasks WHERE task_id=?", (task_id,)).fetchone()[0]
            if status in {"SUCCESS", "FAILED"}:
                raise IntegrationError(409, "task already finished", status)
            db.execute("UPDATE tasks SET status='CANCELED',message='',result='{}' WHERE task_id=?", (task_id,))

    def claim(self) -> tuple[str, str] | None:
        with self.connection(write=True) as db:
            row = db.execute("SELECT task_id FROM tasks WHERE status='PENDING' ORDER BY created_order LIMIT 1").fetchone()
            if row is None:
                return None
            token = uuid.uuid4().hex
            db.execute("UPDATE tasks SET status='RUNNING',run_token=? WHERE task_id=?", (token, row[0]))
            return row[0], token

    def fail(self, task_id: str, message: str, token: str | None = None) -> None:
        with self.connection(write=True) as db:
            sql = "UPDATE tasks SET status='FAILED',message=?,result='{}' WHERE task_id=? AND status='RUNNING'"
            args = [message, task_id]
            if token is not None:
                sql += " AND run_token=?"
                args.append(token)
            db.execute(sql, args)

    def recover(self) -> None:
        with self.connection(write=True) as db:
            db.execute("UPDATE tasks SET status='FAILED',message='EXECUTION_INTERRUPTED: 服务重启，任务执行中断',result='{}' WHERE status='RUNNING'")

    def publish(self, task_id: str, token: str, staging: Path, result: JsonDict) -> bool:
        # The status transaction arbitrates completion versus cancellation.
        with self.connection(write=True) as db:
            row = db.execute("SELECT status,run_token FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None or row[0] != "RUNNING" or row[1] != token:
                return False
            final = self.root / "tasks" / task_id / "published"
            staging.replace(final)
            db.execute("UPDATE tasks SET status='SUCCESS',message='',result=? WHERE task_id=?",
                       (json.dumps(result, ensure_ascii=False), task_id))
        return True

    def package(self, task_id: str) -> Path:
        task = self.task(task_id)
        if task["status"] != "SUCCESS":
            raise IntegrationError(409, "task not successful", task["status"])
        path = self.root / "tasks" / task_id / "published" / "package.zip"
        if not path.is_file():
            raise IntegrationError(500, "package missing")
        return path
