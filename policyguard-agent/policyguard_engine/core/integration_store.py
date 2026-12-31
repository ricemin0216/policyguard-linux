"""Transactional project snapshots and a durable, single-host work queue."""

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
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


PROGRESS_TOTAL_STEPS = 4
PROGRESS_STEPS = {"prepare": 1, "analyze": 2, "package": 3, "done": 4}
PROGRESS_LABELS = {
    "queued": "排队中",
    "prepare": "准备缺陷上下文",
    "analyze": "策略分析",
    "package": "导出与打包",
    "done": "完成",
    "failed": "失败",
    "canceled": "已取消",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_progress(stage: str, detail: str, previous: JsonDict | None = None) -> JsonDict:
    """Build the persisted progress object for one task stage transition."""
    before: JsonDict = previous or {}
    now = _utc_now()
    started = before.get("startedAt")
    if not started and stage in PROGRESS_STEPS:
        started = now
    if stage == "queued":
        step = 0
    elif stage in PROGRESS_STEPS:
        step = PROGRESS_STEPS[stage]
    else:
        step = int(before.get("step", 0))
    payload: JsonDict = {
        "stage": stage,
        "stageLabel": PROGRESS_LABELS[stage],
        "step": step,
        "totalSteps": PROGRESS_TOTAL_STEPS,
        "percent": int(round(step * 100 / PROGRESS_TOTAL_STEPS)),
        "detail": detail,
        "startedAt": started,
        "updatedAt": now,
    }
    if stage in {"done", "failed", "canceled"}:
        payload["finishedAt"] = now
    return payload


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
                CREATE TABLE IF NOT EXISTS archives (
                    archive_id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, archive TEXT NOT NULL,
                    file_index TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS project_archives (
                    external_id TEXT NOT NULL, archive_id TEXT NOT NULL,
                    PRIMARY KEY (external_id, archive_id));
                CREATE TABLE IF NOT EXISTS verification_packages (
                    package_id TEXT PRIMARY KEY, external_id TEXT NOT NULL, archive_id TEXT NOT NULL,
                    dynamic_job_id TEXT NOT NULL, sha256 TEXT NOT NULL, manifest TEXT NOT NULL,
                    evidence TEXT NOT NULL, created_order INTEGER);
                CREATE TABLE IF NOT EXISTS batches (
                    task_id TEXT PRIMARY KEY, external_id TEXT NOT NULL, archive_id TEXT NOT NULL,
                    package_id TEXT NOT NULL, dynamic_job_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING', message TEXT NOT NULL DEFAULT '',
                    cancel_requested INTEGER NOT NULL DEFAULT 0, idempotency_key TEXT,
                    request_hash TEXT, created_order INTEGER,
                    finished_at TEXT NOT NULL DEFAULT '');
                CREATE UNIQUE INDEX IF NOT EXISTS batch_idem ON batches(external_id, idempotency_key);
                CREATE TABLE IF NOT EXISTS batch_items (
                    task_id TEXT NOT NULL, defect_id TEXT NOT NULL, position INTEGER NOT NULL,
                    defect TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'PENDING',
                    error_code TEXT NOT NULL DEFAULT '', error_message TEXT NOT NULL DEFAULT '',
                    artifact TEXT NOT NULL DEFAULT '', artifact_sha256 TEXT NOT NULL DEFAULT '',
                    run_token TEXT, attempted INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (task_id, defect_id));
                CREATE INDEX IF NOT EXISTS batch_item_status ON batch_items(status, task_id, position);
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(tasks)")}
            if "progress" not in columns:
                db.execute("ALTER TABLE tasks ADD COLUMN progress TEXT NOT NULL DEFAULT '{}'")
            batch_columns = {row[1] for row in db.execute("PRAGMA table_info(batches)")}
            if "finished_at" not in batch_columns:
                db.execute("ALTER TABLE batches ADD COLUMN finished_at TEXT NOT NULL DEFAULT ''")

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
        value["progress"] = json.loads(value["progress"] or "{}")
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

    def task_progress(self, task_id: str) -> JsonDict:
        task = self.task(task_id)
        status = task["status"]
        progress: JsonDict = dict(task["progress"] or {})
        queue_position: int | None = None
        if status == "PENDING":
            with self.connection() as db:
                queue_position = db.execute(
                    "SELECT COUNT(*) FROM tasks WHERE status='PENDING' AND created_order <= ?",
                    (task["created_order"],)).fetchone()[0]
            progress = build_progress("queued", f"排队等待工作进程（当前第 {queue_position} 位）")
        elif not progress:
            fallback = {"RUNNING": "prepare", "SUCCESS": "done", "FAILED": "failed", "CANCELED": "canceled"}
            progress = build_progress(fallback.get(status, "queued"), "")
        progress["queuePosition"] = queue_position
        elapsed: float | None = None
        started = progress.get("startedAt")
        if started:
            try:
                begin = datetime.fromisoformat(str(started))
                end = (datetime.fromisoformat(str(progress["finishedAt"]))
                       if progress.get("finishedAt") else datetime.now(timezone.utc))
                elapsed = round(max(0.0, (end - begin).total_seconds()), 1)
            except ValueError:
                elapsed = None
        progress["elapsedSeconds"] = elapsed
        return {"taskId": task_id, "status": status, "progress": progress}

    def project_progress(self, project_id: str) -> JsonDict:
        with self.connection() as db:
            project = db.execute("SELECT revision FROM projects WHERE external_id=?", (project_id,)).fetchone()
            if project is None:
                raise IntegrationError(404, "project not found")
            rows = db.execute("SELECT status,result FROM tasks WHERE external_id=?", (project_id,)).fetchall()
        counts = {"PENDING": 0, "RUNNING": 0, "SUCCESS": 0, "FAILED": 0, "CANCELED": 0}
        template = 0
        for status, raw in rows:
            counts[status] = counts.get(status, 0) + 1
            if status == "SUCCESS":
                try:
                    result = json.loads(raw or "{}")
                except ValueError:
                    result = {}
                if isinstance(result, dict) and result.get("generationStatus") == "TEMPLATE":
                    template += 1
        succeeded = counts["SUCCESS"]
        failed = counts["FAILED"]
        canceled = counts["CANCELED"]
        completed = succeeded + failed + canceled
        total = len(rows)
        return {
            "projectId": project_id,
            "total": total,
            "completed": completed,
            "percent": int(round(completed * 100 / total)) if total else 0,
            "succeeded": succeeded,
            "template": template,
            "configuration": succeeded - template,
            "failed": failed,
            "canceled": canceled,
            "pending": counts["PENDING"],
            "running": counts["RUNNING"],
            "updatedAt": _utc_now(),
        }

    def cancel(self, task_id: str) -> None:
        self.task(task_id)
        with self.connection(write=True) as db:
            row = db.execute("SELECT status,progress FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            status = row[0]
            if status in {"SUCCESS", "FAILED"}:
                raise IntegrationError(409, "task already finished", status)
            previous = json.loads(row[1] or "{}")
            detail = "任务已取消（执行中被终止）" if status == "RUNNING" else "任务在排队阶段被取消"
            progress = json.dumps(build_progress("canceled", detail, previous), ensure_ascii=False)
            db.execute("UPDATE tasks SET status='CANCELED',message='',result='{}',progress=? WHERE task_id=?",
                       (progress, task_id))

    def claim(self) -> tuple[str, str] | None:
        with self.connection(write=True) as db:
            row = db.execute("SELECT task_id FROM tasks WHERE status='PENDING' ORDER BY created_order LIMIT 1").fetchone()
            if row is None:
                return None
            token = uuid.uuid4().hex
            progress = json.dumps(build_progress("prepare", "校验缺陷输入并读取源码快照定位"), ensure_ascii=False)
            db.execute("UPDATE tasks SET status='RUNNING',run_token=?,progress=? WHERE task_id=?",
                       (token, progress, row[0]))
            return row[0], token

    def report_progress(self, task_id: str, token: str, stage: str, detail: str) -> bool:
        with self.connection(write=True) as db:
            row = db.execute("SELECT progress FROM tasks WHERE task_id=? AND status='RUNNING' AND run_token=?",
                             (task_id, token)).fetchone()
            if row is None:
                return False
            previous = json.loads(row[0] or "{}")
            progress = json.dumps(build_progress(stage, detail, previous), ensure_ascii=False)
            db.execute("UPDATE tasks SET progress=? WHERE task_id=? AND status='RUNNING' AND run_token=?",
                       (progress, task_id, token))
            return True

    def fail(self, task_id: str, message: str, token: str | None = None) -> None:
        with self.connection(write=True) as db:
            row = db.execute("SELECT progress FROM tasks WHERE task_id=? AND status='RUNNING'", (task_id,)).fetchone()
            if row is None:
                return
            previous = json.loads(row[0] or "{}")
            progress = json.dumps(build_progress("failed", message[:200], previous), ensure_ascii=False)
            sql = "UPDATE tasks SET status='FAILED',message=?,result='{}',progress=? WHERE task_id=? AND status='RUNNING'"
            args = [message, progress, task_id]
            if token is not None:
                sql += " AND run_token=?"
                args.append(token)
            db.execute(sql, args)

    def recover(self) -> None:
        with self.connection(write=True) as db:
            rows = db.execute("SELECT task_id,progress FROM tasks WHERE status='RUNNING'").fetchall()
            for task_id, raw in rows:
                previous = json.loads(raw or "{}")
                progress = json.dumps(build_progress("failed", "服务重启，任务执行中断", previous), ensure_ascii=False)
                db.execute("UPDATE tasks SET status='FAILED',message='EXECUTION_INTERRUPTED: 服务重启，任务执行中断',"
                           "result='{}',progress=? WHERE task_id=? AND status='RUNNING'", (progress, task_id))
        from policyguard_engine.core import integration_batch
        integration_batch.recover_batches(self)

    def publish(self, task_id: str, token: str, staging: Path, result: JsonDict) -> bool:
        # The status transaction arbitrates completion versus cancellation.
        with self.connection(write=True) as db:
            row = db.execute("SELECT status,run_token,progress FROM tasks WHERE task_id=?", (task_id,)).fetchone()
            if row is None or row[0] != "RUNNING" or row[1] != token:
                return False
            final = self.root / "tasks" / task_id / "published"
            staging.replace(final)
            previous = json.loads(row[2] or "{}")
            progress = json.dumps(build_progress("done", "防护策略已生成并发布交付包", previous), ensure_ascii=False)
            db.execute("UPDATE tasks SET status='SUCCESS',message='',result=?,progress=? WHERE task_id=?",
                       (json.dumps(result, ensure_ascii=False), progress, task_id))
        return True

    def package(self, task_id: str) -> Path:
        task = self.task(task_id)
        if task["status"] != "SUCCESS":
            raise IntegrationError(409, "task not successful", task["status"])
        path = self.root / "tasks" / task_id / "published" / "package.zip"
        if not path.is_file():
            raise IntegrationError(500, "package missing")
        return path
