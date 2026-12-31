"""Autonomous runner: upload once, fan out defects, poll, verify, report."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

from .brain import ApprovalPolicy, FailurePolicy, LLMAdvisor
from .client import PolicyGuardClient, build_client
from .config import AgentConfig
from .errors import PolicyGuardError, TransportError, classify_failure
from .ledger import Ledger, run_key
from .models import Defect, RunSummary, TaskOutcome
from .package import augment_package_zip, inspect_package, safe_extract, write_package_pdf
from .report import write_report
from .type_aliases import JsonDict

_REUSABLE = {"SUCCESS", "AWAITING_APPROVAL", "TEMPLATE"}

logger = logging.getLogger(__name__)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_project_id(project_id: str) -> str:
    if not isinstance(project_id, str) or not project_id.strip():
        raise ValueError("project_id must not be blank")
    if len(project_id) > 200 or re.search(r"[/\\?#\s\x00-\x1f]", project_id):
        raise ValueError("project_id must not contain path separators, whitespace or control characters")
    return project_id


class Progress:
    def __init__(self, stream: TextIO | None = None, total: int = 0) -> None:
        import sys

        self.stream = stream or sys.stderr
        self.total = total
        self.done = 0
        self._lock = threading.Lock()

    def log(self, message: str) -> None:
        with self._lock:
            print(message, file=self.stream, flush=True)

    def item(self, defect_id: str, status: str, extra: str = "") -> None:
        with self._lock:
            self.done += 1
            prefix = f"[{self.done}/{self.total}]" if self.total else "[agent]"
            suffix = f" {extra}" if extra else ""
            print(f"{prefix} {defect_id} {status}{suffix}", file=self.stream, flush=True)


class Orchestrator:
    def __init__(
        self,
        config: AgentConfig,
        client: PolicyGuardClient | None = None,
        ledger: Ledger | None = None,
        advisor: LLMAdvisor | None = None,
        stream: TextIO | None = None,
    ) -> None:
        self.config = config
        self.client = client or build_client(config)
        self._owns_client = client is None
        self._ledger = ledger
        self._owns_ledger = ledger is None
        self.failure_policy = FailurePolicy(config.retries)
        self.approval_policy = ApprovalPolicy(config.approval)
        self.advisor = advisor
        self.progress = Progress(stream=stream)
        self._running: dict[str, Defect] = {}
        self._running_lock = threading.Lock()
        self._progress_seen: dict[str, tuple[str, object]] = {}
        self._cancel = threading.Event()

    def close(self) -> None:
        if self._owns_client:
            self.client.close()
        if self._owns_ledger and self._ledger is not None:
            self._ledger.close()

    # ------------------------------------------------------------------ run
    def run(
        self,
        project_id: str,
        zip_path: str | Path,
        defects: list[Defect],
        run_dir: str | Path | None = None,
        resume: bool = False,
    ) -> RunSummary:
        project_id = validate_project_id(project_id)
        source = Path(zip_path)
        if not source.is_file():
            raise FileNotFoundError(f"source ZIP not found: {source}")
        source_sha = sha256_file(source)
        size = source.stat().st_size
        from policyguard_engine.core.code_workflow import MAX_UPLOAD

        if size > MAX_UPLOAD:
            limit_text = (f"{MAX_UPLOAD // (1024 * 1024)} MiB"
                          if MAX_UPLOAD % (1024 * 1024) == 0 else f"{MAX_UPLOAD} 字节")
            self.progress.log(f"警告：源码 ZIP {size} 字节，超过服务端源码上限 {limit_text}，上传可能 413。")

        if run_dir is not None:
            root = Path(run_dir)
        else:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            root = self.config.output_dir / f"{project_id}_{stamp}"
        root.mkdir(parents=True, exist_ok=True)
        if resume and not (root / "ledger.sqlite").exists():
            raise FileNotFoundError(f"resume requires an existing ledger: {root / 'ledger.sqlite'}")

        owned_ledger = self._ledger is None
        ledger = self._ledger or Ledger(root / "ledger.sqlite")
        self._ledger = ledger
        self._owns_ledger = self._owns_ledger or owned_ledger

        engine = getattr(self.config, "engine", "local")
        target = "local://engine" if engine == "local" else self.config.base_url
        summary = RunSummary(
            run_id=root.name,
            project_id=project_id,
            source_zip=str(source),
            source_sha256=source_sha,
            base_url=target,
            run_dir=str(root),
            started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            config={
                "workers": self.config.workers,
                "approval": self.config.approval,
                "taskTimeout": self.config.task_timeout,
                "retries": self.config.retries,
                "pollInitial": self.config.poll_initial,
                "pollMax": self.config.poll_max,
                "reuse": self.config.reuse,
                "engine": engine,
            },
        )
        self.progress.total = len(defects)
        self.progress.log(f"PolicyGuard agent: {target}  项目={project_id}  缺陷={len(defects)}")
        logger.info("run start project=%s defects=%d engine=%s target=%s run_dir=%s",
                    project_id, len(defects), engine, target, root)

        results: list[TaskOutcome | None] = [None] * len(defects)
        pending: list[tuple[int, str, Defect]] = []
        for index, defect in enumerate(defects):
            key = run_key(project_id, defect, source_sha)
            entry = ledger.get(key) if self.config.reuse else None
            reused = False
            if entry and entry.get("status") in _REUSABLE and entry.get("result_json"):
                try:
                    payload = json.loads(entry["result_json"])
                except (ValueError, TypeError):
                    payload = None
                package_dir = (payload or {}).get("packageDir")
                if payload and package_dir and Path(package_dir).is_dir():
                    outcome = TaskOutcome.from_dict(defect, payload)
                    outcome.status = entry["status"]
                    results[index] = outcome
                    self.progress.item(defect.defect_id, f"{outcome.status}(复用)", f"task={outcome.task_id or '-'}")
                    self._log_suggestion_progress(results)
                    reused = True
            if not reused:
                pending.append((index, key, defect))

        if pending:
            health = self.client.health()
            self.progress.log(f"服务探活成功（probe={health.get('probeStatus')}）")
            upload = self.client.upload_project(project_id, source)
            summary.upload = upload
            self.progress.log(f"源码已上传，项目 ID={upload.get('projectId')}")
            self.progress.log(f"开始处理 {len(pending)} 条新任务，并发 {min(self.config.workers, len(pending))}")
            interrupted = False
            with ThreadPoolExecutor(max_workers=min(self.config.workers, len(pending))) as pool:
                futures = {
                    pool.submit(self._run_one, key, defect, project_id, root, source_sha): (index, defect)
                    for index, key, defect in pending
                }
                try:
                    for future in as_completed(futures):
                        index, defect = futures[future]
                        try:
                            outcome = future.result()
                        except Exception as exc:  # keep the batch alive
                            outcome = TaskOutcome(
                                defect=defect, status="ERROR", error_kind="unexpected",
                                error_message=f"{type(exc).__name__}: {exc}",
                            )
                        results[index] = outcome
                        extra = f"task={outcome.task_id}" if outcome.task_id else ""
                        self.progress.item(defect.defect_id, outcome.status, extra)
                        self._log_suggestion_progress(results)
                except KeyboardInterrupt:
                    interrupted = True
                    self._cancel.set()
                    self.cancel_all()
                    pool.shutdown(wait=False, cancel_futures=True)
                    raise
                finally:
                    if not interrupted:
                        self._cancel.clear()
            summary.outcomes = [item for item in results if item is not None]
        else:
            summary.outcomes = [item for item in results if item is not None]

        summary.finished_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        summary.finalize()

        note = None
        if self.advisor and self.advisor.enabled:
            self.progress.log("调用模型审核（可选）…")
            note = self.advisor.review(summary.to_dict())
        md_path, json_path = write_report(summary, root, advisor_note=note)
        self.progress.log(f"完成：{summary.counts}")
        self.progress.log(f"报告：{md_path}")
        self.progress.log(f"JSON：{json_path}")
        logger.info("run finished project=%s counts=%s", project_id, summary.counts)
        return summary

    # ------------------------------------------------------------ one defect
    def _run_one(self, key: str, defect: Defect, project_id: str, root: Path, source_sha: str) -> TaskOutcome:
        ledger = self._ledger
        if ledger is None:
            raise RuntimeError("ledger is not initialized")
        attempts = 0
        last_error = ""
        while True:
            if self._cancel.is_set():
                return TaskOutcome(defect=defect, status="CANCELED")
            attempts += 1
            try:
                created = self.client.create_task(project_id, defect.to_payload())
            except PolicyGuardError as exc:
                last_error = exc.message
                if exc.retryable and attempts <= self.config.retries:
                    logger.info("%s create retry %d after retryable error: %s", defect.defect_id, attempts, exc.message)
                    time.sleep(min(self.config.poll_max, self.config.poll_initial * (2 ** attempts)))
                    continue
                kind = "transport" if isinstance(exc, TransportError) else "rejected"
                return TaskOutcome(
                    defect=defect, status="FAILED", attempts=attempts,
                    error_kind=kind, error_message=exc.message,
                    suggestion="任务创建被拒绝，按错误信息修正输入或网络后重试。",
                )

            task_id = created["taskId"]
            with self._running_lock:
                self._running[task_id] = defect
            try:
                ledger.upsert(
                    key, project_id, defect, task_id=task_id, status="RUNNING", attempts=attempts
                )
                deadline = time.monotonic() + self.config.task_timeout
                delay = self.config.poll_initial
                while True:
                    if self._cancel.is_set():
                        self._safe_cancel(task_id)
                        return TaskOutcome(defect=defect, task_id=task_id, status="CANCELED", attempts=attempts)
                    try:
                        status = self.client.task_status(task_id)
                    except PolicyGuardError as exc:
                        if exc.retryable and time.monotonic() < deadline:
                            logger.info("%s status retry after retryable error: %s", defect.defect_id, exc.message)
                            time.sleep(delay)
                            delay = min(self.config.poll_max, delay * 2)
                            continue
                        return TaskOutcome(
                            defect=defect, task_id=task_id, status="ERROR", attempts=attempts,
                            error_kind="status", error_message=exc.message,
                        )
                    state = status.get("status")
                    if state in {"PENDING", "RUNNING"}:
                        self._report_progress(defect, task_id, state)
                    if state == "SUCCESS":
                        return self._collect(key, defect, project_id, status, root, task_id, attempts, ledger)
                    if state == "FAILED":
                        message = status.get("message", "") or ""
                        kind, retryable, suggestion = classify_failure(message)
                        decision = self.failure_policy.decide(kind, retryable, attempts)
                        if decision.action == "retry":
                            self.progress.log(
                                f"  {defect.defect_id} 第 {attempts} 次失败：{message}；{decision.reason}"
                            )
                            logger.info("%s attempt %d failed: %s; %s", defect.defect_id, attempts, message, decision.reason)
                            ledger.upsert(
                                key, project_id, defect, task_id=task_id,
                                status="FAILED", attempts=attempts,
                            )
                            time.sleep(min(self.config.poll_max, self.config.poll_initial * (2 ** attempts)))
                            break
                        outcome = TaskOutcome(
                            defect=defect, task_id=task_id, status="FAILED", attempts=attempts,
                            error_kind=kind, error_message=message, suggestion=suggestion,
                        )
                        ledger.upsert(
                            key, project_id, defect, task_id=task_id, status="FAILED", attempts=attempts,
                            result_json=json.dumps(outcome.to_dict(), ensure_ascii=False),
                        )
                        return outcome
                    if state == "CANCELED":
                        return TaskOutcome(defect=defect, task_id=task_id, status="CANCELED", attempts=attempts)
                    if time.monotonic() >= deadline:
                        self._safe_cancel(task_id)
                        ledger.upsert(
                            key, project_id, defect, task_id=task_id, status="TIMEOUT", attempts=attempts
                        )
                        return TaskOutcome(
                            defect=defect, task_id=task_id, status="TIMEOUT", attempts=attempts,
                            error_kind="timeout", error_message=last_error or "客户端轮询超时",
                            suggestion="已尝试取消任务；可提高 task_timeout 或稍后恢复运行。",
                        )
                    time.sleep(delay)
                    delay = min(self.config.poll_max, delay * 2)
            finally:
                self._progress_seen.pop(task_id, None)
                with self._running_lock:
                    self._running.pop(task_id, None)

    def _log_suggestion_progress(self, results: list[TaskOutcome | None]) -> None:
        """Report how many vulnerability config suggestions have completed so far."""
        total = len(results)
        counts: dict[str, int] = {}
        generated = 0
        for item in results:
            if item is None:
                continue
            counts[item.status] = counts.get(item.status, 0) + 1
            if item.status in {"SUCCESS", "AWAITING_APPROVAL", "TEMPLATE"}:
                generated += 1
        detail = "，".join(f"{name} {value}" for name, value in sorted(counts.items()))
        self.progress.log(f"  已完成 {generated}/{total} 个漏洞代码配置建议（{detail}）")

    def _report_progress(self, defect: Defect, task_id: str, state: str) -> None:
        """Best-effort stage progress from the tool; log only when stage/percent changes."""
        try:
            payload = self.client.task_progress(task_id)
        except PolicyGuardError:
            return
        progress = payload.get("progress") if isinstance(payload, dict) else None
        if not isinstance(progress, dict):
            return
        key = (str(progress.get("stage") or ""), progress.get("percent"))
        with self._running_lock:
            if self._progress_seen.get(task_id) == key:
                return
            self._progress_seen[task_id] = key
        label = str(progress.get("stageLabel") or progress.get("stage") or "")
        detail = str(progress.get("detail") or "")
        self.progress.log(f"  {defect.defect_id} {state} · {label} {progress.get('percent')}% {detail}".rstrip())

    # --------------------------------------------------------------- collect
    def _collect(self, key: str, defect: Defect, project_id: str, status: JsonDict, root: Path,
                 task_id: str, attempts: int, ledger: Ledger) -> TaskOutcome:
        data = status.get("data") or {}
        generation = data.get("generationStatus")
        deployable = data.get("deployable")
        missing = list(data.get("missingFields") or [])
        validation = dict(data.get("validation") or {})
        products = list(data.get("products") or [])

        package_dir = root / "packages" / defect.defect_id
        zip_path = root / "packages" / f"{task_id}.zip"
        report_path = None
        visual_report_path = None
        visual_report_pdf_path = None
        try:
            self.client.download_package(task_id, zip_path)
            augment_package_zip(zip_path)
            safe_extract(zip_path, package_dir)
            try:
                if not (package_dir / "防护报告.pdf").is_file():
                    write_package_pdf(package_dir)
            except Exception as exc:
                logger.warning("package PDF generation failed for %s: %s", defect.defect_id, exc)
            info = inspect_package(package_dir)
            report_path = info.get("reportPath")
            visual_report_path = info.get("visualReportPath")
            visual_report_pdf_path = info.get("visualReportPdfPath")
        except Exception as exc:
            logger.warning("package collection failed for %s: %s", defect.defect_id, exc)
            outcome = TaskOutcome(
                defect=defect, task_id=task_id, status="ERROR", attempts=attempts,
                generation_status=generation, deployable=deployable, missing_fields=missing,
                validation=validation, products=products,
                error_kind="package", error_message=f"任务成功但取包/解压失败：{type(exc).__name__}: {exc}",
                suggestion="检查磁盘空间与包完整性，可恢复运行重取。",
            )
            ledger.upsert(
                key, project_id, defect, task_id=task_id, status="ERROR", attempts=attempts,
                result_json=json.dumps(outcome.to_dict(), ensure_ascii=False),
            )
            return outcome

        status_name = "TEMPLATE" if generation == "TEMPLATE" else "SUCCESS"
        approval = self.approval_policy.requires_approval(deployable)
        if approval and status_name == "SUCCESS":
            status_name = "AWAITING_APPROVAL"
        outcome = TaskOutcome(
            defect=defect,
            task_id=task_id,
            status=status_name,
            generation_status=generation,
            deployable=deployable,
            missing_fields=missing,
            validation=validation,
            products=products,
            package_dir=str(package_dir),
            report_path=report_path,
            visual_report_path=visual_report_path,
            visual_report_pdf_path=visual_report_pdf_path,
            attempts=attempts,
            approval_required=approval,
        )
        ledger.upsert(
            key, project_id, defect, task_id=task_id, status=status_name,
            package_dir=str(package_dir), attempts=attempts,
            result_json=json.dumps(outcome.to_dict(), ensure_ascii=False),
        )
        return outcome

    # --------------------------------------------------------------- cancel
    def _safe_cancel(self, task_id: str) -> None:
        try:
            self.client.cancel_task(task_id)
        except Exception:
            pass

    def cancel_all(self) -> None:
        with self._running_lock:
            task_ids = list(self._running)
        logger.info("cancelling %d running task(s)", len(task_ids))
        for task_id in task_ids:
            self._safe_cancel(task_id)
