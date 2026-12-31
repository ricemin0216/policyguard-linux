"""A local contract-compatible PolicyGuard stub for tests and `pg-agent demo`.

Implements the same five integration endpoints and package layout so the agent
can be exercised offline. It is intentionally small and never used in production.
"""

from __future__ import annotations

import hashlib
import io
import json
import threading
import time
import uuid
import zipfile
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import cast
from urllib.parse import urlparse

from policyguard_engine.core.visual_report import VISUAL_REPORT_FILENAME, visual_report_html

from .multipart import parse_multipart
from .report_pdf import VISUAL_REPORT_PDF_FILENAME, visual_report_pdf
from .type_aliases import JsonDict


def _json_bytes(payload: JsonDict) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


class StubState:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.projects: dict[str, JsonDict] = {}
        self.tasks: dict[str, JsonDict] = {}
        self.attempts: dict[tuple[str, str], int] = {}
        self.v2_archives: dict[str, JsonDict] = {}
        self.v2_packages: dict[str, JsonDict] = {}
        self.v2_batches: dict[str, JsonDict] = {}
        self.v2_idem: dict[tuple[str, str], str] = {}

    def create_task(self, project_id: str, defect: JsonDict) -> JsonDict:
        with self.lock:
            task_id = "T" + uuid.uuid4().hex[:12]
            key = (project_id, defect["defectId"])
            attempt = self.attempts.get(key, 0) + 1
            self.attempts[key] = attempt
            self.tasks[task_id] = {
                "id": task_id,
                "project": project_id,
                "defect": defect,
                "attempt": attempt,
                "created": time.monotonic(),
                "status": "PENDING",
                "canceled": False,
                "final": None,
            }
            return self.tasks[task_id]

    def _finalize(self, task: JsonDict) -> JsonDict | None:
        if task["final"]:
            return cast(JsonDict, task["final"])
        defect = task["defect"]
        rule = (defect.get("ruleName") or "").upper()
        cwe = (defect.get("cweId") or "").upper()
        if "UNSUPPORTED" in rule or cwe == "CWE-9999":
            task["final"] = {
                "status": "FAILED",
                "message": "UNSUPPORTED_DEFECT_TYPE: 当前缺陷没有有效的防护策略映射",
                "data": {},
            }
        elif "FLAKY" in rule and task["attempt"] == 1:
            task["final"] = {
                "status": "FAILED",
                "message": "EXECUTION_TIMEOUT: simulated transient timeout",
                "data": {},
            }
        elif "HANG" in rule:
            task["final"] = None  # never finishes
        elif "TEMPLATE" in rule:
            task["final"] = {
                "status": "SUCCESS",
                "message": "",
                "data": {
                    "generationStatus": "TEMPLATE",
                    "deployable": False,
                    "missingFields": ["targetBaseUrl", "targetPath"],
                    "validation": {
                        "integrityPassed": True,
                        "conflictFree": True,
                        "scope": "structure_and_conflicts_only",
                    },
                    "products": [
                        {"name": "modsecurity", "status": "TEMPLATE"},
                        {"name": "apisix", "status": "TEMPLATE"},
                        {"name": "openrasp", "status": "TEMPLATE"},
                    ],
                },
            }
        else:
            task["final"] = {
                "status": "SUCCESS",
                "message": "",
                "data": {
                    "generationStatus": "SUCCESS",
                    "deployable": True,
                    "missingFields": [],
                    "validation": {
                        "integrityPassed": True,
                        "conflictFree": True,
                        "scope": "structure_and_conflicts_only",
                    },
                    "products": [
                        {"name": "modsecurity", "status": "SUPPORTED"},
                        {"name": "apisix", "status": "SUPPORTED"},
                        {"name": "openrasp", "status": "SUPPORTED"},
                    ],
                },
            }
        return cast(JsonDict | None, task["final"])

    def status(self, task_id: str) -> JsonDict | None:
        with self.lock:
            task = self.tasks.get(task_id)
            if not task:
                return None
            if task["canceled"]:
                return {"status": "CANCELED", "message": "", "data": {}}
            elapsed = time.monotonic() - task["created"]
            if elapsed >= 0.35:
                final = self._finalize(task)
                if final is None:
                    return {"status": "RUNNING", "message": "", "data": {}}
                return final
            if elapsed >= 0.12:
                return {"status": "RUNNING", "message": "", "data": {}}
            return {"status": "PENDING", "message": "", "data": {}}

    def progress(self, task_id: str) -> JsonDict | None:
        status = self.status(task_id)
        if status is None:
            return None
        state = str(status["status"])
        stage = {"PENDING": "queued", "RUNNING": "prepare", "SUCCESS": "done",
                 "FAILED": "failed", "CANCELED": "canceled"}.get(state, "queued")
        labels = {"queued": "排队中", "prepare": "准备缺陷上下文", "done": "完成",
                  "failed": "失败", "canceled": "已取消"}
        steps = {"queued": 0, "prepare": 1, "done": 4, "failed": 1, "canceled": 0}
        step = steps[stage]
        return {"taskId": task_id, "status": state,
                "progress": {"stage": stage, "stageLabel": labels[stage], "step": step,
                             "totalSteps": 4, "percent": step * 25, "detail": "stub progress",
                             "startedAt": None if stage == "queued" else "2026-01-01T00:00:00+00:00",
                             "updatedAt": "2026-01-01T00:00:00+00:00",
                             "finishedAt": None if stage not in {"done", "failed", "canceled"}
                             else "2026-01-01T00:00:01+00:00",
                             "queuePosition": 1 if stage == "queued" else None,
                             "elapsedSeconds": None}}

    def project_progress(self, project_id: str) -> JsonDict | None:
        with self.lock:
            if project_id not in self.projects:
                return None
            task_ids = [task_id for task_id, task in self.tasks.items() if task["project"] == project_id]
        counts = {"PENDING": 0, "RUNNING": 0, "SUCCESS": 0, "FAILED": 0, "CANCELED": 0}
        template = 0
        configuration = 0
        for task_id in task_ids:
            status = self.status(task_id)
            if status is None:
                continue
            state = str(status["status"])
            counts[state] = counts.get(state, 0) + 1
            if state == "SUCCESS":
                if (status.get("data") or {}).get("generationStatus") == "TEMPLATE":
                    template += 1
                else:
                    configuration += 1
        total = len(task_ids)
        completed = counts["SUCCESS"] + counts["FAILED"] + counts["CANCELED"]
        return {"projectId": project_id, "total": total, "completed": completed,
                "percent": int(round(completed * 100 / total)) if total else 0,
                "succeeded": counts["SUCCESS"], "template": template, "configuration": configuration,
                "failed": counts["FAILED"], "canceled": counts["CANCELED"],
                "pending": counts["PENDING"], "running": counts["RUNNING"],
                "updatedAt": "2026-01-01T00:00:00+00:00"}

    def package(self, task_id: str) -> bytes | None:
        with self.lock:
            task = self.tasks.get(task_id)
            if not task:
                return None
            status = self.status(task_id)
            if status is None:
                return None
            if status["status"] != "SUCCESS":
                return None
            defect = task["defect"]
            template = status["data"]["generationStatus"] == "TEMPLATE"
            return _build_package(defect, template)

    # ------------------------------------------------------------------ v2
    def v2_upload_project(self, project_id: str, payload: bytes) -> JsonDict:
        with self.lock:
            digest = hashlib.sha256(payload).hexdigest()
            archive_id = "src-" + digest[:16]
            self.v2_archives[archive_id] = {"projectId": project_id, "sha256": digest}
            self.projects[project_id] = {"name": "v2-source.zip", "size": len(payload)}
            return {"projectId": project_id, "sourceArchiveId": archive_id, "sha256": digest}

    def v2_upload_package(self, project_id: str, archive_id: str,
                          payload: bytes) -> tuple[int, JsonDict]:
        try:
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                raw: object = json.loads(archive.read("manifest.json").decode("utf-8-sig"))
        except Exception:
            return 400, {"code": "INVALID_HANDOFF", "message": "证据交接 ZIP 缺少有效 manifest.json"}
        if not isinstance(raw, dict):
            return 400, {"code": "INVALID_HANDOFF", "message": "manifest.json 必须是对象"}
        manifest = cast(JsonDict, raw)
        if manifest.get("format") != "cobot-verification-handoff" or manifest.get("schemaVersion") != "1.0":
            return 400, {"code": "INVALID_HANDOFF", "message": "不支持的证据交接清单格式"}
        evidence = manifest.get("evidence")
        if not isinstance(evidence, list):
            return 400, {"code": "INVALID_HANDOFF", "message": "evidence 必须是数组"}
        job_id = manifest.get("dynamicVerifyJobId")
        if not isinstance(job_id, str) or not job_id:
            return 400, {"code": "INVALID_HANDOFF", "message": "缺少 dynamicVerifyJobId"}
        digest = hashlib.sha256(payload).hexdigest()
        with self.lock:
            archive_info = self.v2_archives.get(archive_id)
            if archive_info is None:
                return 404, {"code": "NOT_FOUND", "message": "源码快照不存在或不属于该项目"}
            if (manifest.get("projectId") != project_id
                    or archive_info["projectId"] != project_id
                    or manifest.get("sourceArchiveSha256") != archive_info["sha256"]):
                return 409, {"code": "BINDING_CONFLICT", "message": "证据包与项目或源码快照绑定不一致"}
            package_id = "ev-" + digest[:16]
            defect_ids = [str(item.get("defectId")) for item in evidence if isinstance(item, dict)]
            self.v2_packages[package_id] = {
                "projectId": project_id, "sourceArchiveId": archive_id,
                "dynamicVerifyJobId": job_id, "sha256": digest, "defectIds": set(defect_ids),
            }
            return 200, {
                "projectId": project_id, "sourceArchiveId": archive_id,
                "verificationPackageId": package_id, "dynamicVerifyJobId": job_id,
                "sha256": digest, "evidenceCount": len(evidence),
            }

    def v2_create_batch(self, project_id: str, payload: object,
                        idempotency_key: str | None) -> tuple[int, JsonDict]:
        if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 128:
            return 400, {"code": "INVALID_REQUEST", "message": "Idempotency-Key 请求头必填（1-128 字符）"}
        if not isinstance(payload, dict):
            return 400, {"code": "INVALID_REQUEST", "message": "批次请求必须是 JSON 对象"}
        body = cast(JsonDict, payload)
        if set(body) != {"sourceArchiveId", "verificationPackageId", "dynamicVerifyJobId", "defects"}:
            return 400, {"code": "INVALID_REQUEST",
                         "message": "批次 JSON 字段必须为 sourceArchiveId/verificationPackageId/dynamicVerifyJobId/defects"}
        defects_raw = body.get("defects")
        if not isinstance(defects_raw, list) or not defects_raw or len(defects_raw) > 1000:
            return 400, {"code": "INVALID_REQUEST", "message": "defects 必须是 1-1000 条的数组"}
        defects: list[JsonDict] = []
        seen: set[str] = set()
        for item in defects_raw:
            if not isinstance(item, dict):
                return 400, {"code": "INVALID_REQUEST", "message": "defects 条目必须是对象"}
            defect = cast(JsonDict, item)
            for field in ("defectId", "filePath", "lineNum", "ruleName",
                          "dynamicVerificationCompleted", "dynamicVerificationResult"):
                if field not in defect:
                    return 400, {"code": "INVALID_REQUEST", "message": f"defect 缺少必填字段 {field}"}
            defect_id = str(defect.get("defectId") or "")
            if not defect_id or defect_id in seen:
                return 400, {"code": "INVALID_REQUEST", "message": "defectId 必须非空且唯一"}
            seen.add(defect_id)
            defects.append(defect)
        archive_id = str(body["sourceArchiveId"])
        package_id = str(body["verificationPackageId"])
        job_id = str(body["dynamicVerifyJobId"])
        request_hash = hashlib.sha256(json.dumps(body, ensure_ascii=False, sort_keys=True,
                                                 separators=(",", ":")).encode("utf-8")).hexdigest()
        with self.lock:
            archive_info = self.v2_archives.get(archive_id)
            package_info = self.v2_packages.get(package_id)
            if archive_info is None or archive_info["projectId"] != project_id:
                return 404, {"code": "NOT_FOUND", "message": "源码快照不存在或不属于该项目"}
            if (package_info is None or package_info["projectId"] != project_id
                    or package_info["sourceArchiveId"] != archive_id
                    or package_info["dynamicVerifyJobId"] != job_id):
                return 409, {"code": "BINDING_CONFLICT", "message": "源码快照、证据包与验证作业绑定不一致"}
            idem = (project_id, idempotency_key)
            existing_id = self.v2_idem.get(idem)
            if existing_id is not None:
                existing = self.v2_batches[existing_id]
                if existing["requestHash"] != request_hash:
                    return 409, {"code": "IDEMPOTENCY_CONFLICT", "message": "相同 Idempotency-Key 对应了不同的请求内容"}
                return 200, {"taskId": existing_id, "status": self._v2_state(existing)}
            task_id = "B" + uuid.uuid4().hex
            batch: JsonDict = {
                "taskId": task_id, "projectId": project_id, "sourceArchiveId": archive_id,
                "verificationPackageId": package_id, "dynamicVerifyJobId": job_id,
                "defects": defects, "requestHash": request_hash, "created": time.monotonic(),
                "cancelRequested": False, "final": None,
                "evidenceDefects": package_info["defectIds"], "packageBytes": None,
            }
            self.v2_batches[task_id] = batch
            self.v2_idem[idem] = task_id
            return 202, {"taskId": task_id, "status": "PENDING"}

    def _v2_state(self, batch: JsonDict) -> str:
        if batch["final"] is not None:
            return str(cast(JsonDict, batch["final"])["status"])
        if batch["cancelRequested"]:
            self._v2_finalize(batch)
            return "CANCELED"
        if any("HANG" in str(item.get("ruleName") or "").upper()
               for item in cast(list[JsonDict], batch["defects"])):
            return "RUNNING"
        elapsed = time.monotonic() - float(batch["created"])
        if elapsed >= 0.3:
            self._v2_finalize(batch)
            return str(cast(JsonDict, batch["final"])["status"])
        return "RUNNING" if elapsed >= 0.12 else "PENDING"

    def _v2_finalize(self, batch: JsonDict) -> JsonDict:
        if batch["final"] is not None:
            return cast(JsonDict, batch["final"])
        defects = cast(list[JsonDict], batch["defects"])
        evidence_defects = cast(set[str], batch["evidenceDefects"])
        results: list[JsonDict] = []
        counts = {"SUCCESS": 0, "FAILED": 0, "SKIPPED": 0, "CANCELED": 0}
        for index, defect in enumerate(defects, 1):
            defect_id = str(defect.get("defectId"))
            if batch["cancelRequested"]:
                entry: JsonDict = {"defectId": defect_id, "status": "CANCELED",
                                   "error": {"code": "CANCELED", "message": "批次已取消"}}
            elif (defect.get("dynamicVerificationCompleted") is True
                  and defect.get("dynamicVerificationResult") == "TP"):
                if defect_id in evidence_defects:
                    inner = _v2_inner_policy(defect)
                    entry = {"defectId": defect_id, "status": "SUCCESS",
                             "artifact": {"path": f"policies/item-{index:04d}.zip",
                                          "sha256": hashlib.sha256(inner).hexdigest()}}
                else:
                    entry = {"defectId": defect_id, "status": "SKIPPED",
                             "error": {"code": "EVIDENCE_MISSING", "message": "本轮证据清单无此缺陷"}}
            else:
                entry = {"defectId": defect_id, "status": "SKIPPED",
                         "error": {"code": "NOT_ELIGIBLE", "message": "本轮动态验证结论不是 TP"}}
            counts[str(entry["status"])] += 1
            results.append(entry)
        succeeded = counts["SUCCESS"]
        total = len(defects)
        if batch["cancelRequested"]:
            status, message = "CANCELED", ""
        elif succeeded == 0:
            status = "FAILED"
            message = "无成功条目（failed %d，skipped %d，canceled %d）" % (
                counts["FAILED"], counts["SKIPPED"], counts["CANCELED"])
        elif succeeded == total:
            status, message = "SUCCESS", ""
        else:
            status = "PARTIAL_SUCCESS"
            message = "%d 条已生成，%d 条失败，%d 条跳过，%d 条取消" % (
                succeeded, counts["FAILED"], counts["SKIPPED"], counts["CANCELED"])
        expires = None
        if status in {"SUCCESS", "PARTIAL_SUCCESS"}:
            expires = datetime.fromtimestamp(time.time() + 7 * 24 * 3600, tz=timezone.utc).isoformat()
        batch["final"] = {
            "taskId": batch["taskId"], "status": status, "message": message,
            "data": {
                "projectId": batch["projectId"], "sourceArchiveId": batch["sourceArchiveId"],
                "verificationPackageId": batch["verificationPackageId"],
                "dynamicVerifyJobId": batch["dynamicVerifyJobId"],
                "cancellationRequested": bool(batch["cancelRequested"]),
                "packageAvailable": status in {"SUCCESS", "PARTIAL_SUCCESS"},
                "packageExpiresAt": expires,
                "progress": {"total": total, "processed": total, "succeeded": succeeded,
                             "failed": counts["FAILED"], "skipped": counts["SKIPPED"],
                             "canceled": counts["CANCELED"]},
                "results": results,
            },
        }
        return cast(JsonDict, batch["final"])

    def v2_status(self, task_id: str) -> JsonDict | None:
        with self.lock:
            batch = self.v2_batches.get(task_id)
            if batch is None:
                return None
            state = self._v2_state(batch)
            if state in {"PENDING", "RUNNING"}:
                total = len(cast(list[JsonDict], batch["defects"]))
                return {"taskId": task_id, "status": state, "message": "", "data": {
                    "projectId": batch["projectId"], "sourceArchiveId": batch["sourceArchiveId"],
                    "verificationPackageId": batch["verificationPackageId"],
                    "dynamicVerifyJobId": batch["dynamicVerifyJobId"],
                    "cancellationRequested": bool(batch["cancelRequested"]),
                    "packageAvailable": False, "packageExpiresAt": None,
                    "progress": {"total": total, "processed": 0, "succeeded": 0,
                                 "failed": 0, "skipped": 0, "canceled": 0}}}
            return cast(JsonDict, batch["final"])

    def v2_cancel(self, task_id: str) -> tuple[int, JsonDict]:
        with self.lock:
            batch = self.v2_batches.get(task_id)
            if batch is None:
                return 404, {"code": "NOT_FOUND", "message": "task not found"}
            state = self._v2_state(batch)
            if state in {"SUCCESS", "PARTIAL_SUCCESS", "FAILED"}:
                return 409, {"code": "INVALID_STATE", "message": "任务已结束，不能取消"}
            if state == "CANCELED":
                return 200, {"taskId": task_id, "status": "CANCELED", "cancellationRequested": True}
            batch["cancelRequested"] = True
            self._v2_finalize(batch)
            return 200, {"taskId": task_id, "status": "CANCELED", "cancellationRequested": True}

    def v2_package(self, task_id: str) -> tuple[int, bytes | JsonDict]:
        with self.lock:
            batch = self.v2_batches.get(task_id)
            if batch is None:
                return 404, {"code": "NOT_FOUND", "message": "task not found"}
            state = self._v2_state(batch)
            if state not in {"SUCCESS", "PARTIAL_SUCCESS"}:
                return 409, {"code": "PACKAGE_NOT_AVAILABLE", "message": "任务尚未成功完成，交付包不可下载"}
            cached = batch.get("packageBytes")
            if isinstance(cached, (bytes, bytearray)):
                return 200, bytes(cached)
            final = cast(JsonDict, batch["final"])
            manifest = {"format": "cobot-temp-protection-delivery", "schemaVersion": "1.0",
                        "taskId": task_id, "projectId": batch["projectId"],
                        "sourceArchiveId": batch["sourceArchiveId"],
                        "verificationPackageId": batch["verificationPackageId"],
                        "dynamicVerifyJobId": batch["dynamicVerifyJobId"],
                        "results": final["data"]["results"]}
            stream = io.BytesIO()
            with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
                for entry in cast(list[JsonDict], final["data"]["results"]):
                    if entry["status"] == "SUCCESS":
                        artifact = cast(JsonDict, entry["artifact"])
                        defect = next(item for item in cast(list[JsonDict], batch["defects"])
                                      if item.get("defectId") == entry["defectId"])
                        archive.writestr(str(artifact["path"]), _v2_inner_policy(defect))
            payload = stream.getvalue()
            batch["packageBytes"] = payload
            return 200, payload


def _v2_inner_policy(defect: JsonDict) -> bytes:
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("防护策略.json", json.dumps(
            [{"finding_id": str(defect.get("defectId")), "generation_status": "template"}],
            ensure_ascii=False))
    return stream.getvalue()


def _stub_visual_result(defect: JsonDict, template: bool) -> JsonDict:
    finding_id = str(defect.get("defectId") or "DEFECT")
    finding: JsonDict = {
        "finding_id": finding_id,
        "file": defect.get("filePath") or "unknown",
        "line": defect.get("lineNum"),
        "vuln_type": str(defect.get("ruleName") or ""),
        "severity": defect.get("severity"),
        "message": defect.get("ruleName"),
        "rule_id": defect.get("cweId") or defect.get("ruleName"),
    }
    validation: JsonDict = {
        "policy_id": finding_id, "integrity_passed": True, "conflict_free": True,
        "integrity_issues": [], "conflict_issues": [],
    }
    item: JsonDict = {
        "finding_id": finding_id,
        "finding": finding,
        "vulnerability_status": "candidate",
        "generation_status": "template" if template else "success",
        "deployable": not template,
        "missing_fields": ["target_base_url"] if template else [],
        "policy": {},
        "validation": validation,
        "rendered": {},
        "product_results": {},
    }
    return {
        "project_name": f"{finding['file']}:{finding.get('line') or '?'}",
        "revision": "stub-demo",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "findings_count": 1,
        "policies": [item],
        "warnings": ["离线 stub 演示包：仅用于验证 Agent 完整流程与报告展示，不代表真实规则引擎生成的防护策略。"],
        "combined_validation": validation,
    }


def _stub_visual_report(defect: JsonDict, template: bool) -> str:
    return visual_report_html(_stub_visual_result(defect, template))


def _build_package(defect: JsonDict, template: bool) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        report = [
            "# 防护报告",
            "",
            f"- 缺陷：{defect.get('defectId')}",
            f"- 文件：{defect.get('filePath')}:{defect.get('lineNum')}",
            f"- 类型：{defect.get('ruleName')} / {defect.get('cweId') or '未提供 CWE'}",
            f"- 生成状态：{'待绑定模板（TEMPLATE）' if template else '已生成（SUCCESS）'}",
            "",
            "结构完整性校验通过；本报告不证明实际拦截效果，加载前需人工验证业务范围。",
        ]
        archive.writestr("防护报告.md", "\n".join(report))
        stub_result = _stub_visual_result(defect, template)
        archive.writestr(VISUAL_REPORT_FILENAME, visual_report_html(stub_result))
        archive.writestr(VISUAL_REPORT_PDF_FILENAME, visual_report_pdf(stub_result))
        manifest = {
            "packageVersion": "stub-1",
            "defectId": defect.get("defectId"),
            "products": [
                {"name": "modsecurity", "status": "TEMPLATE" if template else "SUPPORTED"},
                {"name": "apisix", "status": "TEMPLATE" if template else "SUPPORTED"},
                {"name": "openrasp", "status": "TEMPLATE" if template else "SUPPORTED"},
            ],
        }
        archive.writestr("配置包清单.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        archive.writestr(
            "防护策略.json",
            json.dumps(
                {
                    "defectId": defect.get("defectId"),
                    "scope": "structure_and_conflicts_only",
                    "temporary": True,
                    "ttlHours": 72,
                },
                ensure_ascii=False,
                indent=2,
            ),
        )
        archive.writestr(
            "临时防护配置使用说明.txt",
            "本包仅用于临时隔离；加载、验收与撤回步骤见报告。Agent 不会自动下发。\n",
        )
        archive.writestr("modsecurity/rules.conf", "# stub rule\n")
        if template:
            archive.writestr(
                "templates/modsecurity.template.txt",
                "SecRule ... # 待绑定 targetBaseUrl/targetPath\n",
            )
    return buffer.getvalue()


class _Handler(BaseHTTPRequestHandler):
    server_version = "PolicyGuardStub/1.0"

    @property
    def state(self) -> StubState:
        return cast("StubServer", self.server).state

    def log_message(self, fmt: str, *args: object) -> None:  # silence
        pass

    # ------------------------------------------------------------- helpers
    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: JsonDict) -> None:
        self._send(status, _json_bytes(payload), "application/json; charset=utf-8")

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length)

    # --------------------------------------------------------------- routes
    def do_GET(self) -> None:
        path = urlparse(self.path).path
        parts = path.strip("/").split("/")
        # /api/v2/task/{id}/status|package
        if len(parts) == 5 and parts[:3] == ["api", "v2", "task"]:
            task_id, action = parts[3], parts[4]
            if action == "status":
                status = self.state.v2_status(task_id)
                if status is None:
                    self._json(404, {"code": "NOT_FOUND", "message": "task not found"})
                else:
                    self._json(200, status)
                return
            if action == "package":
                code, payload = self.state.v2_package(task_id)
                if code == 200 and isinstance(payload, (bytes, bytearray)):
                    self._send(200, bytes(payload), "application/zip")
                else:
                    self._json(code, payload if isinstance(payload, dict)
                               else {"code": "INTERNAL", "message": "package error"})
                return
        # /api/v1/task/{id}/status|package
        if len(parts) == 5 and parts[:3] == ["api", "v1", "task"]:
            task_id, action = parts[3], parts[4]
            if task_id == "__pg_agent_probe__":
                self._json(404, {"message": "probe"})
                return
            if action == "status":
                status = self.state.status(task_id)
                if status is None:
                    self._json(404, {"message": "task not found"})
                else:
                    self._json(200, status)
                return
            if action == "progress":
                progress = self.state.progress(task_id)
                if progress is None:
                    self._json(404, {"message": "task not found"})
                else:
                    self._json(200, progress)
                return
            if action == "package":
                data = self.state.package(task_id)
                if data is None:
                    status = self.state.status(task_id)
                    if status is None:
                        self._json(404, {"message": "task not found"})
                    else:
                        self._json(409, {"status": status["status"], "message": "package is not ready"})
                else:
                    self._send(200, data, "application/zip")
                return
        if len(parts) == 5 and parts[:3] == ["api", "v1", "project"] and parts[4] == "progress":
            progress = self.state.project_progress(parts[3])
            if progress is None:
                self._json(404, {"message": "project not found"})
            else:
                self._json(200, progress)
            return
        self._json(404, {"message": "not found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        parts = path.strip("/").split("/")
        if path == "/api/v2/project/upload":
            self._v2_upload()
            return
        if len(parts) == 5 and parts[:3] == ["api", "v2", "project"] and parts[4] == "verification-package":
            self._v2_package_upload(parts[3])
            return
        if len(parts) == 5 and parts[:3] == ["api", "v2", "task"]:
            task_or_project, action = parts[3], parts[4]
            if action == "create-batch":
                self._v2_create_batch(task_or_project)
                return
            if action == "cancel":
                code, payload = self.state.v2_cancel(task_or_project)
                self._json(code, payload)
                return
        if path == "/api/v1/project/upload":
            self._upload()
            return
        if len(parts) == 5 and parts[:3] == ["api", "v1", "task"]:
            project_id, action = parts[3], parts[4]
            if action == "create":
                self._create(project_id)
                return
            if action == "cancel":
                with self.state.lock:
                    task = self.state.tasks.get(project_id)
                    if task is None:
                        self._json(404, {"message": "task not found"})
                        return
                    if task["final"] is not None:
                        self._json(409, {"status": "SUCCESS", "message": "task already finished"})
                        return
                    task["canceled"] = True
                self._json(200, {"taskId": project_id, "status": "CANCELED"})
                return
        self._json(404, {"message": "not found"})

    def _v2_upload(self) -> None:
        try:
            fields, files = parse_multipart(self.headers.get("Content-Type", ""), self._read_body())
        except ValueError as exc:
            self._json(400, {"code": "INVALID_REQUEST", "message": str(exc)})
            return
        project_id = fields.get("externalProjectId", "").strip()
        if not project_id or "file" not in files:
            self._json(400, {"code": "INVALID_REQUEST", "message": "file and externalProjectId are required"})
            return
        _name, payload = files["file"]
        self._json(200, self.state.v2_upload_project(project_id, payload))

    def _v2_package_upload(self, project_id: str) -> None:
        try:
            fields, files = parse_multipart(self.headers.get("Content-Type", ""), self._read_body())
        except ValueError as exc:
            self._json(400, {"code": "INVALID_REQUEST", "message": str(exc)})
            return
        archive_id = fields.get("sourceArchiveId", "").strip()
        if not archive_id or "file" not in files:
            self._json(400, {"code": "INVALID_REQUEST", "message": "file and sourceArchiveId are required"})
            return
        _name, payload = files["file"]
        code, body = self.state.v2_upload_package(project_id, archive_id, payload)
        self._json(code, body)

    def _v2_create_batch(self, project_id: str) -> None:
        try:
            payload: object = json.loads(self._read_body().decode("utf-8-sig"))
        except (ValueError, UnicodeError):
            self._json(400, {"code": "INVALID_REQUEST", "message": "a single JSON object is required"})
            return
        code, body = self.state.v2_create_batch(project_id, payload, self.headers.get("Idempotency-Key"))
        self._json(code, body)

    def _upload(self) -> None:
        try:
            fields, files = parse_multipart(self.headers.get("Content-Type", ""), self._read_body())
        except ValueError as exc:
            self._json(400, {"message": str(exc)})
            return
        project_id = fields.get("externalProjectId", "").strip()
        if not project_id or "file" not in files:
            self._json(400, {"message": "file and externalProjectId are required"})
            return
        name, payload = files["file"]
        with self.state.lock:
            self.state.projects[project_id] = {"name": name, "size": len(payload)}
        self._json(200, {"projectId": project_id})

    def _create(self, project_id: str) -> None:
        try:
            defect = json.loads(self._read_body().decode("utf-8"))
        except (ValueError, UnicodeError):
            self._json(400, {"message": "a valid JSON object is required"})
            return
        if not isinstance(defect, dict):
            self._json(400, {"message": "a single JSON object is required"})
            return
        for field in ("defectId", "filePath", "lineNum", "ruleName"):
            if field not in defect:
                self._json(400, {"message": f"missing {field}"})
                return
        if not isinstance(defect["lineNum"], int) or defect["lineNum"] < 1:
            self._json(400, {"message": "lineNum must be a positive integer"})
            return
        with self.state.lock:
            if project_id not in self.state.projects:
                self._json(404, {"message": "project not found"})
                return
        task = self.state.create_task(project_id, defect)
        self._json(200, {"taskId": task["id"], "status": "PENDING"})


class StubServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int]) -> None:
        super().__init__(address, _Handler)
        self.state = StubState()


def start_stub(port: int = 0) -> tuple[StubServer, str, threading.Thread]:
    server = StubServer(("127.0.0.1", port))
    thread = threading.Thread(target=server.serve_forever, name="pg-agent-stub", daemon=True)
    thread.start()
    bound_host, actual_port = server.server_address[:2]
    host_text = bound_host.decode() if isinstance(bound_host, (bytes, bytearray)) else str(bound_host)
    return server, f"http://{host_text}:{actual_port}", thread


def stop_stub(server: StubServer) -> None:
    server.shutdown()
    server.server_close()
