"""A local contract-compatible PolicyGuard stub for tests and `pg-agent demo`.

Implements the same five integration endpoints and package layout so the agent
can be exercised offline. It is intentionally small and never used in production.
"""

from __future__ import annotations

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
