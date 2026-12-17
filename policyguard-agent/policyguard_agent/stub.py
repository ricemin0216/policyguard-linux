"""A local contract-compatible PolicyGuard stub for tests and `pg-agent demo`.

Implements the same five integration endpoints and package layout so the agent
can be exercised offline. It is intentionally small and never used in production.
"""

from __future__ import annotations

import io
import json
import re
import threading
import time
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse


def _json_bytes(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


def _parse_multipart(content_type: str, body: bytes) -> tuple[dict, dict]:
    match = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', content_type or "")
    if not match:
        raise ValueError("missing multipart boundary")
    boundary = (match.group(1) or match.group(2)).strip().encode("utf-8")
    delimiter = b"--" + boundary
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    for part in body.split(delimiter):
        if not part or part.strip() in (b"", b"--"):
            continue
        part = part.lstrip(b"\r\n")
        if part.endswith(b"\r\n"):
            part = part[:-2]
        if part.endswith(b"--"):
            part = part[:-2]
        if b"\r\n\r\n" not in part:
            continue
        head, data = part.split(b"\r\n\r\n", 1)
        headers: dict[str, str] = {}
        for line in head.split(b"\r\n"):
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
        disposition = headers.get("content-disposition", "")
        name = re.search(r'name="([^"]*)"', disposition)
        filename = re.search(r'filename="([^"]*)"', disposition)
        if not name:
            continue
        if filename:
            files[name.group(1)] = (filename.group(1), data)
        else:
            fields[name.group(1)] = data.decode("utf-8")
    return fields, files


class StubState:
    def __init__(self):
        self.lock = threading.RLock()
        self.projects: dict[str, dict] = {}
        self.tasks: dict[str, dict] = {}
        self.attempts: dict[tuple[str, str], int] = {}

    def create_task(self, project_id: str, defect: dict) -> dict:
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

    def _finalize(self, task: dict) -> dict:
        if task["final"]:
            return task["final"]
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
        return task["final"]

    def status(self, task_id: str) -> dict | None:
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

    def package(self, task_id: str) -> bytes | None:
        with self.lock:
            task = self.tasks.get(task_id)
            if not task:
                return None
            status = self.status(task_id)
            if status["status"] != "SUCCESS":
                return None
            defect = task["defect"]
            template = status["data"]["generationStatus"] == "TEMPLATE"
            return _build_package(defect, template)


def _build_package(defect: dict, template: bool) -> bytes:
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

    def log_message(self, fmt, *args):  # silence
        pass

    # ------------------------------------------------------------- helpers
    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict) -> None:
        self._send(status, _json_bytes(payload), "application/json; charset=utf-8")

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length)

    # --------------------------------------------------------------- routes
    def do_GET(self):
        path = urlparse(self.path).path
        parts = path.strip("/").split("/")
        # /api/v1/task/{id}/status|package
        if len(parts) == 5 and parts[:3] == ["api", "v1", "task"]:
            task_id, action = parts[3], parts[4]
            if task_id == "__pg_agent_probe__":
                self._json(404, {"message": "probe"})
                return
            if action == "status":
                status = self.server.state.status(task_id)
                if status is None:
                    self._json(404, {"message": "task not found"})
                else:
                    self._json(200, status)
                return
            if action == "package":
                data = self.server.state.package(task_id)
                if data is None:
                    status = self.server.state.status(task_id)
                    if status is None:
                        self._json(404, {"message": "task not found"})
                    else:
                        self._json(409, {"status": status["status"], "message": "package is not ready"})
                else:
                    self._send(200, data, "application/zip")
                return
        self._json(404, {"message": "not found"})

    def do_POST(self):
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
                with self.server.state.lock:
                    task = self.server.state.tasks.get(project_id)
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

    def _upload(self):
        try:
            fields, files = _parse_multipart(self.headers.get("Content-Type", ""), self._read_body())
        except ValueError as exc:
            self._json(400, {"message": str(exc)})
            return
        project_id = fields.get("externalProjectId", "").strip()
        if not project_id or "file" not in files:
            self._json(400, {"message": "file and externalProjectId are required"})
            return
        name, payload = files["file"]
        with self.server.state.lock:
            self.server.state.projects[project_id] = {"name": name, "size": len(payload)}
        self._json(200, {"projectId": project_id})

    def _create(self, project_id):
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
        with self.server.state.lock:
            if project_id not in self.server.state.projects:
                self._json(404, {"message": "project not found"})
                return
        task = self.server.state.create_task(project_id, defect)
        self._json(200, {"taskId": task["id"], "status": "PENDING"})


class StubServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address):
        super().__init__(address, _Handler)
        self.state = StubState()


def start_stub(port: int = 0) -> tuple[StubServer, str, threading.Thread]:
    server = StubServer(("127.0.0.1", port))
    thread = threading.Thread(target=server.serve_forever, name="pg-agent-stub", daemon=True)
    thread.start()
    host, actual_port = server.server_address[:2]
    return server, f"http://{host}:{actual_port}", thread


def stop_stub(server: StubServer) -> None:
    server.shutdown()
    server.server_close()
