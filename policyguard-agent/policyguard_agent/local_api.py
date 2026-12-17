"""Local HTTP API for the PolicyGuard agent (loopback only by default).

Exposes the same five integration routes the PolicyGuard service offers, backed by the
configured engine (engine=local runs the vendored engine in-process), plus convenience
routes: ``GET /healthz``, ``POST /api/v1/run`` (one-shot batch), ``GET /api/v1/tools`` and
``POST /api/v1/tools/{name}``.

No third-party web framework is required: a threaded ``http.server`` from the standard
library keeps offline deployments dependency-free.
"""

from __future__ import annotations

import json
import re
import sys
import threading
import time
import uuid
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from .errors import PolicyGuardError
from .models import load_defects
from .orchestrator import Orchestrator
from policyguard_engine.scanning import ScannerError

MAX_BODY = 120 * 1024 * 1024


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _parse_multipart(content_type: str, body: bytes) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
    match = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', content_type or "")
    if not match:
        raise ApiError(400, "missing multipart boundary")
    boundary = (match.group(1) or match.group(2)).strip().encode("utf-8")
    delimiter = b"--" + boundary
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    for part in body.split(delimiter):
        if not part or part.strip() in (b"", b"--"):
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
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
            fields[name.group(1)] = data.decode("utf-8", "replace")
    return fields, files


class ApiState:
    def __init__(self, config, work_dir: Path, stream=None):
        from .tools import ToolRegistry

        self.config = config
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.stream = stream
        self.tools = ToolRegistry(config, work_dir=self.work_dir / "mcp")
        self.client = self.tools.client

    @property
    def engine(self) -> str:
        return getattr(self.config, "engine", "remote")

    def close(self) -> None:
        self.tools.close()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PolicyGuardLocalAPI/0.1"

    @property
    def state(self) -> ApiState:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):  # keep stdout/stderr quiet; pass --verbose to see access logs
        if getattr(self.server, "verbose", False):
            super().log_message(fmt, *args)

    # ------------------------------------------------------------- helpers
    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if self.command == "POST" and not getattr(self, "_body_consumed", False):
            pending = (self.headers.get("Content-Length") or "").strip()
            if pending and pending != "0":
                # The request body was rejected without being read: close instead of
                # letting unread bytes corrupt the next keep-alive request.
                self.close_connection = True
                self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"message": message})

    def _read_body(self) -> bytes:
        header = self.headers.get("Content-Length")
        try:
            length = int(header or 0)
        except ValueError as exc:
            raise ApiError(400, "invalid Content-Length") from exc
        if length < 0:
            raise ApiError(400, "invalid Content-Length")
        if length > MAX_BODY:
            raise ApiError(413, "request body too large")
        self._body_consumed = True
        return self.rfile.read(length) if length else b""

    def _read_json(self):
        raw = self._read_body()
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeError) as exc:
            raise ApiError(400, "a valid JSON body is required") from exc

    def _dispatch(self, handler) -> None:
        try:
            handler()
        except ApiError as exc:
            self._error(exc.status, exc.message)
        except PolicyGuardError as exc:
            self._error(exc.status or 500, exc.message)
        except ScannerError as exc:
            self._json(422, {"message": exc.message, "code": exc.code})
        except FileNotFoundError as exc:
            self._error(404, str(exc))
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception as exc:  # keep the server alive
            self._error(500, f"{type(exc).__name__}: {exc}")

    # -------------------------------------------------------------- routes
    def do_GET(self):
        self._body_consumed = False
        self._dispatch(self._get)

    def do_POST(self):
        self._body_consumed = False
        self._dispatch(self._post)

    def _get(self) -> None:
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path == "/healthz":
            self._health()
            return
        if path == "/api/v1/tools":
            self._json(200, {"tools": self.state.tools.specs()})
            return
        parts = path.strip("/").split("/")
        if len(parts) == 5 and parts[:3] == ["api", "v1", "task"]:
            task_id, action = parts[3], parts[4]
            if action == "status":
                self._json(200, self.state.client.task_status(task_id))
                return
            if action == "package":
                dest = self.state.work_dir / "packages" / f"{task_id}.zip"
                self.state.client.download_package(task_id, dest)
                self._send(200, dest.read_bytes(), "application/zip")
                return
        self._error(404, "not found")

    def _post(self) -> None:
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path == "/api/v1/project/upload":
            self._upload()
            return
        if path == "/api/v1/run":
            self._run()
            return
        if path == "/api/v1/scan":
            self._scan()
            return
        if path.startswith("/api/v1/tools/"):
            self._tool(path[len("/api/v1/tools/"):])
            return
        parts = path.strip("/").split("/")
        if len(parts) == 5 and parts[:3] == ["api", "v1", "task"]:
            target, action = parts[3], parts[4]
            if action == "create":
                self._create(target)
                return
            if action == "cancel":
                self._json(200, self.state.client.cancel_task(target))
                return
        self._error(404, "not found")

    def _health(self) -> None:
        try:
            health = self.state.client.health()
        except Exception as exc:  # report unhealthy instead of crashing
            health = {"alive": False, "error": str(exc)}
        payload = {
            "status": "ok" if health.get("alive") else "error",
            "service": "policyguard-agent",
            "engine": self.state.engine,
            **health,
        }
        self._json(200 if health.get("alive") else 503, payload)

    def _upload(self) -> None:
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "multipart/form-data":
            raise ApiError(400, "multipart source zip is required")
        fields, files = _parse_multipart(content_type, self._read_body())
        project_id = (fields.get("externalProjectId") or "").strip()
        if not project_id:
            raise ApiError(400, "externalProjectId is required")
        if "file" not in files:
            raise ApiError(400, "one source zip is required")
        filename, payload = files["file"]
        uploads = self.state.work_dir / "uploads"
        uploads.mkdir(parents=True, exist_ok=True)
        temp = uploads / f"{uuid.uuid4().hex}.zip"
        temp.write_bytes(payload)
        try:
            result = self.state.client.upload_project(project_id, temp)
        finally:
            temp.unlink(missing_ok=True)
        self._json(200, result)

    def _create(self, project_id: str) -> None:
        defect = self._read_json()
        if not isinstance(defect, dict):
            raise ApiError(400, "a single JSON object is required")
        self._json(200, self.state.client.create_task(project_id, defect))

    def _tool(self, name: str) -> None:
        arguments = self._read_json()
        if not isinstance(arguments, dict):
            raise ApiError(400, "tool arguments must be a JSON object")
        self._json(200, self.state.tools.call(name, arguments))

    def _scan(self) -> None:
        from .scan import scan_source

        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "multipart/form-data":
            raise ApiError(400, "multipart source zip is required")
        fields, files = _parse_multipart(content_type, self._read_body())
        if "source" not in files:
            raise ApiError(400, "source zip is required")
        safe_name = Path(str(files["source"][0]).replace("\\", "/")).name or "source.zip"
        stamp = uuid.uuid4().hex
        scratch = self.state.work_dir / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        source_path = scratch / f"{stamp}-{safe_name}"
        if source_path.suffix.lower() != ".zip":
            source_path = source_path.with_suffix(".zip")
        description_path = None
        try:
            source_path.write_bytes(files["source"][1])
            if "description" in files:
                desc_name = Path(str(files["description"][0]).replace("\\", "/")).name or "description.txt"
                description_path = scratch / f"{stamp}-desc-{desc_name}"
                description_path.write_bytes(files["description"][1])
            elif fields.get("description"):
                description_path = scratch / f"{stamp}-description.txt"
                description_path.write_text(fields["description"], encoding="utf-8")
            result = scan_source(source_path, description=description_path)
        finally:
            source_path.unlink(missing_ok=True)
            if description_path is not None:
                description_path.unlink(missing_ok=True)
        self._json(200, result)

    def _run(self) -> None:
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "multipart/form-data":
            raise ApiError(400, "multipart form-data is required (source zip + defects json)")
        fields, files = _parse_multipart(content_type, self._read_body())
        if "source" not in files:
            raise ApiError(400, "source zip is required")
        if "defects" in files:
            defects_text = files["defects"][1].decode("utf-8-sig", "replace")
        else:
            defects_text = fields.get("defects", "")
        if not defects_text.strip():
            raise ApiError(400, "defects json is required")

        stamp = uuid.uuid4().hex
        scratch = self.state.work_dir / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        source_path = scratch / f"{stamp}-source.zip"
        defects_path = scratch / f"{stamp}-defects.json"
        source_path.write_bytes(files["source"][1])
        defects_path.write_text(defects_text, encoding="utf-8")

        project_id = (fields.get("project_id") or fields.get("projectId") or f"api-{stamp[:8]}").strip()
        overrides = {}
        if fields.get("workers"):
            overrides["workers"] = int(fields["workers"])
        if fields.get("approval"):
            overrides["approval"] = fields["approval"]
        if fields.get("task_timeout"):
            overrides["task_timeout"] = float(fields["task_timeout"])
        try:
            run_config = replace(self.state.config, **overrides) if overrides else self.state.config
            defects = load_defects(defects_path)
            orchestrator = Orchestrator(run_config, stream=self.state.stream)
            try:
                summary = orchestrator.run(
                    project_id=project_id, zip_path=source_path, defects=defects
                )
            finally:
                orchestrator.close()
        finally:
            source_path.unlink(missing_ok=True)
            defects_path.unlink(missing_ok=True)

        payload = summary.to_dict()
        payload["ok"] = True
        payload["summaryPath"] = str(Path(summary.run_dir) / "run_summary.json")
        self._json(200, payload)


class LocalApiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, state: ApiState, verbose: bool = False):
        super().__init__(address, _Handler)
        self.state = state
        self.verbose = verbose


def start_local_api(config, host: str = "127.0.0.1", port: int = 0, work_dir: str | Path | None = None,
                    stream=None, verbose: bool = False):
    work = Path(work_dir) if work_dir else Path(config.output_dir) / "api"
    state = ApiState(config, work, stream=stream)
    server = LocalApiServer((host, port), state, verbose=verbose)
    thread = threading.Thread(target=server.serve_forever, name="pg-local-api", daemon=True)
    thread.start()
    actual_host, actual_port = server.server_address[:2]
    return server, f"http://{actual_host}:{actual_port}", thread


def stop_local_api(server: LocalApiServer) -> None:
    server.shutdown()
    server.server_close()
    server.state.close()


def run_server(config, host: str = "127.0.0.1", port: int = 27100, work_dir: str | Path | None = None,
               verbose: bool = False) -> int:
    server, url, _thread = start_local_api(
        config, host=host, port=port, work_dir=work_dir, stream=sys.stderr, verbose=verbose
    )
    print(f"PolicyGuard agent local API: {url}  (engine={getattr(config, 'engine', 'remote')})", flush=True)
    print("按 Ctrl+C 停止服务", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop_local_api(server)
    return 0
