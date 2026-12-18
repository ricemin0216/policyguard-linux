"""Local HTTP API for the PolicyGuard agent (loopback only by default).

Exposes the same five integration routes the PolicyGuard service offers, backed by the
configured engine (engine=local runs the vendored engine in-process), plus convenience
routes: ``GET /healthz``, ``POST /api/v1/run`` (one-shot batch), ``POST /api/v1/scan``,
the 0.5.7 ``/api/v1/code/*`` scan → patches/revisions workflow, ``GET /api/v1/tools`` and
``POST /api/v1/tools/{name}``.

No third-party web framework is required: a threaded ``http.server`` from the standard
library keeps offline deployments dependency-free.
"""

from __future__ import annotations

import json
import re
import ssl
import sys
import threading
import time
import uuid
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

from policyguard_engine.core import code_workflow
from policyguard_engine.scanning import ScannerError

from .errors import PolicyGuardError
from .local_workflow import (
    REPORT_FILENAME,
    WorkflowError,
    finding_artifact,
    generate_patch,
    list_revisions,
    revision_download,
    revision_report,
    scan_code,
)
from .models import load_defects
from .orchestrator import Orchestrator
from .serve_guard import ServeGuard

MAX_BODY = 120 * 1024 * 1024


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _iter_multipart(content_type: str, body: bytes):
    """Yield (field_name, filename_or_None, data) for each multipart part (duplicates kept)."""
    match = re.search(r'boundary=(?:"([^"]+)"|([^;]+))', content_type or "")
    if not match:
        raise ApiError(400, "missing multipart boundary")
    boundary = (match.group(1) or match.group(2)).strip().encode("utf-8")
    delimiter = b"--" + boundary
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
        yield name.group(1), (filename.group(1) if filename else None), data


def _parse_multipart(content_type: str, body: bytes) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    for name, filename, data in _iter_multipart(content_type, body):
        if filename is not None:
            files[name] = (filename, data)
        else:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


def _parse_multipart_all(content_type: str, body: bytes):
    """Like ``_parse_multipart`` but preserves repeated file fields as lists."""
    fields: dict[str, str] = {}
    files: dict[str, list[tuple[str, bytes]]] = {}
    for name, filename, data in _iter_multipart(content_type, body):
        if filename is not None:
            files.setdefault(name, []).append((filename, data))
        else:
            fields[name] = data.decode("utf-8", "replace")
    return fields, files


class ApiState:
    def __init__(self, config, work_dir: Path, stream=None):
        from .tools import ToolRegistry

        self.config = config
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.stream = stream
        self.guard = ServeGuard.from_config(config)
        code_workflow.set_data_dir(Path(config.engine_data_dir).expanduser().resolve())
        self.tools = ToolRegistry(config, work_dir=self.work_dir / "mcp")
        self.client = self.tools.client

    @property
    def engine(self) -> str:
        return getattr(self.config, "engine", "remote")

    def close(self) -> None:
        self.tools.close()
        code_workflow.set_data_dir(None)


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
    def _send(self, status: int, body: bytes, content_type: str, filename: str | None = None,
              headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            try:
                filename.encode("ascii")
                disposition = f'attachment; filename="{filename}"'
            except UnicodeEncodeError:
                disposition = f"attachment; filename*=UTF-8''{quote(filename)}"
            self.send_header("Content-Disposition", disposition)
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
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
        except WorkflowError as exc:
            body = {"message": exc.message}
            if exc.code:
                body["code"] = exc.code
            self._json(exc.status, body)
        except FileNotFoundError as exc:
            self._error(404, str(exc))
        except ValueError as exc:
            self._error(400, str(exc))
        except Exception as exc:  # keep the server alive
            self._error(500, f"{type(exc).__name__}: {exc}")

    # -------------------------------------------------------------- routes
    def _preflight(self, method: str) -> bool:
        """Apply HTTP bearer auth and route-bucket rate limiting before dispatch."""
        path = urlparse(self.path).path.rstrip("/") or "/"
        guard = self.state.guard
        if not guard.authorized(self.headers.get("Authorization"), path):
            self._send(
                401,
                json.dumps({"message": "unauthorized"}).encode("utf-8"),
                "application/json; charset=utf-8",
                headers={"WWW-Authenticate": 'Bearer realm="policyguard-agent"'},
            )
            return False
        if path == "/healthz":
            return True
        limited = guard.check_rate(method, path)
        if limited is not None:
            payload = {
                "type": "RateLimited",
                "message": (
                    f"HTTP 请求触发速率限制（{limited['limit']} 次 / {limited['windowSeconds']}s），"
                    f"请 {limited['retryAfterSeconds']}s 后重试"
                ),
                **limited,
            }
            self._send(
                429,
                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                "application/json; charset=utf-8",
                headers={"Retry-After": str(max(1, int(limited["retryAfterSeconds"] + 0.999)))},
            )
            return False
        return True

    def do_GET(self):
        self._body_consumed = False
        if not self._preflight("GET"):
            return
        self._dispatch(self._get)

    def do_POST(self):
        self._body_consumed = False
        if not self._preflight("POST"):
            return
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
        if self._get_code(parts):
            return
        self._error(404, "not found")

    def _get_code(self, parts: list[str]) -> bool:
        if len(parts) < 6 or parts[:4] != ["api", "v1", "code", "projects"] or parts[5] != "revisions":
            return False
        project_id = unquote(parts[4])
        if len(parts) == 6:
            self._json(200, list_revisions(project_id))
            return True
        if parts[6] == "":
            return False
        revision = unquote(parts[6])
        if len(parts) == 8 and parts[7] == "download":
            path = revision_download(project_id, revision)
            self._send(200, path.read_bytes(), "application/zip", filename=f"policy-guard-{revision}.zip")
            return True
        if len(parts) == 8 and parts[7] == "report":
            path = revision_report(project_id, revision)
            self._send(200, path.read_bytes(), "text/markdown; charset=utf-8", filename=REPORT_FILENAME)
            return True
        if len(parts) == 10 and parts[7] == "findings" and parts[9] in ("report", "download"):
            finding_id = unquote(parts[8])
            artifact = parts[9]
            path = finding_artifact(project_id, revision, finding_id, artifact)
            if artifact == "report":
                self._send(200, path.read_bytes(), "text/markdown; charset=utf-8", filename=REPORT_FILENAME)
            else:
                self._send(200, path.read_bytes(), "application/zip", filename=path.name)
            return True
        return False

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
        if path == "/api/v1/code/scan":
            self._code_scan()
            return
        if path == "/api/v1/code/patches":
            self._code_patches()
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

    # ------------------------------------------------- 0.5.7 /api/v1/code/*
    def _code_scan(self) -> None:
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "multipart/form-data":
            raise ApiError(400, "multipart/form-data is required")
        fields, file_lists = _parse_multipart_all(content_type, self._read_body())
        uploaded = list(file_lists.get("files", [])) + list(file_lists.get("file", []))
        if not uploaded:
            raise ApiError(422, "请选择源码、ZIP 或漏洞 JSON 文件")
        documents = file_lists.get("description_file", [])
        if len(documents) > 1:
            raise ApiError(422, "每批代码只关联一份说明文件")
        description = (documents[0][0], documents[0][1]) if documents and documents[0][0] else None
        result = scan_code(
            files=[(name or "source.zip", data) for name, data in uploaded],
            description=description,
            project_name=str(fields.get("project_name", "")).strip(),
            target_base_url=str(fields.get("target_base_url", "")).strip(),
            auto_generate=str(fields.get("auto_generate", "true")).strip().lower() != "false",
        )
        self._json(200, result)

    def _code_patches(self) -> None:
        payload = self._read_json()
        self._json(200, generate_patch(payload))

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

    def __init__(self, address, state: ApiState, verbose: bool = False,
                 certfile: str | None = None, keyfile: str | None = None):
        super().__init__(address, _Handler)
        self.state = state
        self.verbose = verbose
        if certfile and keyfile:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile, keyfile)
            self.socket = context.wrap_socket(self.socket, server_side=True)


def start_local_api(config, host: str = "127.0.0.1", port: int = 0, work_dir: str | Path | None = None,
                    stream=None, verbose: bool = False, certfile: str | Path | None = None,
                    keyfile: str | Path | None = None):
    if bool(certfile) != bool(keyfile):
        raise ValueError("certfile and keyfile must be provided together")
    work = Path(work_dir) if work_dir else Path(config.output_dir) / "api"
    state = ApiState(config, work, stream=stream)
    server = LocalApiServer(
        (host, port), state, verbose=verbose,
        certfile=str(certfile) if certfile else None,
        keyfile=str(keyfile) if keyfile else None,
    )
    thread = threading.Thread(target=server.serve_forever, name="pg-local-api", daemon=True)
    thread.start()
    actual_host, actual_port = server.server_address[:2]
    scheme = "https" if certfile and keyfile else "http"
    return server, f"{scheme}://{actual_host}:{actual_port}", thread


def stop_local_api(server: LocalApiServer) -> None:
    server.shutdown()
    server.server_close()
    server.state.close()


def run_server(config, host: str = "127.0.0.1", port: int = 27100, work_dir: str | Path | None = None,
               verbose: bool = False, certfile: str | Path | None = None,
               keyfile: str | Path | None = None) -> int:
    server, url, _thread = start_local_api(
        config, host=host, port=port, work_dir=work_dir, stream=sys.stderr, verbose=verbose,
        certfile=certfile, keyfile=keyfile,
    )
    scheme_note = "https" if certfile else "http"
    auth_note = "auth=bearer" if getattr(config, "serve_token", None) else "auth=off"
    print(
        f"PolicyGuard agent local API: {url}  (engine={getattr(config, 'engine', 'remote')}, {scheme_note}, {auth_note})",
        flush=True,
    )
    print("按 Ctrl+C 停止服务", flush=True)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop_local_api(server)
    return 0
