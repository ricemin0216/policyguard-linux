"""Local HTTP API for the PolicyGuard agent (loopback only by default).

Exposes the same five integration routes the PolicyGuard service offers, backed by the
configured engine (engine=local runs the vendored engine in-process), plus convenience
routes: ``GET /healthz``, ``POST /api/v1/run`` (one-shot batch), ``POST /api/v1/scan``,
the 0.5.7 ``/api/v1/code/*`` scan → patches/revisions workflow,
``POST /api/v1/analyze/policy`` (strategy-analysis core delegated by the PolicyGuard
system, optional local/intranet LLM with deterministic baseline fallback),
``GET /api/v1/tools`` and ``POST /api/v1/tools/{name}``.

No third-party web framework is required: a threaded ``http.server`` from the standard
library keeps offline deployments dependency-free.
"""

from __future__ import annotations

import json
import logging
import ssl
import sys
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, TextIO, cast
from urllib.parse import parse_qs, quote, unquote, urlparse

from policyguard_engine.core import code_workflow
from policyguard_engine.core.patch_reports import REPORT_FILENAME
from policyguard_engine.core.visual_report import VISUAL_REPORT_FILENAME
from policyguard_engine.scanning import ScannerError

from .config import AgentConfig
from .errors import PolicyGuardError
from .logging_setup import configure_logging
from .local_workflow import (
    WorkflowError,
    finding_artifact,
    finding_visual_report,
    finding_visual_report_pdf,
    generate_patch,
    list_revisions,
    revision_download,
    revision_report,
    revision_visual_report,
    revision_visual_report_pdf,
    scan_code,
)
from .models import load_defects
from .multipart import MultipartStream
from .multipart import parse_multipart as _parse_multipart
from .orchestrator import Orchestrator
from .package import augment_package_zip
from .report_pdf import PDF_MEDIA_TYPE, VISUAL_REPORT_PDF_FILENAME
from .scan_scheduler import ScanQueueTimeout, ScanScheduler
from .serve_guard import ServeGuard
from .type_aliases import JsonDict

MAX_BODY = 120 * 1024 * 1024
MULTIPART_OVERHEAD = 1024 * 1024


def _multipart_body_limit() -> int:
    """Body budget for streamed multipart uploads: source bytes + description + form slack."""
    return code_workflow.MAX_UPLOAD + code_workflow.MAX_DESCRIPTION + MULTIPART_OVERHEAD

logger = logging.getLogger(__name__)


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class ApiState:
    def __init__(self, config: AgentConfig, work_dir: Path, stream: TextIO | None = None) -> None:
        from .tools import ToolRegistry

        self.config = config
        self.work_dir = Path(work_dir)
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.stream: TextIO | None = stream
        self.guard = ServeGuard.from_config(config)
        self.scan_scheduler = ScanScheduler(
            max_concurrency=int(getattr(config, "scan_max_concurrency", 0)) or None,
            queue_timeout_seconds=float(getattr(config, "scan_queue_timeout", 300.0)),
        )
        code_workflow.set_data_dir(Path(config.engine_data_dir).expanduser().resolve())
        self.tools = ToolRegistry(config, work_dir=self.work_dir / "mcp")
        self.client = self.tools.client

    @property
    def engine(self) -> str:
        return getattr(self.config, "engine", "local")

    def close(self) -> None:
        self.tools.close()
        code_workflow.set_data_dir(None)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PolicyGuardLocalAPI/0.1"
    _body_left: int | None = None

    @property
    def state(self) -> ApiState:
        return cast("LocalApiServer", self.server).state

    def log_message(self, fmt: str, *args: object) -> None:
        if getattr(self.server, "verbose", False):
            logger.info("http %s - %s", self.address_string(), fmt % args)

    # ------------------------------------------------------------- helpers
    def _send(self, status: int, body: bytes, content_type: str, filename: str | None = None,
              headers: dict[str, str] | None = None) -> None:
        close_after = False
        if self.command == "POST":
            unread = getattr(self, "_body_left", None)
            if unread is None and not getattr(self, "_body_consumed", False):
                pending = (self.headers.get("Content-Length") or "").strip()
                if pending and pending != "0":
                    try:
                        unread = int(pending)
                    except ValueError:
                        unread = -1
            if unread:
                # The request body was rejected or only partly read: close instead of
                # letting unread bytes corrupt the next keep-alive request.
                close_after = True
                self.close_connection = True
                if 0 < unread <= 1024 * 1024:
                    # Drain small unread bodies before replying so the peer reads the
                    # response instead of a connection reset (seen on Windows).
                    try:
                        self.rfile.read(unread)
                    except OSError:
                        pass
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        request_id = getattr(self, "_request_id", "")
        if request_id:
            self.send_header("X-Request-Id", request_id)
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
        if close_after:
            self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8")

    def _error(self, status: int, message: str) -> None:
        self._json(status, {"message": message})

    def _content_length(self) -> int:
        header = self.headers.get("Content-Length")
        try:
            length = int(header or 0)
        except ValueError as exc:
            raise ApiError(400, "invalid Content-Length") from exc
        if length < 0:
            raise ApiError(400, "invalid Content-Length")
        return length

    def _read_body(self) -> bytes:
        length = self._content_length()
        if length > MAX_BODY:
            self._body_left = length
            raise ApiError(413, "request body too large")
        self._body_consumed = True
        self._body_left = 0
        return self.rfile.read(length) if length else b""

    @contextmanager
    def _scratch_dir(self, prefix: str) -> Iterator[Path]:
        scratch = self.state.work_dir / "scratch"
        scratch.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix=prefix, dir=scratch) as temporary:
            yield Path(temporary)

    def _stream_multipart(self, tmp_dir: Path, *,
                          max_field_bytes: int = code_workflow.MAX_FILE
                          ) -> tuple[dict[str, str], dict[str, list[tuple[str, Path]]]]:
        """Spool a multipart body straight to ``tmp_dir`` instead of buffering it in memory."""
        length = self._content_length()
        if length > _multipart_body_limit():
            self._body_left = length
            raise ApiError(413, "request body too large")
        content_type = self.headers.get("Content-Type", "")
        try:
            reader = MultipartStream(content_type, self.rfile, length)
        except ValueError as exc:
            self._body_left = length
            raise ApiError(400, str(exc)) from exc
        self._body_left = length
        try:
            return reader.parse(tmp_dir, max_field_bytes=max_field_bytes)
        except ValueError as exc:
            raise ApiError(400, str(exc)) from exc
        finally:
            self._body_left = reader.remaining

    def _read_json(self) -> Any:
        raw = self._read_body()
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except (ValueError, UnicodeError) as exc:
            raise ApiError(400, "a valid JSON body is required") from exc

    def _dispatch(self, handler: Callable[[], None]) -> None:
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
            logger.exception("local API request failed: %s %s", self.command, getattr(self, "path", ""))
            self._error(500, f"{type(exc).__name__}: {exc}")

    # -------------------------------------------------------------- routes
    def _prepare(self, method: str) -> bool:
        self._body_consumed = False
        self._body_left = None
        self._request_id = (self.headers.get("X-Request-Id") or self.headers.get("X-DSH-Task-Id") or "").strip()[:128]
        self._parsed = urlparse(self.path)
        self._request_path = self._parsed.path.rstrip("/") or "/"
        return self._preflight(method)

    def _preflight(self, method: str) -> bool:
        """Apply HTTP bearer auth and route-bucket rate limiting before dispatch."""
        path = self._request_path
        guard = self.state.guard
        if not guard.authorized(self.headers.get("Authorization"), path):
            logger.warning("unauthorized request: %s %s from %s", method, path, self.client_address[0])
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
            logger.warning("rate limited: %s %s bucket=%s", method, path, limited["bucket"])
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

    def do_GET(self) -> None:
        if not self._prepare("GET"):
            return
        self._dispatch(self._get)

    def do_POST(self) -> None:
        if not self._prepare("POST"):
            return
        self._dispatch(self._post)

    def _get(self) -> None:
        path = self._request_path
        if path == "/healthz":
            self._health()
            return
        if path in ("/mcp", "/api/v1/mcp"):
            self._send(
                405,
                json.dumps({"message": "MCP endpoint is stateless HTTP JSON-RPC; POST to /mcp"}).encode("utf-8"),
                "application/json; charset=utf-8",
                headers={"Allow": "POST"},
            )
            return
        if path == "/api/v1/tools":
            self._json(200, {"tools": self.state.tools.specs()})
            return
        if path == "/api/v1/strategy-types":
            from .evaluation import strategy_types

            self._json(200, strategy_types())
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
                augment_package_zip(dest)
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
        revision = unquote(parts[6])
        if len(parts) == 8 and parts[7] == "download":
            path = revision_download(project_id, revision)
            self._send(200, path.read_bytes(), "application/zip", filename=f"policy-guard-{revision}.zip")
            return True
        if len(parts) == 8 and parts[7] == "report":
            path = revision_report(project_id, revision)
            self._send(200, path.read_bytes(), "text/markdown; charset=utf-8", filename=REPORT_FILENAME)
            return True
        if len(parts) == 8 and parts[7] == "visual-report":
            html = revision_visual_report(project_id, revision)
            self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", headers=self._visual_headers())
            return True
        if len(parts) == 8 and parts[7] == "visual-report.pdf":
            self._send_pdf(revision_visual_report_pdf(project_id, revision))
            return True
        if len(parts) == 10 and parts[7] == "findings" and parts[9] in (
            "report", "download", "visual-report", "visual-report.pdf"
        ):
            finding_id = unquote(parts[8])
            artifact = parts[9]
            if artifact == "visual-report":
                html = finding_visual_report(project_id, revision, finding_id)
                self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", headers=self._visual_headers())
                return True
            if artifact == "visual-report.pdf":
                self._send_pdf(finding_visual_report_pdf(project_id, revision, finding_id))
                return True
            path = finding_artifact(project_id, revision, finding_id, artifact)
            if artifact == "report":
                self._send(200, path.read_bytes(), "text/markdown; charset=utf-8", filename=REPORT_FILENAME)
            else:
                self._send(200, path.read_bytes(), "application/zip", filename=path.name)
            return True
        return False

    def _visual_headers(self) -> dict[str, str]:
        return {"Content-Disposition":
                "inline; filename=\"visual-report.html\"; filename*=UTF-8''" + quote(VISUAL_REPORT_FILENAME)}

    def _download_requested(self) -> bool:
        values = parse_qs(self._parsed.query).get("download") or []
        return any(value.strip().lower() in {"1", "true", "yes", "on"} for value in values)

    def _send_pdf(self, content: bytes) -> None:
        kind = "attachment" if self._download_requested() else "inline"
        disposition = (
            f'{kind}; filename="visual-report.pdf"; '
            f"filename*=UTF-8''{quote(VISUAL_REPORT_PDF_FILENAME)}"
        )
        self._send(200, content, PDF_MEDIA_TYPE, headers={"Content-Disposition": disposition})

    def _post(self) -> None:
        path = self._request_path
        if path in ("/mcp", "/api/v1/mcp"):
            self._mcp()
            return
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
        if path == "/api/v1/analyze/policy":
            self._analyze_policy()
            return
        if path == "/api/v1/analyze/policy/visual-report":
            self._analyze_policy_visual()
            return
        if path == "/api/v1/analyze/policy/visual-report.pdf":
            self._analyze_policy_visual_pdf()
            return
        if path == "/api/v1/evaluate":
            from .evaluation import evaluate_samples

            self._json(200, evaluate_samples())
            return
        if path == "/api/v1/policies/export":
            self._policies_export()
            return
        if path == "/api/v1/policies/generate":
            self._policies_generate()
            return
        if path == "/api/v1/policies/validate":
            self._policies_validate()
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
            "instanceId": getattr(self.state.config, "instance_id", ""),
            "scanScheduler": self.state.scan_scheduler.snapshot(),
            "pathSandbox": self.state.tools.path_guard.summary(),
            **health,
        }
        self._json(200 if health.get("alive") else 503, payload)

    def _upload(self) -> None:
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "multipart/form-data":
            raise ApiError(400, "multipart source zip is required")
        with self._scratch_dir("upload-") as temporary:
            fields, file_lists = self._stream_multipart(temporary)
            project_id = (fields.get("externalProjectId") or "").strip()
            if not project_id:
                raise ApiError(400, "externalProjectId is required")
            entries = file_lists.get("file", [])
            if not entries:
                raise ApiError(400, "one source zip is required")
            uploads = self.state.work_dir / "uploads"
            uploads.mkdir(parents=True, exist_ok=True)
            temp = uploads / f"{uuid.uuid4().hex}.zip"
            entries[-1][1].replace(temp)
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

    def _mcp_sse(self, responses: list[JsonDict]) -> None:
        body = "".join(
            "event: message\ndata: " + json.dumps(item, ensure_ascii=False) + "\n\n"
            for item in responses
        ).encode("utf-8")
        self._send(200, body, "text/event-stream; charset=utf-8", headers={"Cache-Control": "no-cache"})

    def _mcp(self) -> None:
        from .mcp_server import process_message

        payload = self._read_json()
        accepts_sse = "text/event-stream" in (self.headers.get("Accept") or "").lower() and (
            "application/json" not in (self.headers.get("Accept") or "").lower()
        )
        if isinstance(payload, list):
            if not payload:
                raise ApiError(400, "empty JSON-RPC batch")
            responses: list[JsonDict] = []
            for item in payload:
                response = process_message(self.state.tools, item)
                if response is not None:
                    responses.append(response)
            if not responses:
                self._send(202, b"", "application/json; charset=utf-8")
                return
            if accepts_sse:
                self._mcp_sse(responses)
            else:
                self._json(200, responses)
            return
        if not isinstance(payload, dict):
            raise ApiError(400, "JSON-RPC request must be an object or array")
        response = process_message(self.state.tools, payload)
        if response is None:
            self._send(202, b"", "application/json; charset=utf-8")
            return
        if accepts_sse:
            self._mcp_sse([response])
        else:
            self._json(200, response)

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
        with self._scratch_dir("code-scan-") as temporary:
            fields, file_lists = self._stream_multipart(temporary)
            uploaded = list(file_lists.get("files", [])) + list(file_lists.get("file", []))
            if not uploaded:
                raise ApiError(422, "请选择源码、ZIP 或漏洞 JSON 文件")
            documents = file_lists.get("description_file", [])
            if len(documents) > 1:
                raise ApiError(422, "每批代码只关联一份说明文件")
            description = None
            if documents and documents[0][0]:
                with documents[0][1].open("rb") as reader:
                    description = (documents[0][0], reader.read(code_workflow.MAX_DESCRIPTION + 1))
            try:
                with self.state.scan_scheduler.slot() as budget:
                    result = scan_code(
                        files=[(name or "source.zip", path) for name, path in uploaded],
                        description=description,
                        project_name=str(fields.get("project_name", "")).strip(),
                        target_base_url=str(fields.get("target_base_url", "")).strip(),
                        auto_generate=str(fields.get("auto_generate", "true")).strip().lower() != "false",
                        budget=budget,
                    )
            except ScanQueueTimeout as exc:
                raise WorkflowError(503, str(exc), code="scan_queue_timeout") from exc
        self._json(200, result)

    def _code_patches(self) -> None:
        payload = self._read_json()
        self._json(200, generate_patch(payload))

    def _read_analysis(self) -> tuple[JsonDict, JsonDict] | None:
        from .analysis import AnalysisFailure, analyze_policy

        payload = self._read_json()
        if not isinstance(payload, dict):
            raise ApiError(422, "a JSON object is required")
        try:
            result = analyze_policy(payload)
        except AnalysisFailure as exc:
            self._json(422, {"message": exc.message, "code": exc.code})
            return None
        except ValueError as exc:
            raise ApiError(422, str(exc)) from exc
        return payload, result

    def _analyze_policy(self) -> None:
        prepared = self._read_analysis()
        if prepared is None:
            return
        _payload, result = prepared
        self._json(200, result)

    def _analyze_policy_visual(self) -> None:
        from .analysis_report import analysis_visual_report

        prepared = self._read_analysis()
        if prepared is None:
            return
        payload, result = prepared
        html = analysis_visual_report(payload, result)
        self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", headers=self._visual_headers())

    def _analyze_policy_visual_pdf(self) -> None:
        from .analysis_report import analysis_pdf

        prepared = self._read_analysis()
        if prepared is None:
            return
        payload, result = prepared
        self._send_pdf(analysis_pdf(payload, result))

    def _policies_export(self) -> None:
        from .policies import DOCX_MEDIA_TYPE, build_policy_docx

        payload = self._read_json()
        if not isinstance(payload, dict):
            raise ApiError(422, "a JSON object is required")
        try:
            content, filename, _meta = build_policy_docx(payload)
        except ValueError as exc:
            raise ApiError(422, str(exc)) from exc
        disposition = (
            'attachment; filename="report.docx"; '
            f"filename*=UTF-8''{quote(filename)}"
        )
        self._send(200, content, DOCX_MEDIA_TYPE, headers={"Content-Disposition": disposition})

    def _policies_generate(self) -> None:
        from .policies import generate_policy_document

        payload = self._read_json()
        if not isinstance(payload, dict):
            raise ApiError(422, "a JSON object is required")
        try:
            result = generate_policy_document(payload)
        except ValueError as exc:
            raise ApiError(422, str(exc)) from exc
        self._json(200, result)

    def _policies_validate(self) -> None:
        from .policies import validate_policy_document

        payload = self._read_json()
        if not isinstance(payload, dict):
            raise ApiError(422, "a JSON object is required")
        try:
            result = validate_policy_document(payload)
        except ValueError as exc:
            raise ApiError(422, str(exc)) from exc
        self._json(200, result)

    def _scan(self) -> None:
        from .scan import scan_source

        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "multipart/form-data":
            raise ApiError(400, "multipart source zip is required")
        with self._scratch_dir("scan-") as temporary:
            fields, file_lists = self._stream_multipart(temporary)
            sources = file_lists.get("source", [])
            if not sources:
                raise ApiError(400, "source zip is required")
            stamp = uuid.uuid4().hex
            safe_name = Path(str(sources[-1][0]).replace("\\", "/")).name or "source.zip"
            source_path = temporary / f"{stamp}-{safe_name}"
            if source_path.suffix.lower() != ".zip":
                source_path = source_path.with_suffix(".zip")
            sources[-1][1].replace(source_path)
            description_path: Path | None = None
            descriptions = file_lists.get("description", [])
            if descriptions:
                desc_name = Path(str(descriptions[-1][0]).replace("\\", "/")).name or "description.txt"
                description_path = temporary / f"{stamp}-desc-{desc_name}"
                descriptions[-1][1].replace(description_path)
            elif fields.get("description"):
                description_path = temporary / f"{stamp}-description.txt"
                description_path.write_text(fields["description"], encoding="utf-8")
            budget: dict[str, Any] = {}
            field_budget = {
                "scan_timeout": ("timeout_seconds", float),
                "scan_rule_timeout": ("rule_timeout_seconds", float),
                "scan_max_file_bytes": ("max_file_bytes", int),
                "scan_jobs": ("jobs", int),
                "scan_max_findings": ("max_findings", int),
                "scan_memory_mb": ("memory_mb", int),
            }
            for field, (key, cast_value) in field_budget.items():
                raw = str(fields.get(field, "")).strip()
                if raw:
                    try:
                        budget[key] = cast_value(raw)
                    except ValueError as exc:
                        raise ApiError(400, f"invalid {field}") from exc
            include_tests = str(fields.get("scan_include_tests", "")).strip()
            if include_tests:
                budget["include_tests"] = include_tests.lower() in {"1", "true", "yes", "on"}
            try:
                with self.state.scan_scheduler.slot(budget or None) as effective_budget:
                    result = scan_source(source_path, description=description_path, budget=effective_budget)
            except ScanQueueTimeout as exc:
                raise WorkflowError(503, str(exc), code="scan_queue_timeout") from exc
        self._json(200, result)

    def _run(self) -> None:
        content_type = self.headers.get("Content-Type", "")
        if content_type.split(";")[0].strip().lower() != "multipart/form-data":
            raise ApiError(400, "multipart form-data is required (source zip + defects json)")
        with self._scratch_dir("run-") as temporary:
            fields, file_lists = self._stream_multipart(temporary)
            sources = file_lists.get("source", [])
            if not sources:
                raise ApiError(400, "source zip is required")
            stamp = uuid.uuid4().hex
            source_path = temporary / f"{stamp}-source.zip"
            sources[-1][1].replace(source_path)
            defects_path = temporary / f"{stamp}-defects.json"
            defects_files = file_lists.get("defects", [])
            if defects_files:
                if defects_files[-1][1].stat().st_size == 0:
                    raise ApiError(400, "defects json is required")
                defects_files[-1][1].replace(defects_path)
            else:
                defects_text = fields.get("defects", "")
                if not defects_text.strip():
                    raise ApiError(400, "defects json is required")
                defects_path.write_text(defects_text, encoding="utf-8")

            project_id = (fields.get("project_id") or fields.get("projectId") or f"api-{stamp[:8]}").strip()
            overrides: dict[str, Any] = {}
            if fields.get("workers"):
                overrides["workers"] = int(fields["workers"])
            if fields.get("approval"):
                overrides["approval"] = fields["approval"]
            if fields.get("task_timeout"):
                overrides["task_timeout"] = float(fields["task_timeout"])
            run_config = replace(self.state.config, **overrides) if overrides else self.state.config
            defects = load_defects(defects_path)
            orchestrator = Orchestrator(run_config, stream=self.state.stream)
            try:
                summary = orchestrator.run(
                    project_id=project_id, zip_path=source_path, defects=defects
                )
            finally:
                orchestrator.close()

        payload = summary.to_dict()
        payload["ok"] = True
        payload["summaryPath"] = str(Path(summary.run_dir) / "run_summary.json")
        self._json(200, payload)


class LocalApiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], state: ApiState, verbose: bool = False,
                 certfile: str | None = None, keyfile: str | None = None) -> None:
        super().__init__(address, _Handler)
        self.state = state
        self.verbose = verbose
        if certfile and keyfile:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certfile, keyfile)
            self.socket = context.wrap_socket(self.socket, server_side=True)


def start_local_api(config: AgentConfig, host: str = "127.0.0.1", port: int = 0,
                    work_dir: str | Path | None = None, stream: TextIO | None = None,
                    verbose: bool = False, certfile: str | Path | None = None,
                    keyfile: str | Path | None = None) -> tuple[LocalApiServer, str, threading.Thread]:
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
    bound_host, actual_port = server.server_address[:2]
    host_text = bound_host.decode() if isinstance(bound_host, (bytes, bytearray)) else str(bound_host)
    scheme = "https" if certfile and keyfile else "http"
    return server, f"{scheme}://{host_text}:{actual_port}", thread


def stop_local_api(server: LocalApiServer) -> None:
    server.shutdown()
    server.server_close()
    server.state.close()


def run_server(config: AgentConfig, host: str = "127.0.0.1", port: int = 27100, work_dir: str | Path | None = None,
               verbose: bool = False, certfile: str | Path | None = None,
               keyfile: str | Path | None = None) -> int:
    configure_logging()
    server, url, _thread = start_local_api(
        config, host=host, port=port, work_dir=work_dir, stream=sys.stderr, verbose=verbose,
        certfile=certfile, keyfile=keyfile,
    )
    scheme_note = "https" if certfile else "http"
    auth_note = "auth=bearer" if getattr(config, "serve_token", None) else "auth=off"
    print(
        f"PolicyGuard agent local API: {url}  (engine={getattr(config, 'engine', 'local')}, {scheme_note}, {auth_note})",
        flush=True,
    )
    print("按 Ctrl+C 停止服务", flush=True)
    logger.info("local API listening on %s (engine=%s, tls=%s, auth=%s)",
                url, getattr(config, "engine", "local"), scheme_note, auth_note)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop_local_api(server)
    return 0
