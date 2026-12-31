"""Batch (v2) integration endpoints: immutable archives, evidence handoff, vulnerability lists."""

import hashlib
import json
import logging
import uuid

from fastapi import APIRouter, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.routing import APIRoute
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException

from app.core import integration_batch as batch
from app.core.code_workflow import MAX_UPLOAD
from app.core.integration_store import Store, integration_root
from app.models.integration import IntegrationError

_DEFAULT_CODES = {400: "INVALID_REQUEST", 404: "NOT_FOUND", 409: "CONFLICT", 413: "TOO_LARGE",
                  429: "BUSY", 500: "INTERNAL"}


class V2JSONResponse(JSONResponse):
    media_type = "application/json; charset=utf-8"


def _error(status, code, message):
    return V2JSONResponse({"code": code, "message": message}, status_code=status)


class IntegrationV2Route(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()
        upload = self.path.endswith("/project/upload")
        package = self.path.endswith("/verification-package")
        create = self.path.endswith("/create-batch")

        async def controlled(request):
            too_large = False
            limit = 0
            try:
                if request.query_params:
                    raise batch.V2Error(400, "INVALID_REQUEST", "query parameters are not accepted")
                limit = (MAX_UPLOAD + 1024 * 1024 if upload
                         else batch._max_evidence_bytes() + 1024 * 1024 if package
                         else batch.MAX_BATCH_BYTES if create else 0)
                length = request.headers.get("content-length")
                if length is not None:
                    try:
                        declared = int(length)
                    except ValueError:
                        raise batch.V2Error(400, "INVALID_REQUEST", "invalid Content-Length")
                    if declared < 0:
                        raise batch.V2Error(400, "INVALID_REQUEST", "invalid Content-Length")
                    if declared > limit:
                        raise batch.V2Error(413 if limit else 400, "TOO_LARGE" if limit else "INVALID_REQUEST",
                                            "request body too large" if limit else "request body is not accepted")
                if create and request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
                    raise batch.V2Error(400, "INVALID_REQUEST", "a single JSON object is required")
                receive = request._receive
                consumed = 0

                async def bounded_receive():
                    nonlocal consumed, too_large
                    message = await receive()
                    if message["type"] == "http.request":
                        consumed += len(message.get("body", b""))
                        if consumed > limit:
                            too_large = True
                            raise MultiPartException("request body too large")
                    return message

                request._receive = bounded_receive
                if not upload and not package and not create and await request.body():
                    raise batch.V2Error(400, "INVALID_REQUEST", "request body is not accepted")
                return await handler(request)
            except batch.V2Error as exc:
                response = _error(exc.http_status, exc.code, exc.message)
                if exc.headers:
                    response.headers.update(exc.headers)
                return response
            except IntegrationError as exc:
                return _error(exc.http_status, _DEFAULT_CODES.get(exc.http_status, "INTERNAL"), exc.message)
            except RequestValidationError as exc:
                message = "; ".join(".".join(str(p) for p in error["loc"]) + ": " + error["type"]
                                    for error in exc.errors())
                return _error(400, "INVALID_REQUEST", "invalid request: " + message)
            except (HTTPException, MultiPartException) as exc:
                status = 413 if too_large and limit else 400 if too_large else getattr(exc, "status_code", 400)
                return _error(status, "TOO_LARGE" if too_large else _DEFAULT_CODES.get(status, "INVALID_REQUEST"),
                              "request body too large" if too_large else str(getattr(exc, "detail", exc)))
            except Exception:
                logging.getLogger(__name__).exception("Integration v2 request failed")
                return _error(500, "INTERNAL", "internal tool error")
        return controlled


router = APIRouter(prefix="/api/v2", tags=["integration-v2"], route_class=IntegrationV2Route,
                   default_response_class=V2JSONResponse)


def store_for(request):
    coordinator = getattr(request.app.state, "integration_worker", None)
    return coordinator.store if coordinator else Store(integration_root())


def _invalid_constant(value):
    raise ValueError("non-finite JSON value")


async def _stream_upload(upload, destination, limit):
    digest = hashlib.sha256()
    size = 0
    with destination.open("wb") as stream:
        while True:
            chunk = await upload.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise batch.V2Error(413, "TOO_LARGE", "upload exceeds size limit")
            digest.update(chunk)
            stream.write(chunk)
    return digest.hexdigest()


@router.post("/project/upload")
async def upload_archive(request: Request):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "multipart/form-data":
        raise batch.V2Error(400, "INVALID_REQUEST", "multipart source zip is required")
    async with request.form(max_files=1, max_fields=2) as form:
        if len(form.getlist("file")) != 1 or not isinstance(form.get("file"), UploadFile):
            raise batch.V2Error(400, "INVALID_REQUEST", "one source zip is required")
        if len(form.getlist("externalProjectId")) != 1:
            raise batch.V2Error(400, "INVALID_REQUEST", "externalProjectId is required")
        external = form.get("externalProjectId")
        upload = form["file"]
        if not isinstance(external, str) or not external.strip():
            raise batch.V2Error(400, "INVALID_REQUEST", "externalProjectId is required")
        if not upload.filename or not upload.filename.lower().endswith(".zip"):
            raise batch.V2Error(400, "INVALID_REQUEST", "only source zip is accepted")
        store = store_for(request)
        staging = store.root / "uploads"
        staging.mkdir(exist_ok=True)
        temporary = staging / (uuid.uuid4().hex + ".tmp")
        try:
            sha256 = await _stream_upload(upload, temporary, MAX_UPLOAD)
            from starlette.concurrency import run_in_threadpool
            return await run_in_threadpool(batch.commit_archive, store, external, temporary, sha256)
        finally:
            temporary.unlink(missing_ok=True)


@router.post("/project/{projectId}/verification-package")
async def upload_verification_package(projectId: str, request: Request):
    if request.headers.get("content-type", "").split(";")[0].strip().lower() != "multipart/form-data":
        raise batch.V2Error(400, "INVALID_REQUEST", "multipart evidence zip is required")
    async with request.form(max_files=1, max_fields=2) as form:
        if len(form.getlist("file")) != 1 or not isinstance(form.get("file"), UploadFile):
            raise batch.V2Error(400, "INVALID_REQUEST", "one evidence zip is required")
        if len(form.getlist("sourceArchiveId")) != 1:
            raise batch.V2Error(400, "INVALID_REQUEST", "sourceArchiveId is required")
        archive_id = form.get("sourceArchiveId")
        upload = form["file"]
        if not isinstance(archive_id, str) or not archive_id.strip():
            raise batch.V2Error(400, "INVALID_REQUEST", "sourceArchiveId is required")
        if not upload.filename or not upload.filename.lower().endswith(".zip"):
            raise batch.V2Error(400, "INVALID_REQUEST", "only evidence zip is accepted")
        store = store_for(request)
        staging = store.root / "uploads"
        staging.mkdir(exist_ok=True)
        temporary = staging / (uuid.uuid4().hex + ".tmp")
        try:
            sha256 = await _stream_upload(upload, temporary, batch._max_evidence_bytes())
            from starlette.concurrency import run_in_threadpool
            return await run_in_threadpool(batch.register_verification_package, store, projectId,
                                           archive_id, temporary, sha256)
        finally:
            temporary.unlink(missing_ok=True)


@router.post("/task/{projectId}/create-batch")
async def create_batch(projectId: str, request: Request):
    key = request.headers.get("idempotency-key")
    raw = await request.body()
    try:
        payload = json.loads(raw, parse_constant=_invalid_constant)
    except (ValueError, UnicodeError):
        raise batch.V2Error(400, "INVALID_REQUEST", "a valid JSON object is required")
    status_code, body = batch.create_batch(store_for(request), projectId, payload, key)
    coordinator = getattr(request.app.state, "integration_worker", None)
    if coordinator is not None and status_code == 202:
        coordinator.notify()
    return V2JSONResponse(body, status_code=status_code)


@router.get("/task/{taskId}/status")
def status(taskId: str, request: Request):
    return batch.batch_status(store_for(request), taskId)


@router.get("/task/{taskId}/package")
def package(taskId: str, request: Request):
    path = batch.batch_package(store_for(request), taskId)
    return FileResponse(path, media_type="application/zip", filename=taskId + ".zip")


@router.post("/task/{taskId}/cancel")
def cancel(taskId: str, request: Request):
    status_code, body = batch.cancel_batch(store_for(request), taskId)
    return V2JSONResponse(body, status_code=status_code)
