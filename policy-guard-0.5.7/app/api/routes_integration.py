"""Trusted-network integration endpoints; legacy browser auth is unchanged."""

import logging
import json

from fastapi import APIRouter, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.routing import APIRoute
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException

from app.core.code_workflow import MAX_UPLOAD
from app.core.integration_projects import safe_member, upload_project
from app.core.integration_store import Store, integration_root
from app.models.integration import (CancelResponse, CreateTaskResponse, Defect, IntegrationError,
                                    ProjectProgressResponse, TaskProgressResponse, TaskStatusResponse,
                                    UploadResponse, ErrorResponse, TaskStateError)

MAX_DEFECT_BYTES = 1_000_000


class IntegrationJSONResponse(JSONResponse):
    media_type = 'application/json; charset=utf-8'


class IntegrationRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()
        upload = self.path.endswith('/project/upload')
        create = self.path.endswith('/create')

        async def controlled(request):
            too_large = False
            try:
                if request.query_params:
                    raise IntegrationError(400, 'query parameters are not accepted')
                limit = MAX_UPLOAD + 1024 * 1024 if upload else MAX_DEFECT_BYTES if create else 0
                length = request.headers.get('content-length')
                if length is not None:
                    try:
                        declared = int(length)
                    except ValueError:
                        raise IntegrationError(400, 'invalid Content-Length')
                    if declared < 0:
                        raise IntegrationError(400, 'invalid Content-Length')
                    if declared > limit:
                        raise IntegrationError(413 if limit else 400, 'request body too large' if limit else 'request body is not accepted')
                if create and request.headers.get('content-type', '').split(';')[0].strip().lower() != 'application/json':
                    raise IntegrationError(400, 'a single JSON object is required')
                receive = request._receive
                consumed = 0

                async def bounded_receive():
                    nonlocal consumed, too_large
                    message = await receive()
                    if message['type'] == 'http.request':
                        consumed += len(message.get('body', b''))
                        if consumed > limit:
                            too_large = True
                            # MultipartParser closes its temporary files for this exception.
                            raise MultiPartException('request body too large')
                    return message

                request._receive = bounded_receive
                if create:
                    def invalid_constant(value):
                        raise ValueError('non-finite JSON value')
                    try:
                        json.loads(await request.body(), parse_constant=invalid_constant)
                    except (ValueError, UnicodeError):
                        raise IntegrationError(400, 'a valid JSON object is required')
                if not upload and not create and await request.body():
                    raise IntegrationError(400, 'request body is not accepted')
                return await handler(request)
            except IntegrationError as exc:
                body = {'message': exc.message}
                if exc.status:
                    body['status'] = exc.status
                return IntegrationJSONResponse(body, status_code=exc.http_status)
            except RequestValidationError as exc:
                message = '; '.join('.'.join(str(p) for p in error['loc']) + ': ' + error['type']
                                    for error in exc.errors())
                return IntegrationJSONResponse({'message': 'invalid request: ' + message}, status_code=400)
            except (HTTPException, MultiPartException) as exc:
                status = 413 if too_large and limit else 400 if too_large else getattr(exc, 'status_code', 400)
                return IntegrationJSONResponse({'message': 'request body too large' if too_large else str(getattr(exc, 'detail', exc))}, status_code=status)
            except Exception:
                logging.getLogger(__name__).exception('Integration request failed')
                return IntegrationJSONResponse({'message': 'internal tool error'}, status_code=500)
        return controlled


router = APIRouter(prefix='/api/v1', tags=['integration'], route_class=IntegrationRoute,
                   default_response_class=IntegrationJSONResponse,
                   responses={code: {'model': ErrorResponse} for code in (400, 404, 413, 500)})


def store_for(request):
    coordinator = getattr(request.app.state, 'integration_worker', None)
    return coordinator.store if coordinator else Store(integration_root())


@router.post('/project/upload', response_model=UploadResponse, operation_id='uploadProject',
             openapi_extra={'requestBody': {'required': True, 'content': {'multipart/form-data': {'schema': {
                 'type': 'object', 'required': ['file', 'externalProjectId'], 'properties': {
                     'file': {'type': 'string', 'format': 'binary'}, 'externalProjectId': {'type': 'string', 'minLength': 1}}}}}}})
async def upload(request: Request):
    if request.headers.get('content-type', '').split(';')[0].strip().lower() != 'multipart/form-data':
        raise IntegrationError(400, 'multipart source zip is required')
    async with request.form(max_files=1, max_fields=2) as form:
        if len(form.getlist('file')) != 1 or not isinstance(form.get('file'), UploadFile):
            raise IntegrationError(400, 'one source zip is required')
        if len(form.getlist('externalProjectId')) != 1:
            raise IntegrationError(400, 'externalProjectId is required')
        external = form.get('externalProjectId')
        await upload_project(store_for(request), form['file'], external)
    return {'projectId': external}


@router.post('/task/{projectId}/create', response_model=CreateTaskResponse, operation_id='createTask')
async def create(projectId: str, defect: Defect, request: Request):
    # The selected project comes solely from the path. The optional upstream
    # projectId is defect metadata, not an additional consistency requirement.
    safe_member(defect.filePath)
    coordinator = getattr(request.app.state, 'integration_worker', None)
    if coordinator is None or not coordinator.thread.is_alive():
        raise IntegrationError(500, 'task worker is unavailable')
    task_id = await run_in_threadpool(store_for(request).create_task, projectId, defect.model_dump(exclude_unset=True))
    coordinator.notify()
    return {'taskId': task_id, 'status': 'PENDING'}


@router.get('/task/{taskId}/status', response_model=TaskStatusResponse, operation_id='getTaskStatus')
def status(taskId: str, request: Request):
    return store_for(request).status(taskId)


@router.get('/task/{taskId}/progress', response_model=TaskProgressResponse, operation_id='getTaskProgress')
def progress(taskId: str, request: Request):
    return store_for(request).task_progress(taskId)


@router.get('/project/{projectId}/progress', response_model=ProjectProgressResponse,
            operation_id='getProjectProgress')
def project_progress(projectId: str, request: Request):
    return store_for(request).project_progress(projectId)


@router.get('/task/{taskId}/package', operation_id='downloadPackage', response_class=FileResponse,
            responses={200: {'content': {'application/zip': {'schema': {'type': 'string', 'format': 'binary'}}}},
                       409: {'model': TaskStateError}})
def package(taskId: str, request: Request):
    return FileResponse(store_for(request).package(taskId), media_type='application/zip', filename=taskId + '.zip')


@router.post('/task/{taskId}/cancel', response_model=CancelResponse, operation_id='cancelTask', responses={409: {'model': TaskStateError}})
def cancel(taskId: str, request: Request):
    store_for(request).cancel(taskId)
    coordinator = getattr(request.app.state, 'integration_worker', None)
    if coordinator:
        coordinator.notify()
    return {'taskId': taskId, 'status': 'CANCELED'}
