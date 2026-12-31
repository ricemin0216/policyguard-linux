from pathlib import Path
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.api import (
    routes_admin,
    routes_auth,
    routes_code,
    routes_evaluate,
    routes_export,
    routes_generate,
    routes_meta,
    routes_validate,
)
from app.api.routes_auth import require_user
from app.core.auth import SESSION_COOKIE, resolve_session


@asynccontextmanager
async def lifespan(application):
    from app.core.integration_store import integration_root
    from app.core.integration_worker import Coordinator
    from starlette.concurrency import run_in_threadpool
    worker = Coordinator(integration_root())
    application.state.integration_worker = worker
    worker.start()
    try:
        yield
    finally:
        await run_in_threadpool(worker.stop)
        application.state.integration_worker = None

app = FastAPI(
    title="临时防护策略生成工具",
    description="根据已确认漏洞的验证对象与复现条件，自动生成面向 WAF/RASP/API 网关的临时防护策略建议，并执行完整性与冲突校验",
    version=__version__,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)

from app.api import routes_integration, routes_integration_v2
app.include_router(routes_integration.router)
app.include_router(routes_integration_v2.router)


def integration_openapi():
    if app.openapi_schema:
        return app.openapi_schema
    from fastapi.openapi.utils import get_openapi
    schema = get_openapi(title=app.title, version=app.version, description=app.description, routes=app.routes)
    for path in schema['paths'].values():
        for operation in path.values():
            if isinstance(operation, dict) and 'integration' in operation.get('tags', []):
                operation.get('responses', {}).pop('422', None)
    app.openapi_schema = schema
    return schema


app.openapi = integration_openapi

app.include_router(routes_auth.router)
app.include_router(routes_admin.router)
for route_module in (
    routes_generate,
    routes_validate,
    routes_export,
    routes_meta,
    routes_evaluate,
    routes_code,
):
    app.include_router(route_module.router, dependencies=[Depends(require_user)])

STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", include_in_schema=False)
def home(request: Request) -> Response:
    if not resolve_session(request.cookies.get(SESSION_COOKIE)):
        return RedirectResponse("/login", status_code=303)
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/login", include_in_schema=False)
def login_page(request: Request) -> Response:
    if resolve_session(request.cookies.get(SESSION_COOKIE)):
        return RedirectResponse("/", status_code=303)
    return FileResponse(STATIC_DIR / "login.html")


@app.get("/admin", include_in_schema=False)
def admin_page(request: Request) -> Response:
    user = resolve_session(request.cookies.get(SESSION_COOKIE))
    if not user:
        return RedirectResponse("/login", status_code=303)
    if user["role"] != "admin":
        raise HTTPException(403, "需要管理员权限")
    return FileResponse(STATIC_DIR / "admin.html")


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "version": __version__}
