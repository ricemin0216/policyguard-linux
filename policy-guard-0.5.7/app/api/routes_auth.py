import hmac

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.core.auth import (
    SESSION_COOKIE,
    SESSION_TTL,
    authenticate,
    create_session,
    create_user,
    destroy_session,
    has_users,
    resolve_session,
)

router = APIRouter(prefix="/api/v1/auth", tags=["authentication"])


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=12, max_length=128)


def require_user(request: Request) -> dict:
    user = resolve_session(request.cookies.get(SESSION_COOKIE))
    if not user:
        raise HTTPException(401, "请先登录")
    if request.method not in {"GET", "HEAD", "OPTIONS"}:
        csrf_token = request.headers.get("X-CSRF-Token", "")
        if not hmac.compare_digest(csrf_token, user["csrf_token"]):
            raise HTTPException(403, "请求校验失败，请刷新页面后重试")
    request.state.user = user
    return user


def require_admin(user: dict = Depends(require_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "需要管理员权限")
    return user


def _set_session(response: Response, request: Request, username: str) -> str:
    token, csrf_token = create_session(username)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=int(SESSION_TTL.total_seconds()),
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
    )
    return csrf_token


@router.get("/status")
def status(request: Request) -> dict:
    return {
        "initialized": has_users(),
        "user": resolve_session(request.cookies.get(SESSION_COOKIE)),
    }


@router.post("/setup")
def setup(credentials: Credentials, request: Request, response: Response) -> dict:
    if has_users():
        raise HTTPException(409, "管理员已初始化，请直接登录")
    try:
        user = create_user(credentials.username, credentials.password, "admin")
    except (ValueError, FileExistsError) as exc:
        raise HTTPException(422, str(exc)) from exc
    csrf_token = _set_session(response, request, user["username"])
    return {"user": {**user, "csrf_token": csrf_token}}


@router.post("/login")
def login(credentials: Credentials, request: Request, response: Response) -> dict:
    user = authenticate(credentials.username, credentials.password)
    if not user:
        raise HTTPException(401, "用户名或密码错误")
    csrf_token = _set_session(response, request, user["username"])
    return {"user": {**user, "csrf_token": csrf_token}}


@router.get("/me")
def me(user: dict = Depends(require_user)) -> dict:
    return {"user": user}


@router.post("/logout")
def logout(request: Request, response: Response, user: dict = Depends(require_user)) -> dict:
    destroy_session(request.cookies.get(SESSION_COOKIE))
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict")
    return {"ok": True}
