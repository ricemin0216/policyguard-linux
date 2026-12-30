from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.routes_auth import require_admin
from app.core import agent_core
from app.core.auth import create_user, delete_user, list_users, update_user
from app.core.code_workflow import data_dir

router = APIRouter(prefix="/api/v1/admin", tags=["administration"], dependencies=[Depends(require_admin)])


class NewUser(BaseModel):
    username: str = Field(min_length=3, max_length=32)
    password: str = Field(min_length=12, max_length=128)
    role: str = "user"


class UserChanges(BaseModel):
    role: str | None = None
    enabled: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=128)


class CoreBackendSettings(BaseModel):
    backend: Literal["builtin", "agent"]
    agent_url: str | None = None
    agent_token: str | None = None
    clear_agent_token: bool = False
    agent_analyze_path: str | None = None
    fallback: Literal["builtin", "none"] = "builtin"
    timeout_seconds: float = Field(default=60, ge=1, le=600)


@router.get("/overview")
def overview() -> dict:
    root = data_dir()
    projects = []
    for revision_path in (root / "projects").glob("*/r*.json") if (root / "projects").exists() else []:
        import json
        item = json.loads(revision_path.read_text(encoding="utf-8"))
        projects.append({
            "project_id": item["project_id"],
            "project_name": item["project_name"],
            "revision": item["revision"],
            "created_at": item["created_at"],
            "findings_count": item["findings_count"],
        })
    projects.sort(key=lambda item: item["created_at"], reverse=True)
    return {
        "system_name": "临时防护策略生成工具",
        "users": len(list_users()),
        "scans": len(list((root / "scans").glob("*.json"))) if (root / "scans").exists() else 0,
        "projects": len(list((root / "projects").iterdir())) if (root / "projects").exists() else 0,
        "revisions": len(projects),
        "recent_revisions": projects[:10],
        "data_directory": str(root),
    }


@router.get("/users")
def users() -> list[dict]:
    return list_users()


@router.post("/users", status_code=201)
def add_user(body: NewUser) -> dict:
    try:
        return create_user(body.username, body.password, body.role)
    except FileExistsError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.patch("/users/{username}")
def change_user(username: str, body: UserChanges, current: dict = Depends(require_admin)) -> dict:
    try:
        return update_user(username, current["username"], body.role, body.enabled, body.password)
    except KeyError as exc:
        raise HTTPException(404, "用户不存在") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.delete("/users/{username}")
def remove_user(username: str, current: dict = Depends(require_admin)) -> dict:
    try:
        delete_user(username, current["username"])
        return {"ok": True}
    except KeyError as exc:
        raise HTTPException(404, "用户不存在") from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/core-backend")
def core_backend() -> dict:
    return agent_core.describe_settings()


@router.put("/core-backend")
def update_core_backend(body: CoreBackendSettings) -> dict:
    if body.clear_agent_token and body.agent_token:
        raise HTTPException(422, "不能同时填写新 Token 并勾选清除 Token")
    try:
        return agent_core.save_settings(
            backend=body.backend,
            agent_url=body.agent_url,
            agent_token=body.agent_token,
            clear_agent_token=body.clear_agent_token,
            agent_analyze_path=body.agent_analyze_path,
            fallback=body.fallback,
            timeout_seconds=body.timeout_seconds,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.post("/core-backend/test")
def test_core_backend(body: CoreBackendSettings) -> dict:
    if body.clear_agent_token and body.agent_token:
        raise HTTPException(422, "不能同时填写新 Token 并勾选清除 Token")
    try:
        return agent_core.probe_agent(
            agent_url=body.agent_url,
            agent_token=body.agent_token,
            clear_agent_token=body.clear_agent_token,
            timeout_seconds=body.timeout_seconds,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except agent_core.AgentCoreError as exc:
        return {"ok": False, "code": exc.code, "message": exc.message}
