import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.core.code_workflow import data_dir

SESSION_COOKIE = "policy_guard_session"
SESSION_TTL = timedelta(hours=12)
PBKDF2_ITERATIONS = 310_000
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9._-]{3,32}")


@dataclass
class Session:
    username: str
    csrf_token: str
    expires_at: datetime


_sessions: dict[str, Session] = {}
_session_lock = threading.Lock()
_user_lock = threading.Lock()


def _users_path() -> Path:
    folder = data_dir() / "auth"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "users.json"


def _load_users() -> dict:
    path = _users_path()
    if not path.exists():
        return {"users": {}}
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value.get("users"), dict):
        raise ValueError("用户数据格式无效")
    return value


def _save_users(value: dict) -> None:
    path = _users_path()
    temporary = path.with_suffix(f".{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
        os.chmod(temporary, 0o600)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _validate_username(username: str) -> str:
    username = username.strip()
    if not USERNAME_PATTERN.fullmatch(username):
        raise ValueError("用户名须为 3 到 32 位字母、数字、点、下划线或连字符")
    return username


def _validate_password(password: str) -> None:
    if not 12 <= len(password) <= 128:
        raise ValueError("密码须为 12 到 128 个字符")


def _password_record(password: str, salt: bytes | None = None) -> dict:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return {
        "algorithm": "pbkdf2-sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "hash": base64.b64encode(digest).decode("ascii"),
    }


def _password_matches(password: str, record: dict) -> bool:
    try:
        salt = base64.b64decode(record["salt"], validate=True)
        expected = base64.b64decode(record["hash"], validate=True)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(record["iterations"])
        )
        return hmac.compare_digest(actual, expected)
    except (KeyError, TypeError, ValueError):
        return False


def public_user(user: dict) -> dict:
    return {
        "username": user["username"],
        "role": user["role"],
        "enabled": user["enabled"],
        "created_at": user["created_at"],
        "last_login_at": user.get("last_login_at"),
    }


def has_users() -> bool:
    return bool(_load_users()["users"])


def list_users() -> list[dict]:
    users = _load_users()["users"]
    return [public_user(users[key]) for key in sorted(users, key=str.casefold)]


def create_user(username: str, password: str, role: str = "user") -> dict:
    username = _validate_username(username)
    _validate_password(password)
    if role not in {"admin", "user"}:
        raise ValueError("用户角色无效")
    with _user_lock:
        value = _load_users()
        if username in value["users"]:
            raise FileExistsError("用户名已存在")
        user = {
            "username": username,
            "role": role,
            "enabled": True,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "last_login_at": None,
            "password": _password_record(password),
        }
        value["users"][username] = user
        _save_users(value)
        return public_user(user)


def authenticate(username: str, password: str) -> dict | None:
    username = username.strip()
    with _user_lock:
        value = _load_users()
        user = value["users"].get(username)
        record = user["password"] if user else _password_record("invalid-password", b"invalid-salt-000")
        if not _password_matches(password, record) or not user or not user["enabled"]:
            return None
        user["last_login_at"] = datetime.now(timezone.utc).isoformat()
        _save_users(value)
        return public_user(user)


def create_session(username: str) -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    csrf_token = secrets.token_urlsafe(32)
    session = Session(username, csrf_token, datetime.now(timezone.utc) + SESSION_TTL)
    with _session_lock:
        _sessions[hashlib.sha256(token.encode()).hexdigest()] = session
    return token, csrf_token


def resolve_session(token: str | None) -> dict | None:
    if not token:
        return None
    key = hashlib.sha256(token.encode()).hexdigest()
    with _session_lock:
        session = _sessions.get(key)
        if not session:
            return None
        if session.expires_at <= datetime.now(timezone.utc):
            _sessions.pop(key, None)
            return None
        user = _load_users()["users"].get(session.username)
        if not user or not user["enabled"]:
            _sessions.pop(key, None)
            return None
        return {**public_user(user), "csrf_token": session.csrf_token}


def destroy_session(token: str | None) -> None:
    if token:
        key = hashlib.sha256(token.encode()).hexdigest()
        with _session_lock:
            _sessions.pop(key, None)


def _destroy_user_sessions(username: str) -> None:
    with _session_lock:
        keys = [key for key, session in _sessions.items() if session.username == username]
        for key in keys:
            _sessions.pop(key, None)


def _assert_not_last_admin(users: dict, target: dict) -> None:
    if target["role"] != "admin" or not target["enabled"]:
        return
    admins = [user for user in users.values() if user["role"] == "admin" and user["enabled"]]
    if len(admins) <= 1:
        raise ValueError("不能停用、降级或删除最后一名管理员")


def update_user(username: str, current_username: str, role: str | None = None,
                enabled: bool | None = None, password: str | None = None) -> dict:
    if role is not None and role not in {"admin", "user"}:
        raise ValueError("用户角色无效")
    if password is not None:
        _validate_password(password)
    with _user_lock:
        value = _load_users()
        target = value["users"].get(username)
        if not target:
            raise KeyError("用户不存在")
        if username == current_username and (enabled is False or (role is not None and role != "admin")):
            raise ValueError("不能停用当前账号或移除当前账号的管理员角色")
        if (enabled is False or (role is not None and role != target["role"])):
            _assert_not_last_admin(value["users"], target)
        if role is not None:
            target["role"] = role
        if enabled is not None:
            target["enabled"] = enabled
        if password is not None:
            target["password"] = _password_record(password)
        _save_users(value)
    if enabled is False or password is not None:
        _destroy_user_sessions(username)
    return public_user(target)


def delete_user(username: str, current_username: str) -> None:
    if username == current_username:
        raise ValueError("不能删除当前登录账号")
    with _user_lock:
        value = _load_users()
        target = value["users"].get(username)
        if not target:
            raise KeyError("用户不存在")
        _assert_not_last_admin(value["users"], target)
        del value["users"][username]
        _save_users(value)
    _destroy_user_sessions(username)
