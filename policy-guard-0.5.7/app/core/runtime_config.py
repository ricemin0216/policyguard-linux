"""Optional JSON runtime configuration for integration worker concurrency.

File path: ``POLICY_GUARD_CONFIG_FILE`` env var, else ``<data_dir>/settings/runtime.json``.
Missing keys fall back to the legacy environment variables and then defaults:

- ``task_workers``: integration worker concurrency, 1-32 (env POLICY_GUARD_TASK_WORKERS, default 1)
- ``task_timeout_seconds``: per-task timeout, 1-3600 seconds (env POLICY_GUARD_TASK_TIMEOUT_SECONDS, default 60)

Set ``POLICY_GUARD_CONFIG_FILE`` to an empty string to disable the file.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

CONFIG_FILE_ENV = "POLICY_GUARD_CONFIG_FILE"
MAX_TASK_WORKERS = 32
DEFAULT_TASK_WORKERS = 1
MAX_TASK_TIMEOUT_SECONDS = 3600.0
DEFAULT_TASK_TIMEOUT_SECONDS = 60.0


def config_file() -> Path | None:
    if CONFIG_FILE_ENV in os.environ:
        raw = (os.environ.get(CONFIG_FILE_ENV) or "").strip()
        return Path(raw).expanduser() if raw else None
    from app.core.code_workflow import data_dir

    return data_dir() / "settings" / "runtime.json"


def load_runtime_config() -> dict:
    path = config_file()
    if path is None:
        return {}
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError(f"无法读取运行配置文件 {path}：{exc}") from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"运行配置文件不是有效的 JSON：{path}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"运行配置文件须为 JSON 对象：{path}")
    return data


def _configured_int(data: dict, key: str, minimum: int, maximum: int) -> int | None:
    if key not in data:
        return None
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise ValueError(f"运行配置文件 {key} 必须是 {minimum}-{maximum} 的整数")
    return value


def _configured_number(data: dict, key: str, minimum: float, maximum: float) -> float | None:
    if key not in data:
        return None
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not minimum <= value <= maximum:
        raise ValueError(f"运行配置文件 {key} 必须是 {minimum:g}-{maximum:g} 的数值")
    return float(value)


def task_workers() -> int:
    configured = _configured_int(load_runtime_config(), "task_workers", 1, MAX_TASK_WORKERS)
    if configured is not None:
        return configured
    raw = os.environ.get("POLICY_GUARD_TASK_WORKERS", str(DEFAULT_TASK_WORKERS))
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError("POLICY_GUARD_TASK_WORKERS 必须是整数") from exc
    return min(MAX_TASK_WORKERS, max(1, value))


def task_timeout_seconds() -> float:
    configured = _configured_number(load_runtime_config(), "task_timeout_seconds", 1.0, MAX_TASK_TIMEOUT_SECONDS)
    if configured is not None:
        return configured
    raw = os.environ.get("POLICY_GUARD_TASK_TIMEOUT_SECONDS", str(DEFAULT_TASK_TIMEOUT_SECONDS))
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError("POLICY_GUARD_TASK_TIMEOUT_SECONDS 必须是数值") from exc
    return max(1.0, value)
