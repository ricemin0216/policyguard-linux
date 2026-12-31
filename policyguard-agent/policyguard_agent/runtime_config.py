"""Optional JSON runtime configuration for Agent concurrency.

File path: ``PG_AGENT_CONFIG_FILE`` / ``POLICY_GUARD_CONFIG_FILE`` env var, else
``<APPDATA>/PolicyGuard/runtime.json`` on Windows or ``~/.config/policyguard/runtime.json``.
Missing keys fall back to environment variables and then defaults:

- ``agent_workers``: orchestration concurrency, 1-32 (env PG_AGENT_WORKERS, default 4)

The same file may also carry the PolicyGuard system keys (``task_workers`` /
``task_timeout_seconds``), which the Agent ignores. Set the env var to an empty string
to disable the file.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from .type_aliases import JsonDict

CONFIG_FILE_ENVS = ("PG_AGENT_CONFIG_FILE", "POLICY_GUARD_CONFIG_FILE")
MAX_AGENT_WORKERS = 32


def default_config_file() -> Path:
    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        root = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return root / "PolicyGuard" / "runtime.json"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    root = Path(xdg) if xdg else Path.home() / ".config"
    return root / "policyguard" / "runtime.json"


def config_file() -> Path | None:
    for name in CONFIG_FILE_ENVS:
        raw = (os.environ.get(name) or "").strip()
        if raw:
            return Path(raw).expanduser()
    if any(name in os.environ for name in CONFIG_FILE_ENVS):
        return None
    return default_config_file()


def load_runtime_config() -> JsonDict:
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


def configured_workers(data: JsonDict) -> int | None:
    if "agent_workers" not in data:
        return None
    value = data["agent_workers"]
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_AGENT_WORKERS:
        raise ValueError(f"运行配置文件 agent_workers 必须是 1-{MAX_AGENT_WORKERS} 的整数")
    return value
