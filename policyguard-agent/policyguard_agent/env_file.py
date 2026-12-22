"""Load pinned Agent settings (including LLM endpoint/key) from a user env file once."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

ENV_FILE_ENV = "PG_AGENT_ENV_FILE"
_ALLOWED_PREFIXES = ("PG_AGENT_", "POLICY_GUARD_")
_ALLOWED_EXTRA = frozenset({
    "NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
})


def default_env_file() -> Path:
    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        root = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return root / "PolicyGuard" / "agent.env"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    root = Path(xdg) if xdg else Path.home() / ".config"
    return root / "policyguard" / "agent.env"


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise ValueError(f"无法读取环境配置文件 {path}: {exc}") from exc
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            raise ValueError(f"{path}:{lineno}: 需要 KEY=VALUE 格式")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not key.replace("_", "a").isalnum() or key[0].isdigit():
            raise ValueError(f"{path}:{lineno}: 非法变量名 {key!r}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key] = value
    return values


def load_env_file(path: str | Path | None = None) -> Path | None:
    """Load allowlisted Agent variables from an env file without overriding process env."""
    explicit = os.environ.get(ENV_FILE_ENV)
    explicit_used = path is None and explicit is not None
    if path is None:
        if explicit is not None:
            raw = explicit.strip()
            if not raw:
                return None
            target = Path(raw).expanduser()
        else:
            target = default_env_file()
    else:
        target = Path(path).expanduser()
    if not target.is_file():
        if explicit_used:
            print(f"警告：{ENV_FILE_ENV} 指定的环境配置文件不存在：{target}", file=sys.stderr)
        return None
    if os.name != "nt":
        try:
            mode = stat.S_IMODE(target.stat().st_mode)
        except OSError:
            mode = 0
        if mode & 0o077:
            print(f"警告：环境配置文件 {target} 权限为 {oct(mode)}，建议执行 chmod 600 以保护其中的 API Key",
                  file=sys.stderr)
    values = parse_env_file(target)
    for key, value in values.items():
        if not (key.startswith(_ALLOWED_PREFIXES) or key in _ALLOWED_EXTRA):
            continue
        if key in os.environ:
            continue
        os.environ[key] = value
    return target
