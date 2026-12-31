"""Configuration for the PolicyGuard agent runtime."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .runtime_config import MAX_AGENT_WORKERS, configured_workers, load_runtime_config
from .serve_guard import parse_http_route_limits
from .tool_policy import parse_scopes, parse_tool_names, parse_tool_rate_limits


DEFAULT_BASE_URL = "http://127.0.0.1:27080"


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return float(raw)


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class AgentConfig:
    """Everything the agent needs to talk to PolicyGuard (remote) or run the local engine."""

    base_url: str = DEFAULT_BASE_URL
    token: str | None = None
    timeout: float = 30.0
    verify_tls: bool = True
    workers: int = 4
    poll_initial: float = 0.5
    poll_max: float = 5.0
    task_timeout: float = 90.0
    retries: int = 2
    approval: str = "strict"
    output_dir: Path = field(default_factory=lambda: Path("pg_agent_runs"))
    reuse: bool = True
    engine: str = "local"
    engine_data_dir: Path = field(default_factory=lambda: Path("pg_agent_engine"))
    tool_scopes: str = ""
    allowed_tools: str = ""
    denied_tools: str = ""
    tool_rate_limit: int = 120
    tool_rate_window: float = 60.0
    tool_rate_limits: str = ""
    serve_token: str | None = None
    instance_id: str = ""
    http_rate_limit: int = 600
    http_rate_window: float = 60.0
    http_route_limits: str = ""
    scan_max_concurrency: int = 0
    scan_queue_timeout: float = 300.0
    allowed_roots: str = ""

    def __post_init__(self) -> None:
        self.base_url = (self.base_url or DEFAULT_BASE_URL).rstrip("/")
        self.workers = max(1, min(MAX_AGENT_WORKERS, int(self.workers)))
        self.poll_initial = max(0.1, float(self.poll_initial))
        self.poll_max = max(self.poll_initial, float(self.poll_max))
        self.task_timeout = max(5.0, float(self.task_timeout))
        self.retries = max(0, int(self.retries))
        if self.approval not in ("strict", "report"):
            raise ValueError("approval must be 'strict' or 'report'")
        if self.engine not in ("remote", "local"):
            raise ValueError("engine must be 'remote' or 'local'")
        self.output_dir = Path(self.output_dir)
        self.engine_data_dir = Path(self.engine_data_dir)
        parse_scopes(self.tool_scopes)
        parse_tool_names(self.allowed_tools)
        parse_tool_names(self.denied_tools)
        parse_tool_rate_limits(self.tool_rate_limits)
        self.tool_rate_limit = max(0, int(self.tool_rate_limit))
        self.tool_rate_window = float(self.tool_rate_window)
        if self.tool_rate_window <= 0:
            raise ValueError("tool_rate_window must be > 0")
        self.serve_token = (self.serve_token or "").strip() or None
        self.instance_id = (self.instance_id or "").strip()[:64]
        parse_http_route_limits(self.http_route_limits)
        self.http_rate_limit = max(0, int(self.http_rate_limit))
        self.http_rate_window = float(self.http_rate_window)
        if self.http_rate_window <= 0:
            raise ValueError("http_rate_window must be > 0")
        self.scan_max_concurrency = max(0, int(self.scan_max_concurrency))
        self.scan_queue_timeout = float(self.scan_queue_timeout)
        if self.scan_queue_timeout <= 0:
            raise ValueError("scan_queue_timeout must be > 0")
        if not isinstance(self.allowed_roots, str):
            raise ValueError("allowed_roots must be a string")
        self.allowed_roots = self.allowed_roots.strip()

    @property
    def api_base(self) -> str:
        if self.base_url.endswith("/api/v1"):
            return self.base_url
        return self.base_url + "/api/v1"

    @property
    def headers(self) -> dict[str, str]:
        if self.token:
            return {"Authorization": f"Bearer {self.token}"}
        return {}

    @classmethod
    def from_env(cls, **overrides: Any) -> "AgentConfig":
        values: dict[str, Any] = {
            "base_url": os.environ.get("PG_AGENT_BASE_URL", DEFAULT_BASE_URL),
            "token": os.environ.get("PG_AGENT_TOKEN") or None,
            "timeout": _env_float("PG_AGENT_TIMEOUT", 30.0),
            "verify_tls": _env_bool("PG_AGENT_VERIFY_TLS", True),
            "workers": _env_int("PG_AGENT_WORKERS", 4),
            "poll_initial": _env_float("PG_AGENT_POLL_INITIAL", 0.5),
            "poll_max": _env_float("PG_AGENT_POLL_MAX", 5.0),
            "task_timeout": _env_float("PG_AGENT_TASK_TIMEOUT", 90.0),
            "retries": _env_int("PG_AGENT_RETRIES", 2),
            "approval": os.environ.get("PG_AGENT_APPROVAL", "strict"),
            "output_dir": Path(os.environ.get("PG_AGENT_OUTPUT_DIR", "pg_agent_runs")),
            "reuse": _env_bool("PG_AGENT_REUSE", True),
            "engine": os.environ.get("PG_AGENT_ENGINE", "local"),
            "engine_data_dir": Path(os.environ.get("PG_AGENT_ENGINE_DATA", "pg_agent_engine")),
            "tool_scopes": os.environ.get("PG_AGENT_TOOL_SCOPES", ""),
            "allowed_tools": os.environ.get("PG_AGENT_TOOL_ALLOW", ""),
            "denied_tools": os.environ.get("PG_AGENT_TOOL_DENY", ""),
            "tool_rate_limit": _env_int("PG_AGENT_TOOL_RATE_LIMIT", 120),
            "tool_rate_window": _env_float("PG_AGENT_TOOL_RATE_WINDOW", 60.0),
            "tool_rate_limits": os.environ.get("PG_AGENT_TOOL_RATE_LIMITS", ""),
            "serve_token": os.environ.get("PG_AGENT_SERVE_TOKEN") or None,
            "instance_id": os.environ.get("PG_AGENT_INSTANCE_ID", ""),
            "http_rate_limit": _env_int("PG_AGENT_HTTP_RATE_LIMIT", 600),
            "http_rate_window": _env_float("PG_AGENT_HTTP_RATE_WINDOW", 60.0),
            "http_route_limits": os.environ.get("PG_AGENT_HTTP_ROUTE_LIMITS", ""),
            "scan_max_concurrency": _env_int("PG_AGENT_SCAN_MAX_CONCURRENCY", 0),
            "scan_queue_timeout": _env_float("PG_AGENT_SCAN_QUEUE_TIMEOUT", 300.0),
            "allowed_roots": os.environ.get("PG_AGENT_ALLOWED_ROOTS", ""),
        }
        configured = configured_workers(load_runtime_config())
        if configured is not None:
            values["workers"] = configured
        values.update(overrides)
        return cls(**values)
