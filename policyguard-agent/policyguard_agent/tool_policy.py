"""Permission scopes and sliding-window rate limiting for MCP / local-API tool calls."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING

from .type_aliases import JsonDict

if TYPE_CHECKING:
    from .config import AgentConfig

ALL_SCOPES = ("read", "scan", "task", "llm")

SCOPE_BY_TOOL = {
    # read-only / pure computation
    "pg_health": "read",
    "pg_task_status": "read",
    "pg_v2_batch_status": "read",
    "pg_download_package": "read",
    "pg_inspect_package": "read",
    "pg_monitor": "read",
    "pg_runs": "read",
    "pg_run_report": "read",
    "pg_generate_policy": "read",
    "pg_validate_policy": "read",
    "pg_render_policy": "read",
    "pg_export_policy": "read",
    "pg_strategy_types": "read",
    "pg_evaluate": "read",
    # local static scan (spawns semgrep-core) / source access
    "pg_scan_source": "scan",
    # state-changing: upload, task lifecycle, batch run, binding file
    "pg_upload_project": "task",
    "pg_create_task": "task",
    "pg_cancel_task": "task",
    "pg_v2_batch": "task",
    "pg_v2_cancel_batch": "task",
    "pg_run": "task",
    "pg_plan_binding": "task",
    # outbound optional LLM call
    "pg_analyze_policy": "llm",
    "pg_advise": "llm",
}

PROFILES = {
    "readonly": ("read",),
    "standard": ("read", "scan", "task"),
    "full": ALL_SCOPES,
}


def parse_scopes(raw: str | None) -> tuple[str, ...]:
    """Parse a scope list ("read,task") or a profile name ("readonly"|"standard"|"full")."""
    items = [item.strip().lower() for item in (raw or "").split(",") if item.strip()]
    if not items:
        return ALL_SCOPES
    scopes: list[str] = []
    for item in items:
        if item in PROFILES:
            scopes.extend(PROFILES[item])
        elif item in ALL_SCOPES:
            scopes.append(item)
        else:
            raise ValueError(
                f"unknown tool scope: {item!r}; choose from {', '.join(ALL_SCOPES)} or profiles {', '.join(PROFILES)}"
            )
    return tuple(dict.fromkeys(scopes))


def parse_tool_names(raw: str | None) -> tuple[str, ...]:
    items = [item.strip() for item in (raw or "").split(",") if item.strip()]
    unknown = [name for name in items if name not in SCOPE_BY_TOOL]
    if unknown:
        raise ValueError(f"unknown tool name(s): {', '.join(unknown)}")
    return tuple(dict.fromkeys(items))


def parse_tool_rate_limits(raw: str | None) -> dict[str, int]:
    """Parse per-tool limits such as ``pg_run=4,pg_scan_source=6``."""
    limits: dict[str, int] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid tool rate limit entry: {item!r} (expected tool=limit)")
        name, value = (part.strip() for part in item.split("=", 1))
        if name not in SCOPE_BY_TOOL:
            raise ValueError(f"unknown tool name in rate limit: {name!r}")
        limit = int(value)
        if limit < 1:
            raise ValueError(f"tool rate limit must be >= 1 for {name}")
        limits[name] = limit
    return limits


class RateLimiter:
    """Thread-safe sliding-window limiter: global limit plus optional per-tool limits."""

    def __init__(self, limit: int = 120, window: float = 60.0,
                 per_tool: dict[str, int] | None = None,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self.limit = max(0, int(limit))
        self.window = float(window)
        if self.window <= 0:
            raise ValueError("rate limit window must be > 0")
        self.per_tool = {name: int(value) for name, value in (per_tool or {}).items()}
        self._clock = clock
        self._lock = threading.Lock()
        self._events: deque[float] = deque()
        self._tool_events: dict[str, deque[float]] = {}

    @property
    def enabled(self) -> bool:
        return self.limit > 0 or any(value > 0 for value in self.per_tool.values())

    def _prune(self, events: deque[float], now: float) -> None:
        cutoff = now - self.window
        while events and events[0] <= cutoff:
            events.popleft()

    def check(self, tool: str) -> JsonDict | None:
        """Record one allowed call; return retry details when the call is rate-limited."""
        if not self.enabled:
            return None
        now = self._clock()
        with self._lock:
            self._prune(self._events, now)
            tool_limit = self.per_tool.get(tool)
            tool_events: deque[float] | None = None
            if tool_limit is not None:
                tool_events = self._tool_events.setdefault(tool, deque())
                self._prune(tool_events, now)
            if self.limit > 0 and len(self._events) >= self.limit:
                retry = self.window - (now - self._events[0])
                return {
                    "scope": "global",
                    "limit": self.limit,
                    "windowSeconds": self.window,
                    "retryAfterSeconds": round(max(0.0, retry), 2),
                }
            if tool_limit is not None and tool_events is not None and len(tool_events) >= tool_limit:
                retry = self.window - (now - tool_events[0])
                return {
                    "scope": "tool",
                    "tool": tool,
                    "limit": tool_limit,
                    "windowSeconds": self.window,
                    "retryAfterSeconds": round(max(0.0, retry), 2),
                }
            self._events.append(now)
            if tool_events is not None:
                tool_events.append(now)
        return None


class ToolPolicy:
    """Scope allow-list, per-tool allow/deny lists and rate limiting for tool calls."""

    def __init__(self, scopes: Iterable[str] | None = None, allowed_tools: Iterable[str] | None = None,
                 denied_tools: Iterable[str] | None = None, limiter: RateLimiter | None = None) -> None:
        self.scopes = tuple(dict.fromkeys(scopes if scopes is not None else ALL_SCOPES))
        self.allowed_tools = set(allowed_tools or ())
        self.denied_tools = set(denied_tools or ())
        self.limiter = limiter or RateLimiter()

    @classmethod
    def from_config(cls, config: "AgentConfig") -> "ToolPolicy":
        limiter = RateLimiter(
            limit=int(getattr(config, "tool_rate_limit", 120)),
            window=float(getattr(config, "tool_rate_window", 60.0)),
            per_tool=parse_tool_rate_limits(getattr(config, "tool_rate_limits", "")),
        )
        return cls(
            scopes=parse_scopes(getattr(config, "tool_scopes", "")),
            allowed_tools=parse_tool_names(getattr(config, "allowed_tools", "")),
            denied_tools=parse_tool_names(getattr(config, "denied_tools", "")),
            limiter=limiter,
        )

    def authorize(self, tool: str) -> JsonDict | None:
        """Return a PermissionDenied error payload when the tool call is not permitted."""
        if tool in self.denied_tools:
            return {
                "type": "PermissionDenied",
                "tool": tool,
                "reason": "denied",
                "message": f"工具 {tool} 在拒绝列表中（PG_AGENT_TOOL_DENY），已禁止调用",
            }
        if self.allowed_tools and tool not in self.allowed_tools:
            return {
                "type": "PermissionDenied",
                "tool": tool,
                "reason": "not_allowlisted",
                "allowedTools": sorted(self.allowed_tools),
                "message": f"工具 {tool} 不在允许列表中（PG_AGENT_TOOL_ALLOW）",
            }
        scope = SCOPE_BY_TOOL.get(tool)
        if scope is not None and scope not in self.scopes:
            return {
                "type": "PermissionDenied",
                "tool": tool,
                "reason": "scope",
                "requiredScope": scope,
                "allowedScopes": list(self.scopes),
                "message": (
                    f"工具 {tool} 需要 scope={scope}；当前允许的 scope: "
                    f"{', '.join(self.scopes) or '（无）'}（PG_AGENT_TOOL_SCOPES）"
                ),
            }
        return None

    def check_rate_limit(self, tool: str) -> JsonDict | None:
        return self.limiter.check(tool)

    def summary(self) -> JsonDict:
        return {
            "scopes": list(self.scopes),
            "allowedTools": sorted(self.allowed_tools),
            "deniedTools": sorted(self.denied_tools),
            "rateLimit": {
                "globalPerWindow": self.limiter.limit,
                "windowSeconds": self.limiter.window,
                "perTool": dict(sorted(self.limiter.per_tool.items())),
            },
        }
