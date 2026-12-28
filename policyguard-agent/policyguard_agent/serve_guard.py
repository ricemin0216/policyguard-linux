"""HTTP-level bearer-token auth, route-bucket rate limiting and TLS for ``pg-agent serve``."""

from __future__ import annotations

import hmac
from collections.abc import Callable
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from .tool_policy import RateLimiter
from .type_aliases import JsonDict

if TYPE_CHECKING:
    from .config import AgentConfig

HTTP_BUCKETS = ("run", "scan", "generate", "task", "tools", "read")


def parse_http_route_limits(raw: str | None) -> dict[str, int]:
    """Parse per-bucket HTTP limits such as ``scan=20,run=10``."""
    limits: dict[str, int] = {}
    for item in (raw or "").split(","):
        item = item.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"invalid HTTP route limit entry: {item!r} (expected bucket=limit)")
        name, value = (part.strip() for part in item.split("=", 1))
        if name not in HTTP_BUCKETS:
            raise ValueError(f"unknown HTTP route bucket: {name!r}; choose from {', '.join(HTTP_BUCKETS)}")
        limit = int(value)
        if limit < 1:
            raise ValueError(f"HTTP route limit must be >= 1 for {name}")
        limits[name] = limit
    return limits


def route_bucket(method: str, path: str) -> str:
    """Classify a request path into a rate-limit bucket."""
    path = urlparse(path).path.rstrip("/") or "/"
    if method == "POST" and path == "/api/v1/run":
        return "run"
    if method == "POST" and path in ("/api/v1/scan", "/api/v1/code/scan"):
        return "scan"
    if method == "POST" and path in (
        "/api/v1/analyze/policy",
        "/api/v1/analyze/policy/visual-report",
        "/api/v1/analyze/policy/visual-report.pdf",
        "/api/v1/code/patches",
        "/api/v1/evaluate",
        "/api/v1/policies/export",
        "/api/v1/policies/generate",
        "/api/v1/policies/validate",
    ):
        return "generate"
    if path in ("/mcp", "/api/v1/mcp"):
        return "tools"
    if method == "POST" and (path == "/api/v1/project/upload" or path.startswith("/api/v1/task/")):
        return "task"
    if path.startswith("/api/v1/tools"):
        return "tools"
    return "read"


class ServeGuard:
    """Optional Bearer auth + sliding-window HTTP rate limiting for the local API."""

    def __init__(self, token: str | None = None, rate_limit: int = 600, rate_window: float = 60.0,
                 route_limits: dict[str, int] | None = None,
                 clock: Callable[[], float] | None = None) -> None:
        self.token = (token or "").strip() or None
        self.limiter = RateLimiter(
            limit=rate_limit, window=rate_window, per_tool=route_limits or {},
            **({"clock": clock} if clock is not None else {}),
        )

    @classmethod
    def from_config(cls, config: "AgentConfig") -> "ServeGuard":
        return cls(
            token=getattr(config, "serve_token", None),
            rate_limit=int(getattr(config, "http_rate_limit", 600)),
            rate_window=float(getattr(config, "http_rate_window", 60.0)),
            route_limits=parse_http_route_limits(getattr(config, "http_route_limits", "")),
        )

    @property
    def auth_enabled(self) -> bool:
        return self.token is not None

    def authorized(self, header: str | None, path: str) -> bool:
        if self.token is None:
            return True
        path = urlparse(path).path.rstrip("/") or "/"
        if path == "/healthz":
            return True
        if not header or not header.startswith("Bearer "):
            return False
        supplied = header[len("Bearer "):].strip()
        return hmac.compare_digest(supplied, self.token)

    def check_rate(self, method: str, path: str) -> JsonDict | None:
        bucket = route_bucket(method, path)
        result = self.limiter.check(bucket)
        if result is None:
            return None
        return {
            "bucket": bucket,
            "scope": "bucket" if result.get("scope") == "tool" else "global",
            "limit": result["limit"],
            "windowSeconds": result["windowSeconds"],
            "retryAfterSeconds": result["retryAfterSeconds"],
        }

    def summary(self) -> JsonDict:
        return {
            "authEnabled": self.auth_enabled,
            "rateLimit": {
                "globalPerWindow": self.limiter.limit,
                "windowSeconds": self.limiter.window,
                "perBucket": dict(sorted(self.limiter.per_tool.items())),
            },
        }
