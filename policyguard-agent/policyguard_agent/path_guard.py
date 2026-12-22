"""Optional path sandbox for harness/MCP filesystem arguments.

When ``PG_AGENT_ALLOWED_ROOTS`` (or ``--allowed-roots``) is set, tool path
arguments must resolve inside one of the configured root directories. Symlinks
and ``..`` segments are resolved first, so traversal outside the roots is
rejected. An empty configuration keeps the previous unrestricted behavior.
"""

from __future__ import annotations

import os
from pathlib import Path


class PathNotAllowed(ValueError):
    """Raised when a tool path resolves outside the configured allowed roots."""

    code = "PATH_NOT_ALLOWED"


def parse_allowed_roots(raw: str | None = None) -> tuple[Path, ...]:
    """Parse ``os.pathsep``-separated directories, expanding ``~`` and duplicates."""
    if raw is None:
        raw = os.environ.get("PG_AGENT_ALLOWED_ROOTS", "")
    if not isinstance(raw, str):
        raise ValueError("allowed_roots 必须是字符串")
    roots: list[Path] = []
    seen: set[Path] = set()
    for item in raw.split(os.pathsep):
        cleaned = item.strip()
        if not cleaned:
            continue
        root = Path(cleaned).expanduser().resolve(strict=False)
        if root not in seen:
            seen.add(root)
            roots.append(root)
    return tuple(roots)


class PathGuard:
    def __init__(self, roots: tuple[Path, ...] | list[Path] | None = None) -> None:
        self.roots: tuple[Path, ...] = tuple(
            Path(root).expanduser().resolve(strict=False) for root in (roots or ())
        )

    @classmethod
    def from_config(cls, allowed_roots: str) -> "PathGuard":
        return cls(parse_allowed_roots(allowed_roots))

    @property
    def enabled(self) -> bool:
        return bool(self.roots)

    def summary(self) -> dict[str, object]:
        return {"enabled": self.enabled, "allowedRoots": [str(root) for root in self.roots]}

    def check(self, path: str | Path, *, label: str = "path") -> Path:
        candidate = Path(path).expanduser()
        if not candidate.is_absolute():
            candidate = Path.cwd() / candidate
        resolved = candidate.resolve(strict=False)
        if not self.roots:
            return resolved
        for root in self.roots:
            if resolved == root or resolved.is_relative_to(root):
                return resolved
        roots_text = os.pathsep.join(str(root) for root in self.roots)
        raise PathNotAllowed(
            f"{label} 不在允许的路径范围（PG_AGENT_ALLOWED_ROOTS={roots_text}）: {path}"
        )
