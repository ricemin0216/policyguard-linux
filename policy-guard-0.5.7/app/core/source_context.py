"""Bounded source snippet context for Agent strategy analysis (opt-in).

Enabled automatically when the Agent core backend is active (or via
``POLICY_GUARD_SOURCE_CONTEXT=on``). Only a small window around the finding
line is attached; full source excerpts are never retained.
"""

from __future__ import annotations

import os
from pathlib import Path

MAX_LINES_BEFORE = 3
MAX_LINES_AFTER = 3
MAX_LINE_CHARS = 240
MAX_CODE_CHARS = 1200
MAX_SOURCE_BYTES = 2 * 1024 * 1024


def enabled() -> bool:
    raw = (os.environ.get("POLICY_GUARD_SOURCE_CONTEXT") or "auto").strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    from app.core import agent_core
    return agent_core.enabled()


def context_from_lines(file: str, line, lines) -> dict | None:
    try:
        number = int(line)
    except (TypeError, ValueError):
        return None
    if number < 1 or not lines:
        return None
    start = max(1, number - MAX_LINES_BEFORE)
    end = min(len(lines), number + MAX_LINES_AFTER)
    kept = []
    remaining = MAX_CODE_CHARS
    last = start - 1
    for current in range(start, end + 1):
        text = str(lines[current - 1])
        if len(text) > MAX_LINE_CHARS:
            text = text[:MAX_LINE_CHARS] + "…"
        row = f"{current:>4}: {text}"
        if len(row) > remaining:
            if remaining > 16:
                kept.append(row[:remaining] + "…")
                last = current
            break
        kept.append(row)
        last = current
        remaining -= len(row) + 1
    if not kept:
        return None
    return {"file": file, "line": number, "start_line": start, "end_line": last, "code": "\n".join(kept)}


def attach_contexts(folder, findings) -> None:
    if not enabled():
        return
    root = Path(folder).resolve()
    cache: dict[str, list[str] | None] = {}
    for finding in findings:
        name = finding.get("file")
        if not isinstance(name, str) or not name:
            continue
        if name not in cache:
            cache[name] = _read_lines(root, name)
        lines = cache[name]
        if lines is None:
            continue
        context = context_from_lines(name, finding.get("line"), lines)
        if context:
            finding["source_context"] = context


def _read_lines(root: Path, name: str) -> list[str] | None:
    candidate = Path(name)
    if candidate.is_absolute() or ".." in candidate.parts:
        return None
    try:
        target = (root / candidate).resolve()
        target.relative_to(root)
        if not target.is_file() or target.stat().st_size > MAX_SOURCE_BYTES:
            return None
        return target.read_bytes().decode("utf-8-sig").splitlines()
    except (OSError, ValueError, UnicodeError):
        return None
