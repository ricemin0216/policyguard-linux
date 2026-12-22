"""Read-only monitoring snapshots and run-history reports for MCP tools."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import TYPE_CHECKING, Any

from policyguard_engine import ENGINE_VERSION
from policyguard_engine.paths import engine_root
from policyguard_engine.scanning import discover_core

from . import __version__
from .path_guard import PathGuard
from .serve_guard import ServeGuard
from .tool_policy import ToolPolicy
from .type_aliases import JsonDict

if TYPE_CHECKING:
    from .config import AgentConfig

_ATTENTION_STATUSES = ("AWAITING_APPROVAL", "TEMPLATE", "FAILED", "TIMEOUT", "ERROR", "CANCELED")
_FAILURE_STATUSES = ("FAILED", "ERROR", "TIMEOUT")


def _load_summary(run_dir: Path) -> JsonDict | None:
    summary_path = run_dir / "run_summary.json"
    if not summary_path.is_file():
        return None
    try:
        data = json.loads(summary_path.read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return None
    return data if isinstance(data, dict) else None


def _run_entry(run_dir: Path, data: JsonDict) -> JsonDict:
    return {
        "runId": data.get("runId") or run_dir.name,
        "runDir": str(run_dir),
        "summaryPath": str(run_dir / "run_summary.json"),
        "reportPath": str(run_dir / "run_summary.md"),
        "projectId": data.get("projectId"),
        "baseUrl": data.get("baseUrl"),
        "startedAt": data.get("startedAt"),
        "finishedAt": data.get("finishedAt"),
        "counts": data.get("counts", {}),
        "engine": (data.get("config") or {}).get("engine"),
    }


def list_runs(output_dir: str | Path, limit: int = 20, project_id: str | None = None) -> JsonDict:
    """List completed run directories under ``output_dir`` (newest first)."""
    root = Path(output_dir).expanduser()
    runs: list[JsonDict] = []
    if root.is_dir():
        dirs = [p for p in root.iterdir() if p.is_dir()]
        dirs.sort(key=lambda p: (p.stat().st_mtime, p.name), reverse=True)
        for run_dir in dirs:
            data = _load_summary(run_dir)
            if data is None:
                continue
            if project_id and data.get("projectId") != project_id:
                continue
            runs.append(_run_entry(run_dir, data))
    total = len(runs)
    bounded = max(1, min(200, int(limit)))
    return {"outputDir": str(root), "total": total, "runs": runs[:bounded]}


def _resolve_run_dir(run_dir: str | Path | None, run_id: str | None, output_dir: str | Path | None) -> Path:
    if run_dir:
        root = Path(run_dir).expanduser()
        if not root.is_dir():
            raise FileNotFoundError(f"run directory not found: {root}")
        return root
    if not run_id:
        raise ValueError("必须提供 run_dir 或 run_id 之一")
    base = Path(output_dir).expanduser() if output_dir else Path("pg_agent_runs")
    direct = base / run_id
    if direct.is_dir():
        return direct
    if base.is_dir():
        for candidate in base.iterdir():
            if not candidate.is_dir():
                continue
            data = _load_summary(candidate)
            if data is not None and data.get("runId") == run_id:
                return candidate
    raise FileNotFoundError(f"run not found: {run_id} under {base}")


def run_report(run_dir: str | Path | None = None, run_id: str | None = None,
               output_dir: str | Path | None = None, include_markdown: bool = True) -> JsonDict:
    """Build an operator report for one run: counts, per-status groups and summary paths."""
    root = _resolve_run_dir(run_dir, run_id, output_dir)
    data = _load_summary(root)
    if data is None:
        raise FileNotFoundError(f"run_summary.json not found in {root}")
    outcomes = data.get("outcomes") or []
    if not isinstance(outcomes, list):
        outcomes = []

    report: JsonDict = {
        **_run_entry(root, data),
        "sourceZip": data.get("sourceZip"),
        "sourceSha256": data.get("sourceSha256"),
        "config": data.get("config", {}),
        "counts": data.get("counts", {}),
        "outcomes": outcomes,
        "needsAttention": [
            {
                "defectId": item.get("defectId"),
                "status": item.get("status"),
                "reason": item.get("error")
                or (", ".join(item.get("missingFields") or []) if item.get("status") == "TEMPLATE" else ""),
                "packageDir": item.get("packageDir"),
                "reportPath": item.get("reportPath"),
            }
            for item in outcomes
            if item.get("status") in _ATTENTION_STATUSES
        ],
        "failures": [
            {
                "defectId": item.get("defectId"),
                "errorKind": item.get("errorKind"),
                "error": item.get("error"),
                "suggestion": item.get("suggestion"),
            }
            for item in outcomes
            if item.get("status") in _FAILURE_STATUSES
        ],
        "templates": [
            {
                "defectId": item.get("defectId"),
                "missingFields": item.get("missingFields"),
                "packageDir": item.get("packageDir"),
            }
            for item in outcomes
            if item.get("status") == "TEMPLATE"
        ],
        "approvals": [
            {
                "defectId": item.get("defectId"),
                "packageDir": item.get("packageDir"),
                "reportPath": item.get("reportPath"),
            }
            for item in outcomes
            if item.get("status") == "AWAITING_APPROVAL"
        ],
        "packageCount": sum(1 for item in outcomes if item.get("packageDir")),
    }
    markdown_path = root / "run_summary.md"
    report["markdownPath"] = str(markdown_path) if markdown_path.is_file() else None
    if include_markdown and markdown_path.is_file():
        report["markdown"] = markdown_path.read_text(encoding="utf-8")
    return report


def _engine_data_summary(engine_data_dir: str | Path) -> JsonDict:
    root = Path(engine_data_dir).expanduser()
    summary: JsonDict = {
        "path": str(root),
        "exists": root.is_dir(),
        "projects": 0,
        "revisions": 0,
        "tasks": {"total": 0, "byStatus": {}},
        "bindings": [],
    }
    if not root.is_dir():
        return summary
    db_path = root / "integration.sqlite3"
    if db_path.is_file():
        try:
            conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
            try:
                summary["projects"] = conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
                summary["revisions"] = conn.execute("SELECT COUNT(*) FROM revisions").fetchone()[0]
                rows = conn.execute("SELECT status, COUNT(*) FROM tasks GROUP BY status").fetchall()
                summary["tasks"] = {
                    "total": sum(int(row[1]) for row in rows),
                    "byStatus": {str(row[0]): int(row[1]) for row in rows},
                }
            finally:
                conn.close()
        except sqlite3.Error as exc:
            summary["error"] = f"{type(exc).__name__}: {exc}"
    bindings_path = root / "bindings.json"
    if bindings_path.is_file():
        try:
            bindings = json.loads(bindings_path.read_text(encoding="utf-8"))
            if isinstance(bindings, dict):
                summary["bindings"] = sorted(bindings.keys())
        except (ValueError, OSError):
            summary["bindingsError"] = "bindings.json is not valid JSON"
    return summary


def monitor_snapshot(config: "AgentConfig", client: Any, output_dir: str | Path | None = None,
                     include_service: bool = True) -> JsonDict:
    """Read-only monitoring snapshot: engine, service probe, engine data and recent runs."""
    engine = getattr(config, "engine", "remote")
    core = discover_core()
    rules = engine_root() / "assets" / "rules" / "scanning.yml"
    service: JsonDict = {"available": True}
    if include_service:
        try:
            service = {"available": True, **client.health()}
        except Exception as exc:
            service = {"available": False, "error": f"{type(exc).__name__}: {exc}"}
    out_dir = Path(output_dir).expanduser() if output_dir else Path(config.output_dir).expanduser()
    runs = list_runs(out_dir, limit=1)
    return {
        "agentVersion": __version__,
        "engine": {
            "mode": engine,
            "version": ENGINE_VERSION,
            "baseUrl": "local://engine" if engine == "local" else config.base_url,
            "semgrepCore": str(core) if core else None,
            "scanReady": bool(core) and rules.is_file(),
            "rulesPath": str(rules),
        },
        "service": service,
        "engineData": _engine_data_summary(getattr(config, "engine_data_dir", "pg_agent_engine")),
        "runs": {
            "outputDir": str(out_dir),
            "total": runs["total"],
            "latest": runs["runs"][0] if runs["runs"] else None,
        },
        "approvalMode": getattr(config, "approval", "strict"),
        "toolPolicy": ToolPolicy.from_config(config).summary(),
        "servePolicy": ServeGuard.from_config(config).summary(),
        "pathSandbox": PathGuard.from_config(config.allowed_roots).summary(),
    }
