"""Operator helpers behind `pg-agent runs|report|prune`: text rendering and safe run cleanup."""

from __future__ import annotations

import json
import os
import shutil
import time
from datetime import datetime
from pathlib import Path

from .type_aliases import JsonDict

_COUNT_KEYS = ("SUCCESS", "AWAITING_APPROVAL", "TEMPLATE", "FAILED", "TIMEOUT", "ERROR", "CANCELED")


def _human_size(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def _dir_size(root: Path) -> int:
    total = 0
    for base, _dirs, files in os.walk(root, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(base, name)).st_size
            except OSError:
                continue
    return total


def _run_timestamp(data: JsonDict, run_dir: Path) -> float:
    for key in ("finishedAt", "startedAt"):
        raw = data.get(key)
        if isinstance(raw, str) and raw:
            try:
                return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
            except ValueError:
                continue
    try:
        return run_dir.stat().st_mtime
    except OSError:
        return 0.0


def _discover_runs(root: Path) -> list[JsonDict]:
    entries: list[JsonDict] = []
    if not root.is_dir():
        return entries
    for child in root.iterdir():
        if child.is_symlink() or not child.is_dir():
            continue
        summary_path = child / "run_summary.json"
        if not summary_path.is_file():
            continue
        data: JsonDict = {}
        try:
            loaded = json.loads(summary_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (ValueError, OSError):
            pass
        entries.append({
            "name": child.name,
            "path": str(child),
            "runId": data.get("runId") or child.name,
            "projectId": data.get("projectId"),
            "finishedAt": data.get("finishedAt"),
            "startedAt": data.get("startedAt"),
            "counts": data.get("counts", {}),
            "sizeBytes": _dir_size(child),
            "mtime": _run_timestamp(data, child),
        })
    entries.sort(key=lambda item: (float(item["mtime"]), str(item["name"])), reverse=True)
    return entries


def prune_runs(output_dir: str | Path, keep: int = 10, older_than_days: float | None = None,
               apply: bool = False, now: float | None = None) -> JsonDict:
    """Remove run directories beyond the newest ``keep`` ones; dry-run unless ``apply`` is True.

    Only directories containing ``run_summary.json`` are considered, so unrelated folders
    (for example the local API work directory) are never touched.
    """
    if keep < 0:
        raise ValueError("--keep 必须 >= 0")
    if older_than_days is not None and older_than_days < 0:
        raise ValueError("--older-than 必须 >= 0")
    root = Path(output_dir).expanduser()
    entries = _discover_runs(root)
    current = time.time() if now is None else now
    kept, rest = entries[:keep], entries[keep:]
    candidates: list[JsonDict] = []
    skipped = 0
    for item in rest:
        age = max(0.0, current - float(item["mtime"]))
        if older_than_days is not None and age < older_than_days * 86400:
            skipped += 1
            continue
        candidates.append(item)
    deleted: list[str] = []
    errors: list[JsonDict] = []
    freed = 0
    if apply:
        for item in candidates:
            try:
                shutil.rmtree(str(item["path"]))
            except OSError as exc:
                errors.append({"name": item["name"], "error": f"{type(exc).__name__}: {exc}"})
                continue
            deleted.append(str(item["name"]))
            freed += int(item["sizeBytes"])
    public = [
        {key: item[key] for key in ("name", "path", "runId", "projectId", "finishedAt", "sizeBytes")}
        for item in candidates
    ]
    return {
        "outputDir": str(root),
        "keep": keep,
        "olderThanDays": older_than_days,
        "apply": apply,
        "scanned": len(entries),
        "kept": len(kept),
        "skipped": skipped,
        "candidates": public,
        "plannedBytes": sum(int(item["sizeBytes"]) for item in candidates),
        "deleted": deleted,
        "freedBytes": freed,
        "errors": errors,
    }


def render_runs_text(payload: JsonDict) -> str:
    runs = payload.get("runs") or []
    lines = [f"输出目录：{payload.get('outputDir')}（共 {payload.get('total', 0)} 个运行，显示 {len(runs)} 个）"]
    if not runs:
        lines.append("暂无运行记录。")
    for index, run in enumerate(runs, 1):
        counts = run.get("counts") or {}
        count_text = "，".join(
            f"{key}={counts[key]}" for key in _COUNT_KEYS if counts.get(key)
        )
        lines.append(
            f"{index}. {run.get('runId')}  项目={run.get('projectId')}  引擎={run.get('engine') or '-'}  "
            f"结束={run.get('finishedAt') or '-'}  {count_text or '无计数'}"
        )
        lines.append(f"   目录：{run.get('runDir')}")
    return "\n".join(lines)


def render_report_text(report: JsonDict) -> str:
    counts = report.get("counts") or {}
    count_text = "，".join(f"{key}={value}" for key, value in counts.items() if key != "reused") or "无"
    lines = [
        f"运行：{report.get('runId')}（项目 {report.get('projectId')}）",
        f"目录：{report.get('runDir')}",
        f"开始 / 结束：{report.get('startedAt')} / {report.get('finishedAt')}",
        f"源码 ZIP：{report.get('sourceZip')}（SHA-256 {report.get('sourceSha256')}）",
        f"计数：{count_text}" + (f"（其中复用={counts.get('reused')}）" if counts.get("reused") else ""),
    ]
    outcomes = report.get("outcomes") or []
    lines.append(f"逐条结果（共 {len(outcomes)} 条）：")
    for item in outcomes:
        detail = item.get("error") or ""
        if item.get("status") == "TEMPLATE":
            missing = ", ".join(item.get("missingFields") or [])
            detail = f"缺少 {missing}" if missing else detail
        suffix = f"  {detail}" if detail else ""
        lines.append(
            f"  - {item.get('defectId')} [{item.get('status')}] "
            f"{item.get('filePath')}:{item.get('lineNum')}{suffix}"
        )
    groups = [
        ("失败", report.get("failures") or []),
        ("待绑定模板", report.get("templates") or []),
        ("待审批", report.get("approvals") or []),
        ("需人工处理", report.get("needsAttention") or []),
    ]
    for label, items in groups:
        if not items:
            continue
        lines.append(f"{label}（{len(items)}）：")
        for item in items:
            parts = [
                str(item.get(key)) for key in
                ("defectId", "status", "error", "errorKind", "missingFields", "reason", "packageDir")
                if item.get(key) not in (None, "", [])
            ]
            lines.append("  - " + " / ".join(parts))
    if report.get("markdownPath"):
        lines.append(f"Markdown：{report.get('markdownPath')}")
    return "\n".join(lines)


def render_prune_text(result: JsonDict) -> str:
    lines = [
        f"输出目录：{result.get('outputDir')}（扫描 {result.get('scanned', 0)} 个运行，"
        f"保留最近 {result.get('keep', 0)} 个，按时间跳过 {result.get('skipped', 0)} 个）"
    ]
    candidates = result.get("candidates") or []
    if result.get("apply"):
        lines.append(
            f"已删除 {len(result.get('deleted') or [])} 个运行目录，"
            f"释放 {_human_size(int(result.get('freedBytes') or 0))}"
        )
    else:
        lines.append(
            f"预演：将删除 {len(candidates)} 个运行目录"
            f"（{_human_size(int(result.get('plannedBytes') or 0))}）"
        )
    for item in candidates:
        lines.append(
            f"  - {item.get('name')}  project={item.get('projectId') or '-'}  "
            f"finishedAt={item.get('finishedAt') or '-'}  {_human_size(int(item.get('sizeBytes') or 0))}"
        )
    for item in result.get("errors") or []:
        lines.append(f"  删除失败：{item.get('name')}: {item.get('error')}")
    if not result.get("apply"):
        lines.append("提示：未加 --apply，未删除任何文件。")
    elif not candidates:
        lines.append("没有需要清理的运行。")
    return "\n".join(lines)
