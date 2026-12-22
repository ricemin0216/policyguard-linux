"""Read-only environment self-check used by `pg-agent doctor`."""

from __future__ import annotations

import os
import platform
import sqlite3
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from policyguard_engine import ENGINE_VERSION
from policyguard_engine.paths import engine_root
from policyguard_engine.scanning import discover_core

from . import __version__
from .client import build_client
from .path_guard import PathGuard
from .serve_guard import ServeGuard
from .tool_policy import ToolPolicy
from .type_aliases import JsonDict

if TYPE_CHECKING:
    from .config import AgentConfig

_STATUSES = ("ok", "warn", "fail", "skipped")
_LABELS = {"ok": "OK", "warn": "WARN", "fail": "FAIL", "skipped": "SKIP"}


def _check(name: str, status: str, detail: str, hint: str | None = None) -> JsonDict:
    return {"name": name, "status": status, "detail": detail, "hint": hint}


def _writable_target(path: Path) -> tuple[bool, str]:
    root = path.expanduser()
    if root.exists() and not root.is_dir():
        return False, f"{root} 不是目录"
    probe = root if root.exists() else root.parent
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if not probe.is_dir():
        return False, f"{probe} 不是目录"
    if not os.access(probe, os.W_OK | os.X_OK):
        return False, f"{probe} 不可写"
    if root.exists():
        return True, str(root)
    return True, f"{root}（不存在，首次运行时创建）"


def _engine_data_check(config: AgentConfig) -> JsonDict:
    if getattr(config, "engine", "remote") != "local":
        return _check("engine-data", "skipped", "remote 模式不读写本地引擎数据目录")
    root = config.engine_data_dir.expanduser()
    writable, detail = _writable_target(root)
    if not writable:
        return _check("engine-data", "fail", detail, "检查 --engine-data / PG_AGENT_ENGINE_DATA 的路径与权限")
    db_path = root / "integration.sqlite3"
    if db_path.is_file():
        try:
            conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
            try:
                conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
            finally:
                conn.close()
        except sqlite3.Error as exc:
            return _check("engine-data", "fail", f"{detail}（integration.sqlite3 不可读：{exc}）",
                          "先备份数据库，再检查文件权限或损坏情况")
    return _check("engine-data", "ok", detail)


def _service_check(config: AgentConfig, check_service: bool) -> JsonDict:
    if not check_service:
        return _check("service", "skipped", "已指定 --no-service")
    if getattr(config, "engine", "remote") == "local":
        return _check("service", "ok", "local://engine（进程内引擎，无需远端服务）")
    client = build_client(config)
    try:
        health = client.health()
    except Exception as exc:
        return _check("service", "fail", f"{type(exc).__name__}: {exc}",
                      "检查 --base-url、--token、--no-verify-tls 与服务/网关状态；纯离线可用 --engine local")
    finally:
        client.close()
    if not health.get("alive"):
        return _check("service", "fail", f"{config.base_url} alive=false", "服务健康检查未通过")
    return _check("service", "ok", f"{config.base_url} alive=true")


def run_checks(config: AgentConfig, check_service: bool = True) -> JsonDict:
    """Collect read-only environment checks; never creates engine data or probes by default in local mode."""
    checks: list[JsonDict] = []
    python_version = platform.python_version()
    if sys.version_info >= (3, 11):
        checks.append(_check("python", "ok", python_version))
    else:
        checks.append(_check("python", "fail", python_version, "需要 Python 3.11 或更高版本"))

    rules = engine_root() / "assets" / "rules" / "scanning.yml"
    if rules.is_file():
        checks.append(_check("rules", "ok", str(rules)))
    else:
        checks.append(_check("rules", "fail", f"缺少 {rules}", "vendored 引擎资源缺失，请重新安装 policyguard-agent"))

    core = discover_core()
    if core is not None:
        checks.append(_check("semgrep-core", "ok", str(core)))
    else:
        checks.append(_check(
            "semgrep-core", "warn", "未找到",
            "scan 与 /api/v1/code/scan 依赖 semgrep-core（安装 semgrep 或设置 POLICY_GUARD_SEMGREP_CORE）；"
            "已确认缺陷的 run 不受影响",
        ))

    checks.append(_engine_data_check(config))

    writable, output_detail = _writable_target(config.output_dir)
    if writable:
        checks.append(_check("output-dir", "ok", output_detail))
    else:
        checks.append(_check("output-dir", "fail", output_detail, "检查 --out / PG_AGENT_OUTPUT_DIR 的路径与权限"))

    checks.append(_service_check(config, check_service))

    summary = {status: sum(1 for item in checks if item["status"] == status) for status in _STATUSES}
    return {
        "agentVersion": __version__,
        "engineVersion": ENGINE_VERSION,
        "engine": getattr(config, "engine", "remote"),
        "ok": summary["fail"] == 0,
        "summary": summary,
        "checks": checks,
        "toolPolicy": ToolPolicy.from_config(config).summary(),
        "servePolicy": ServeGuard.from_config(config).summary(),
        "pathSandbox": PathGuard.from_config(config.allowed_roots).summary(),
    }


def render_text(report: JsonDict) -> str:
    lines = [
        f"PolicyGuard Agent 自检（agent {report.get('agentVersion')} / engine {report.get('engineVersion')}"
        f" / 模式 {report.get('engine')}）"
    ]
    for check in report.get("checks") or []:
        status = str(check.get("status"))
        lines.append(f"[{_LABELS.get(status, status.upper())}] {check.get('name')}: {check.get('detail')}")
        if check.get("hint"):
            lines.append(f"       提示：{check.get('hint')}")
    summary = report.get("summary") or {}
    verdict = "通过" if report.get("ok") else "未通过"
    counts = "，".join(f"{key}={summary.get(key, 0)}" for key in _STATUSES)
    lines.append(f"结论：{verdict}（{counts}）")
    return "\n".join(lines)
