"""Optional harness/MCP path sandbox (PG_AGENT_ALLOWED_ROOTS / --allowed-roots)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from policyguard_agent.cli import build_parser
from policyguard_agent.config import AgentConfig
from policyguard_agent.path_guard import PathGuard, PathNotAllowed, parse_allowed_roots
from policyguard_agent.tools import ToolRegistry


def test_parse_allowed_roots_and_path_guard(tmp_path, monkeypatch):
    root = tmp_path / "allowed"
    sub = root / "sub"
    outside = tmp_path / "outside"
    sub.mkdir(parents=True)
    outside.mkdir()
    raw = os.pathsep.join([str(root), "  ", str(root)])
    roots = parse_allowed_roots(raw)
    assert roots == (root.resolve(),)
    guard = PathGuard(roots)
    assert guard.enabled is True
    assert guard.check(sub / "file.txt") == (sub / "file.txt").resolve()
    with pytest.raises(PathNotAllowed) as exc:
        guard.check(outside / "secret.txt")
    assert exc.value.code == "PATH_NOT_ALLOWED"
    assert "PG_AGENT_ALLOWED_ROOTS" in str(exc.value)
    with pytest.raises(PathNotAllowed):
        guard.check(root / ".." / "outside" / "secret.txt")
    with pytest.raises(PathNotAllowed):
        guard.check(Path(str(root) + "2") / "file.txt")
    monkeypatch.chdir(tmp_path)
    assert guard.check(Path("allowed") / "relative.txt") == (root / "relative.txt").resolve()
    disabled = PathGuard(())
    assert disabled.enabled is False
    assert disabled.summary() == {"enabled": False, "allowedRoots": []}
    assert disabled.check(outside / "x.txt") == (outside / "x.txt").resolve()


def test_allowed_roots_env_and_cli_options(tmp_path, monkeypatch):
    root = tmp_path / "root"
    root.mkdir()
    monkeypatch.setenv("PG_AGENT_ALLOWED_ROOTS", str(root))
    config = AgentConfig.from_env()
    assert config.allowed_roots == str(root)
    assert AgentConfig.from_env(allowed_roots="").allowed_roots == ""
    with pytest.raises(ValueError, match="allowed_roots"):
        AgentConfig(allowed_roots=123)  # type: ignore[arg-type]
    mcp_args = build_parser().parse_args(["mcp", "--allowed-roots", str(root)])
    assert mcp_args.allowed_roots == str(root)
    serve_args = build_parser().parse_args(["serve", "--allowed-roots", str(root)])
    assert serve_args.allowed_roots == str(root)


def test_tool_registry_sandbox_allows_roots_and_blocks_escape(stub, tmp_path):
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    config = AgentConfig(base_url=stub, allowed_roots=str(allowed))
    registry = ToolRegistry(config, work_dir=allowed / "mcp")
    try:
        assert registry.path_guard.summary() == {
            "enabled": True, "allowedRoots": [str(allowed.resolve())],
        }
        inside = registry.call("pg_plan_binding", {
            "project_id": "P1", "target_base_url": "https://demo.internal",
            "out_path": str(allowed / "out.json"),
        })
        assert inside["ok"] is True
        assert (allowed / "out.json").is_file()
        default = registry.call("pg_plan_binding", {
            "project_id": "P1", "target_base_url": "https://demo.internal",
        })
        assert default["ok"] is True
        assert (allowed / "mcp" / "bindings_fragment.json").is_file()
        denied = registry.call("pg_plan_binding", {
            "project_id": "P1", "target_base_url": "https://demo.internal",
            "out_path": str(outside / "out.json"),
        })
        assert denied["ok"] is False
        assert denied["error"]["type"] == "PathNotAllowed"
        assert denied["error"]["code"] == "PATH_NOT_ALLOWED"
        assert not (outside / "out.json").exists()
    finally:
        registry.close()


def test_tool_registry_sandbox_blocks_outside_reads_and_default_dirs(stub, tmp_path):
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()
    outside_vuln = outside / "vuln.json"
    outside_vuln.write_text("{}", encoding="utf-8")
    config = AgentConfig(
        base_url=stub, allowed_roots=str(allowed), output_dir=outside / "runs",
    )
    registry = ToolRegistry(config, work_dir=allowed / "mcp")
    try:
        denied_read = registry.call("pg_validate_policy", {
            "policy": {}, "vuln_path": str(outside_vuln),
        })
        assert denied_read["ok"] is False
        assert denied_read["error"]["code"] == "PATH_NOT_ALLOWED"
        denied_runs = registry.call("pg_runs", {})
        assert denied_runs["ok"] is False
        assert denied_runs["error"]["code"] == "PATH_NOT_ALLOWED"
        denied_export = registry.call("pg_export_policy", {
            "vuln": {}, "out_path": str(outside / "report.docx"),
        })
        assert denied_export["ok"] is False
        assert denied_export["error"]["code"] == "PATH_NOT_ALLOWED"
        denied_visual = registry.call("pg_analyze_policy", {
            "kind": "finding", "visual_report_out": str(outside / "visual-report.html"),
        })
        assert denied_visual["ok"] is False
        assert denied_visual["error"]["code"] == "PATH_NOT_ALLOWED"
        assert not (outside / "visual-report.html").exists()
        denied_pdf = registry.call("pg_analyze_policy", {
            "kind": "finding", "pdf_report_out": str(outside / "visual-report.pdf"),
        })
        assert denied_pdf["ok"] is False
        assert denied_pdf["error"]["code"] == "PATH_NOT_ALLOWED"
        assert not (outside / "visual-report.pdf").exists()
    finally:
        registry.close()
    outside_work = ToolRegistry(config, work_dir=outside / "mcp")
    try:
        denied_default = outside_work.call("pg_plan_binding", {
            "project_id": "P1", "target_base_url": "https://demo.internal",
        })
        assert denied_default["ok"] is False
        assert denied_default["error"]["code"] == "PATH_NOT_ALLOWED"
        denied_export_default = outside_work.call("pg_export_policy", {"vuln": {}})
        assert denied_export_default["ok"] is False
        assert denied_export_default["error"]["code"] == "PATH_NOT_ALLOWED"
        denied_zip_dir = outside_work.call("pg_download_package", {
            "task_id": "T1", "dest_dir": str(allowed / "package"),
        })
        assert denied_zip_dir["ok"] is False
        assert denied_zip_dir["error"]["code"] == "PATH_NOT_ALLOWED"
    finally:
        outside_work.close()


def test_tool_registry_without_allowed_roots_keeps_previous_behavior(stub, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    registry = ToolRegistry(AgentConfig(base_url=stub), work_dir=outside / "mcp")
    try:
        result = registry.call("pg_plan_binding", {
            "project_id": "P1", "target_base_url": "https://demo.internal",
            "out_path": str(outside / "out.json"),
        })
        assert result["ok"] is True
        assert (outside / "out.json").is_file()
    finally:
        registry.close()
