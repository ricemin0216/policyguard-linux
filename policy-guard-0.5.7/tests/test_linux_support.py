"""Linux deployment and POSIX platform-branch checks."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
LINUX = ROOT / "deploy" / "linux"


def _shell() -> str:
    shell = shutil.which("sh") or shutil.which("bash")
    if not shell:
        pytest.skip("POSIX shell not available")
    return shell


def test_linux_deploy_scripts_selftest():
    proc = subprocess.run([_shell(), str(LINUX / "selftest.sh")], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "linux selftest passed" in proc.stdout
    assert "FAIL" not in proc.stdout


def test_build_sh_is_posix_shell_syntax():
    proc = subprocess.run([_shell(), "-n", str(ROOT / "packaging" / "build.sh")], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    text = (ROOT / "packaging" / "build.sh").read_text(encoding="utf-8")
    assert ".venv-macos/bin/python" in text  # macOS kept
    assert ".venv/bin/python" in text  # Linux/macOS default venv


def test_linux_data_dir_uses_xdg(monkeypatch, tmp_path):
    from app.core import code_workflow

    monkeypatch.setattr(code_workflow.sys, "platform", "linux")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    monkeypatch.delenv("POLICY_GUARD_DATA_DIR", raising=False)
    assert code_workflow.data_dir() == tmp_path / "policy-guard"


def test_windows_data_dir_branch_kept(monkeypatch, tmp_path):
    from app.core import code_workflow

    monkeypatch.setattr(code_workflow.sys, "platform", "win32")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.delenv("POLICY_GUARD_DATA_DIR", raising=False)
    assert code_workflow.data_dir() == tmp_path / "PolicyGuard"


def test_discover_core_prefers_override(monkeypatch, tmp_path):
    from app.scanning import scanner

    core = tmp_path / "semgrep-core"
    core.write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(scanner.sys, "platform", "linux")
    monkeypatch.setenv("POLICY_GUARD_SEMGREP_CORE", str(core))
    assert scanner.discover_core() == core.resolve()


def test_launcher_parses_host_and_port_options():
    from app import launcher

    args = ["--host", "0.0.0.0", "--port", "9000", "--no-browser"]
    assert launcher._option(args, "--host", launcher.DEFAULT_HOST) == "0.0.0.0"
    assert launcher._option(args, "--port", str(launcher.DEFAULT_PORT)) == "9000"
    assert launcher._option([], "--host", launcher.DEFAULT_HOST) == launcher.DEFAULT_HOST
