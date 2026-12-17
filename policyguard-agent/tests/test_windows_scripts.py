"""Windows deployment script checks (skipped on non-Windows CI)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parents[1]
WINDOWS = BASE / "deploy" / "windows"


def test_windows_scripts_selftest():
    powershell = shutil.which("powershell")
    if not powershell:
        pytest.skip("PowerShell not available")
    proc = subprocess.run(
        [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass",
         "-File", str(WINDOWS / "selftest.ps1")],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "windows selftest passed" in proc.stdout
    assert "FAIL" not in proc.stdout


def test_task_runner_runs_start_in_process():
    text = (WINDOWS / "run-task.ps1").read_text(encoding="utf-8")
    assert "& $start" in text
    assert "-File $start" not in text


def test_login_task_uses_limited_run_level():
    text = (WINDOWS / "install-task.ps1").read_text(encoding="utf-8")
    assert "LogonType Interactive -RunLevel Limited" in text
    assert "LogonType ServiceAccount -RunLevel Highest" in text


def test_install_task_whatif():
    powershell = shutil.which("powershell")
    if not powershell:
        pytest.skip("PowerShell not available")
    if not (WINDOWS / ".env").exists() or not (WINDOWS / "certs" / "tls.crt").exists():
        pytest.skip("local .env/certs not present")
    proc = subprocess.run(
        [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass",
         "-File", str(WINDOWS / "install-task.ps1"), "-WhatIf"],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "Task name" in proc.stdout
    assert "PolicyGuardAgent" in proc.stdout
