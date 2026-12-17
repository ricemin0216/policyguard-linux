"""Linux deployment scripts and platform-neutral defaults."""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

BASE = Path(__file__).resolve().parents[1]
LINUX = BASE / "deploy" / "linux"


def _shell() -> str:
    shell = shutil.which("sh") or shutil.which("bash")
    if not shell:
        pytest.skip("POSIX shell not available")
    return shell


def _load(script: str):
    spec = importlib.util.spec_from_file_location(script.replace(".py", ""), BASE / "scripts" / script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_linux_scripts_selftest():
    proc = subprocess.run([_shell(), str(LINUX / "selftest.sh")], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert "linux selftest passed" in proc.stdout
    assert "FAIL" not in proc.stdout


def test_linux_script_syntax():
    shell = _shell()
    scripts = sorted(LINUX.glob("*.sh")) + [
        BASE / "scripts" / "start-local-policyguard.sh",
        BASE / "scripts" / "build_offline_bundle.sh",
    ]
    assert len(scripts) >= 11
    for script in scripts:
        proc = subprocess.run([shell, "-n", str(script)], capture_output=True, text=True)
        assert proc.returncode == 0, f"{script.name}: {proc.stderr}"


def test_env_file_default_prefers_linux_then_windows(tmp_path):
    loadtest = _load("loadtest_agent.py")
    soak = _load("soak_agent.py")
    for index, module in enumerate((loadtest, soak)):
        root = tmp_path / str(index)
        root.mkdir()
        assert module.default_env_file(root) == "deploy/linux/.env"
        (root / "deploy" / "windows").mkdir(parents=True)
        (root / "deploy" / "windows" / ".env").write_text("PG_PROXY_TOKEN=x\n", encoding="utf-8")
        assert module.default_env_file(root) == "deploy/windows/.env"
        (root / "deploy" / "linux").mkdir(parents=True)
        (root / "deploy" / "linux" / ".env").write_text("PG_PROXY_TOKEN=x\n", encoding="utf-8")
        assert module.default_env_file(root) == "deploy/linux/.env"


def test_loadtest_and_soak_do_not_hardcode_windows_env_default():
    for name in ("loadtest_agent.py", "soak_agent.py"):
        text = (BASE / "scripts" / name).read_text(encoding="utf-8")
        assert 'default="deploy/windows/.env"' not in text
        assert 'default=os.environ.get("PG_AGENT_ENV_FILE") or default_env_file()' in text


def test_mcp_examples_are_valid_json():
    windows = json.loads((BASE / "examples" / "mcp.json").read_text(encoding="utf-8"))
    linux = json.loads((BASE / "examples" / "mcp.linux.json").read_text(encoding="utf-8"))
    assert "policyguard" in windows["mcpServers"]
    assert "policyguard" in linux["mcpServers"]
    assert "\\" not in linux["mcpServers"]["policyguard"]["env"]["PG_AGENT_MCP_DIR"]
