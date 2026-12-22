"""Env-file loading: pinned LLM/Agent settings without overriding explicit process env."""

from __future__ import annotations

import os

import pytest

from policyguard_agent.env_file import default_env_file, load_env_file, parse_env_file


@pytest.fixture(autouse=True)
def clean_keys(monkeypatch):
    for key in (
        "PG_AGENT_ENV_FILE",
        "PG_AGENT_LLM_BASE_URL",
        "PG_AGENT_LLM_MODEL",
        "PG_AGENT_ANALYSIS_MODE",
        "PG_AGENT_INSTANCE_ID",
    ):
        monkeypatch.delenv(key, raising=False)


def test_parse_and_load_env_file_without_override(monkeypatch, tmp_path, capsys):
    env_path = tmp_path / "agent.env"
    env_path.write_text(
        "# pinned settings\n"
        'export PG_AGENT_LLM_BASE_URL="https://api.deepseek.com/v1"\n'
        "PG_AGENT_LLM_MODEL='deepseek-flash'\n"
        "PG_AGENT_ANALYSIS_MODE=auto\n"
        "UNRELATED=ignored\n",
        encoding="utf-8",
    )
    env_path.chmod(0o600)
    monkeypatch.setenv("PG_AGENT_ENV_FILE", str(env_path))
    monkeypatch.setenv("PG_AGENT_LLM_MODEL", "process-model")
    target = load_env_file()
    assert target == env_path
    assert os.environ["PG_AGENT_LLM_BASE_URL"] == "https://api.deepseek.com/v1"
    assert os.environ["PG_AGENT_LLM_MODEL"] == "process-model"
    assert os.environ["PG_AGENT_ANALYSIS_MODE"] == "auto"
    assert "UNRELATED" not in os.environ
    assert capsys.readouterr().err == ""


def test_missing_or_disabled_env_file(monkeypatch, tmp_path, capsys):
    missing = tmp_path / "missing.env"
    monkeypatch.setenv("PG_AGENT_ENV_FILE", str(missing))
    assert load_env_file() is None
    assert "不存在" in capsys.readouterr().err

    monkeypatch.setenv("PG_AGENT_ENV_FILE", "   ")
    assert load_env_file() is None
    assert capsys.readouterr().err == ""


def test_parse_env_file_rejects_invalid_lines(tmp_path):
    bad_line = tmp_path / "bad.env"
    bad_line.write_text("NOT_A_PAIR\n", encoding="utf-8")
    with pytest.raises(ValueError, match="KEY=VALUE"):
        parse_env_file(bad_line)

    bad_name = tmp_path / "bad_name.env"
    bad_name.write_text("1BAD=value\n", encoding="utf-8")
    with pytest.raises(ValueError, match="非法变量名"):
        parse_env_file(bad_name)

    with pytest.raises(ValueError, match="无法读取"):
        parse_env_file(tmp_path / "absent.env")


def test_open_permissions_warn(monkeypatch, tmp_path, capsys):
    if os.name == "nt":
        pytest.skip("POSIX permissions only")
    env_path = tmp_path / "open.env"
    env_path.write_text("PG_AGENT_INSTANCE_ID=agent-from-file\n", encoding="utf-8")
    env_path.chmod(0o644)
    monkeypatch.setenv("PG_AGENT_ENV_FILE", str(env_path))
    assert load_env_file() == env_path
    assert "chmod 600" in capsys.readouterr().err
    assert os.environ["PG_AGENT_INSTANCE_ID"] == "agent-from-file"


def test_cli_main_loads_env_file(monkeypatch, tmp_path, capsys):
    env_path = tmp_path / "agent.env"
    env_path.write_text("PG_AGENT_INSTANCE_ID=agent-from-file\n", encoding="utf-8")
    env_path.chmod(0o600)
    monkeypatch.setenv("PG_AGENT_ENV_FILE", str(env_path))
    from policyguard_agent.cli import main

    assert main(["strategy-types"]) == 0
    assert os.environ["PG_AGENT_INSTANCE_ID"] == "agent-from-file"
    assert '"vuln_strategy_map"' in capsys.readouterr().out


def test_default_env_file_uses_xdg(monkeypatch, tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX XDG layout")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert default_env_file() == tmp_path / "policyguard" / "agent.env"
