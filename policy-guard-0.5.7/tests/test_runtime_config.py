"""Runtime JSON config controls integration worker concurrency (16/32) and timeout."""

import json

import pytest

from app.core import runtime_config as rc
from app.core.integration_worker import Coordinator


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch, tmp_path):
    monkeypatch.setenv("POLICY_GUARD_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", "")
    monkeypatch.delenv("POLICY_GUARD_TASK_WORKERS", raising=False)
    monkeypatch.delenv("POLICY_GUARD_TASK_TIMEOUT_SECONDS", raising=False)


def _default_file(tmp_path, payload):
    settings = tmp_path / "data" / "settings"
    settings.mkdir(parents=True, exist_ok=True)
    path = settings / "runtime.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_defaults_and_env_values_clamp_to_32(monkeypatch):
    assert rc.task_workers() == 1
    assert rc.task_timeout_seconds() == 60.0
    monkeypatch.setenv("POLICY_GUARD_TASK_WORKERS", "16")
    monkeypatch.setenv("POLICY_GUARD_TASK_TIMEOUT_SECONDS", "120")
    assert rc.task_workers() == 16
    assert rc.task_timeout_seconds() == 120.0
    monkeypatch.setenv("POLICY_GUARD_TASK_WORKERS", "99")
    assert rc.task_workers() == 32
    monkeypatch.setenv("POLICY_GUARD_TASK_WORKERS", "oops")
    with pytest.raises(ValueError, match="POLICY_GUARD_TASK_WORKERS"):
        rc.task_workers()


def test_default_config_file_sets_16_and_32_and_wins_over_env(monkeypatch, tmp_path):
    monkeypatch.delenv("POLICY_GUARD_CONFIG_FILE")
    monkeypatch.setenv("POLICY_GUARD_TASK_WORKERS", "4")
    monkeypatch.setenv("POLICY_GUARD_TASK_TIMEOUT_SECONDS", "90")
    _default_file(tmp_path, {"task_workers": 16, "task_timeout_seconds": 300})
    assert rc.task_workers() == 16
    assert rc.task_timeout_seconds() == 300.0
    _default_file(tmp_path, {"task_workers": 32})
    assert rc.task_workers() == 32
    assert rc.task_timeout_seconds() == 90.0  # missing key falls back to env


def test_explicit_config_file_path_and_disabled_value(monkeypatch, tmp_path):
    custom = tmp_path / "custom" / "runtime.json"
    custom.parent.mkdir()
    custom.write_text(json.dumps({"task_workers": 32, "task_timeout_seconds": 45}), encoding="utf-8")
    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", str(custom))
    assert rc.task_workers() == 32
    assert rc.task_timeout_seconds() == 45.0
    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", "")
    monkeypatch.setenv("POLICY_GUARD_TASK_WORKERS", "8")
    assert rc.task_workers() == 8


@pytest.mark.parametrize("payload", [
    {"task_workers": 33},
    {"task_workers": 0},
    {"task_workers": "16"},
    {"task_workers": True},
    {"task_timeout_seconds": 0},
    {"task_timeout_seconds": "60"},
    [16],
])
def test_invalid_runtime_config_is_rejected(monkeypatch, tmp_path, payload):
    path = tmp_path / "runtime.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", str(path))
    with pytest.raises(ValueError):
        if isinstance(payload, dict) and "task_workers" in payload:
            rc.task_workers()
        elif isinstance(payload, dict) and "task_timeout_seconds" in payload:
            rc.task_timeout_seconds()
        else:
            rc.load_runtime_config()


def test_broken_json_config_is_rejected(monkeypatch, tmp_path):
    path = tmp_path / "runtime.json"
    path.write_text("{not json", encoding="utf-8")
    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", str(path))
    with pytest.raises(ValueError, match="JSON"):
        rc.load_runtime_config()


def test_coordinator_reads_runtime_config(monkeypatch, tmp_path):
    path = tmp_path / "runtime.json"
    path.write_text(json.dumps({"task_workers": 32, "task_timeout_seconds": 111}), encoding="utf-8")
    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", str(path))
    coordinator = Coordinator(tmp_path / "integration-root")
    assert coordinator.limit == 32
    assert coordinator.timeout == 111.0

    monkeypatch.setenv("POLICY_GUARD_CONFIG_FILE", "")
    monkeypatch.setenv("POLICY_GUARD_TASK_WORKERS", "16")
    monkeypatch.setenv("POLICY_GUARD_TASK_TIMEOUT_SECONDS", "75")
    coordinator = Coordinator(tmp_path / "integration-root")
    assert coordinator.limit == 16
    assert coordinator.timeout == 75.0
