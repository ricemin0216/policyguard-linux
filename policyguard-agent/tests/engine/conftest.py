"""Shared isolation for engine-only tests (no FastAPI app / no PolicyGuard service)."""

from __future__ import annotations

import pytest

from policyguard_engine.scanning import discover_core

_SCAN_TEST_FILES = ("test_scanning.py", "test_scanner_boundary_fixes.py", "test_correctness_055.py")


def pytest_collection_modifyitems(config, items):
    """Skip static-scan test modules when no semgrep-core binary is available.

    Provide one via ``PG_AGENT_SEMGREP_CORE``/``POLICY_GUARD_SEMGREP_CORE``, a
    ``semgrep==1.182.1`` install, or ``scripts/build_offline_bundle.sh`` (bundles it).
    """
    if discover_core() is not None:
        return
    skip = pytest.mark.skip(reason="semgrep-core not available; set PG_AGENT_SEMGREP_CORE")
    for item in items:
        if any(part in item.nodeid for part in _SCAN_TEST_FILES):
            item.add_marker(skip)


@pytest.fixture(autouse=True)
def isolated_engine_data(monkeypatch, tmp_path):
    monkeypatch.delenv("PG_AGENT_ENGINE_DATA", raising=False)
    monkeypatch.setenv("POLICY_GUARD_DATA_DIR", str(tmp_path / "engine-data"))
