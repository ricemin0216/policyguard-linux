"""CI wiring checks for the SBOM collection dry-run."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

BASE = Path(__file__).resolve().parents[1]
COLLECTION = BASE / "remediation" / "asset_inventory" / "sbom_collection"


def test_github_workflow_triggers_and_gate():
    path = BASE / ".github" / "workflows" / "sbom-collection.yml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    # PyYAML 1.1 treats the key "on" as boolean True; accept either.
    triggers = data.get("on", data.get(True))
    assert triggers is not None
    assert "schedule" in triggers
    assert "workflow_dispatch" in triggers
    assert "push" in triggers
    text = path.read_text(encoding="utf-8")
    assert "ci/run_ci_gate.py --check-submissions" in text
    assert "ci/production_gate.py" in text
    assert "actions/upload-artifact" in text


def test_gitlab_template_and_gate_script():
    gitlab = COLLECTION / "ci" / "gitlab-ci.yml"
    data = yaml.safe_load(gitlab.read_text(encoding="utf-8"))
    assert "sbom-collection" in data
    assert "run_ci_gate.py --check-submissions" in gitlab.read_text(encoding="utf-8")

    proc = subprocess.run(
        [sys.executable, str(COLLECTION / "ci" / "run_ci_gate.py"), "--help"],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0
    assert "--check-submissions" in proc.stdout
