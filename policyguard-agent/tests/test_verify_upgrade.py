"""Upgrade verification regression."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
VERIFY = BASE / "remediation" / "upgrade_packages" / "verify_upgrade.py"
BEFORE = BASE / "remediation" / "asset_inventory" / "sbom_collection" / "testdata" / "submissions" / "PG-001_apache__tika_demo.cdx.json"


def make_after(tmp_path: Path, version: str, present: bool = True) -> Path:
    doc = json.loads(BEFORE.read_text(encoding="utf-8"))
    if present:
        doc["components"] = [
            {"type": "library", "group": "org.apache.tika", "name": "tika-core",
             "version": version, "purl": f"pkg:maven/org.apache.tika/tika-core@{version}"}
        ]
    else:
        doc["components"] = []
    path = tmp_path / f"after-{version}.cdx.json"
    path.write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")
    return path


def run(group: str, before: Path | None, after: Path, out: Path):
    cmd = [sys.executable, str(VERIFY), "--group", group, "--after", str(after), "--json", str(out)]
    if before:
        cmd += ["--before", str(before)]
    return subprocess.run(cmd, capture_output=True, text=True)


def test_upgrade_pass_and_fail(tmp_path):
    after_ok = make_after(tmp_path, "3.3.2")
    proc = run("PG-001", BEFORE, after_ok, tmp_path / "ok.json")
    assert proc.returncode == 0, proc.stderr or proc.stdout
    result = json.loads((tmp_path / "ok.json").read_text(encoding="utf-8"))
    assert result["status"] == "passed"
    assert result["before_versions"] == ["3.2.0"]
    assert result["after_versions"] == ["3.3.2"]

    after_old = make_after(tmp_path, "3.2.1")
    proc = run("PG-001", BEFORE, after_old, tmp_path / "old.json")
    assert proc.returncode == 1
    result = json.loads((tmp_path / "old.json").read_text(encoding="utf-8"))
    assert any("below all target" in e for e in result["errors"])

    after_missing = make_after(tmp_path, "0", present=False)
    proc = run("PG-001", BEFORE, after_missing, tmp_path / "missing.json")
    assert proc.returncode == 1
    result = json.loads((tmp_path / "missing.json").read_text(encoding="utf-8"))
    assert any("component not found" in e for e in result["errors"])
