"""Production metadata helper regression."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
SBOM = BASE / "remediation" / "asset_inventory" / "sbom_collection"
MAKE_META = SBOM / "submissions" / "make_meta.py"
EXAMPLE = BASE / "examples" / "production_submission" / "PG-001_apache__tika.cdx.json"


def run_make(sbom: Path, output: Path, *extra):
    return subprocess.run(
        [
            sys.executable, str(MAKE_META),
            "--sbom", str(sbom),
            "--asset-unit", "test-unit",
            "--deployment", "container",
            "--submitter", "ci-test",
            "--tool", "syft test",
            "--evidence", "test evidence",
            "--output", str(output),
            *extra,
        ],
        capture_output=True, text=True,
    )


def test_make_meta_writes_hash_and_fields(tmp_path):
    sbom = tmp_path / "PG-001_test.cdx.json"
    sbom.write_bytes(EXAMPLE.read_bytes())
    out = tmp_path / "PG-001_test.meta.json"
    proc = run_make(sbom, out)
    assert proc.returncode == 0, proc.stderr
    meta = json.loads(out.read_text(encoding="utf-8"))
    assert meta["group_id"] == "PG-001"
    assert meta["environment"] == "production"
    assert meta["sbom_sha256"] == hashlib.sha256(sbom.read_bytes()).hexdigest()

    proc = run_make(sbom, out)
    assert proc.returncode != 0
    assert "use --force" in proc.stderr


def test_make_meta_rejects_reference_and_unknown_group(tmp_path):
    doc = json.loads(EXAMPLE.read_text(encoding="utf-8"))
    doc.setdefault("metadata", {}).setdefault("properties", []).append(
        {"name": "policyguard.reference", "value": "true"}
    )
    reference = tmp_path / "PG-001_reference.cdx.json"
    reference.write_text(json.dumps(doc), encoding="utf-8")
    proc = run_make(reference, tmp_path / "ref.meta.json")
    assert proc.returncode != 0
    assert "reference/dry-run" in proc.stderr

    unknown = tmp_path / "PG-999_unknown.cdx.json"
    unknown.write_bytes(EXAMPLE.read_bytes())
    proc = run_make(unknown, tmp_path / "unknown.meta.json")
    assert proc.returncode != 0
    assert "unknown group" in proc.stderr
