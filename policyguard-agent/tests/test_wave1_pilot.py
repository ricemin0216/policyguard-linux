"""Wave 1 artifact-level pilot invariants."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
PILOT = BASE / "remediation" / "upgrade_packages" / "wave1" / "pilot"
SCRIPT = PILOT / "run_wave1_pilot.py"


def load_script():
    spec = importlib.util.spec_from_file_location("wave1_pilot", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pilot_results_and_evidence():
    data = json.loads((PILOT / "pilot_results.json").read_text(encoding="utf-8"))
    summary = data["summary"]
    assert summary["total"] == 12
    assert summary["passed"] == 12
    assert summary["failed"] == 0
    assert summary["pg_verified"] == 7
    assert summary["generic_checked"] == 5

    groups = data["groups"]
    assert len(groups) == 12
    pg_map = {g["seq"]: g["pg_group"] for g in groups if g.get("pg_group")}
    assert pg_map == {2: "PG-005", 3: "PG-008", 4: "PG-009", 6: "PG-010",
                      7: "PG-011", 9: "PG-013", 10: "PG-014"}

    for group in groups:
        assert group["status"] == "passed", group["repo"]
        assert group["before_version"] != group["target_version"]
        for side in ("before", "after"):
            artifact = group["artifacts"][side]
            assert len(artifact["sha256"]) == 64
            assert artifact["size"] > 0
            assert artifact["url"].startswith("https://")
            assert artifact.get("metadata_check")
        before_sbom = json.loads((PILOT / group["sboms"]["before"]).read_text(encoding="utf-8"))
        after_sbom = json.loads((PILOT / group["sboms"]["after"]).read_text(encoding="utf-8"))
        assert before_sbom["bomFormat"] == "CycloneDX"
        assert before_sbom["components"][0]["version"] == group["before_version"]
        assert after_sbom["components"][0]["version"] == group["target_version"]
        assert before_sbom["components"][0]["purl"] != after_sbom["components"][0]["purl"]
        verification = group["verification"]
        if group["pg_group"]:
            assert verification["mode"] == f"verify_upgrade.py:{group['pg_group']}"
            assert verification["positive_rc"] == 0
            assert verification["negative_rc"] != 0
            assert verification["before_versions"]
            assert verification["after_versions"]
            assert (PILOT / verification["result_file"]).exists()
        else:
            assert verification["mode"] == "generic_version_check"
            assert verification["before_affected"] is True
            assert verification["after_fixed"] is True

    smoke = next(g["install_smoke"] for g in groups if g.get("install_smoke"))
    assert smoke["ok"] is True
    assert smoke["installed_before"] == "8.1.1"
    assert smoke["installed_after"] == "9.0.0"
    assert smoke["lockfile_version"] == "9.0.0"

    report = (PILOT / "WAVE1_PILOT_REPORT.md").read_text(encoding="utf-8")
    for needle in ("Wave 1 试点执行记录（制品级）", "不是生产资产升级", "PG-097",
                   "npm install", "未执行真实应用升级", "不得据此把 Wave 1 标为"):
        assert needle in report, needle


def test_pilot_helpers():
    module = load_script()
    validator = module.load_validator()
    assert module.pick_before_version(["1.8", "1.9", "1.10.0", "2.0.0"], "1.10.0", validator) == "1.9"
    assert module.pick_before_version(["2.8.4", "2.9.2", "2.9.3", "2.10.0"], "2.9.3", validator) == "2.9.2"
    assert module.pick_before_version(["8.1.1", "9.0.0", "10.0.0"], "9.0.0", validator) == "8.1.1"
    assert module.pick_before_version(["3.0.0"], "3.0.0", validator) == ""

    good = module.generic_check(validator, "4.14.5", "4.14.6", "4.14.6")
    assert good["status"] == "passed" and good["before_affected"] is True and good["after_fixed"] is True
    bad = module.generic_check(validator, "4.14.6", "4.14.6", "4.14.6")
    assert bad["status"] == "failed" and bad["before_affected"] is False
