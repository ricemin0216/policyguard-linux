"""Evaluate fixed upload/scan/version/bundle scenarios through the real API."""

import argparse
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient
from app import __version__
from app.core.auth import create_user
from app.main import app

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "samples" / "workflow_cases" / "manifest.json"


def _case(case: dict, folder: Path) -> dict:
    os.environ["POLICY_GUARD_DATA_DIR"] = str(folder / "state")
    marker = folder / "source-executed.txt"
    checks = []

    def check(name, condition, actual=None):
        checks.append({"name": name, "passed": bool(condition), "actual": actual})

    create_user("admin", "Workflow-Test-Password-2026", "admin")
    client = TestClient(app)
    login = client.post("/api/v1/auth/login", json={
        "username": "admin", "password": "Workflow-Test-Password-2026",
    })
    login.raise_for_status()
    client.headers["X-CSRF-Token"] = login.json()["user"]["csrf_token"]
    if "zip_entries" in case:
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, "w") as archive:
            for name, text in case["zip_entries"].items():
                archive.writestr(name, text)
        filename, content = "project.zip", stream.getvalue()
    else:
        filename = case["upload"]["filename"]
        content = case["upload"]["content"].replace("__EXECUTION_MARKER__", marker.as_posix()).encode()
    files = {"file": (filename, content, "application/octet-stream")}
    if case.get("description"):
        files["description_file"] = ("notes.md", case["description"].encode("utf-8"), "text/markdown")
    response = client.post("/api/v1/code/scan", data={"project_name": case["id"],
                           "target_base_url": case.get("target", "https://acceptance.example.com"),
                           "auto_generate": "false"},
                           files=files)
    expected_http = case.get("expected_scan_http", 200)
    check("scan_http", response.status_code == expected_http, response.status_code)
    check("source_not_executed", not marker.exists())
    if response.status_code != 200:
        return {"id": case["id"], "ok": all(c["passed"] for c in checks), "checks": checks}
    scan = response.json()
    findings = scan["findings"]
    actual_types = sorted(f["vuln_type"] for f in findings)
    check("finding_types", actual_types == sorted(case.get("expected_types", [])), actual_types)
    check("candidate_status", all(f["status"] == "candidate" for f in findings))
    check("no_source_excerpt_retained", all("excerpt" not in f for f in findings))
    if "expected_route" in case:
        check("route_mapping", all(f.get("route") == case["expected_route"] for f in findings))
        check("method_mapping", all(f.get("method") == case["expected_method"] for f in findings))
    if "expected_target_status" in case:
        check("target_status", scan.get("target_status") == case["expected_target_status"], scan.get("target_status"))
        check("target_base_url", scan.get("target_base_url") == case["expected_target_base_url"], scan.get("target_base_url"))
    if case["scenario"] == "placeholder_target":
        pass
    elif case["scenario"] == "parse_error":
        check("parse_failure_visible", scan["status"] == "partial" and bool(scan["warnings"]), scan["status"])
    elif case["scenario"] == "safe":
        patch = client.post("/api/v1/code/patches", json={"scan_id": scan["scan_id"], "selected_finding_ids": []})
        check("empty_patch_rejected", patch.status_code == 422, patch.status_code)
    elif findings:
        body = {"scan_id": scan["scan_id"], "selected_finding_ids": [f["finding_id"] for f in findings]}
        if case["scenario"] == "unknown_finding":
            invalid = client.post("/api/v1/code/patches", json={**body, "selected_finding_ids": ["unknown"]})
            check("unknown_finding_rejected", invalid.status_code == 422, invalid.status_code)
        else:
            if case["scenario"] == "missing_route":
                pending = client.post("/api/v1/code/patches", json=body)
                pending_ok = pending.status_code == 200
                if pending_ok:
                    pending_policy = pending.json()["policies"][0]
                    pending_ok = (pending_policy.get("generation_status") == "template"
                                  and "target_path" in (pending_policy.get("missing_fields") or []))
                check("missing_route_template", pending_ok)
                body["route_overrides"] = {f["finding_id"]: {"path": case["override_route"],
                                           "method": case["override_method"]} for f in findings}
            first = client.post("/api/v1/code/patches", json=body)
            check("first_revision_http", first.status_code == 200, first.status_code)
            if first.status_code == 200:
                draft = first.json()
                check("draft_and_no_poc_boundary", draft["draft"] and all(
                    p["validation_scope"] == "structure_and_conflicts_only_no_poc" for p in draft["policies"]))
                check("policy_checks", all(p["validation"]["integrity_passed"] and p["validation"]["conflict_free"]
                                           for p in draft["policies"]))
                check("per_finding_download_urls", all(p.get("download_url") for p in draft["policies"]))
                combined = draft.get("combined_validation") or {}
                codes = sorted({item["code"] for item in combined.get("conflict_issues", [])})
                check("combined_conflict_codes", codes == sorted(case.get("expected_combined_conflict_codes", [])), codes)
                if "probe_path" in case:
                    pattern = draft["policies"][0]["policy"]["target_path_pattern"]
                    check("nested_route_covered", re.fullmatch(pattern, case["probe_path"]) is not None)
                    check("unrelated_route_excluded", re.fullmatch(pattern, case["outside_path"]) is None)
                second = client.post("/api/v1/code/patches", json={**body, "existing_revision": draft["revision"]})
                check("updated_revision_http", second.status_code == 200, second.status_code)
                if second.status_code == 200:
                    latest = second.json()
                    check("revision_changes", latest["revision"] != draft["revision"] and latest["replaces_revision"] == draft["revision"])
                    history = client.get(f"/api/v1/code/projects/{scan['project_id']}/revisions")
                    expected_revisions = case.get("expected_revisions", 2)
                    check("revision_count", history.status_code == 200 and len(history.json()["revisions"]) == expected_revisions)
                    expect_conflict = bool(case.get("expected_combined_conflict_codes"))
                    for label, record in (("old", draft), ("new", latest)):
                        url = record.get("download_url")
                        if not url:
                            check(label + "_bundle_download", expect_conflict, url)
                            continue
                        download = client.get(url)
                        check(label + "_bundle_download", download.status_code == 200, download.status_code)
                        if download.status_code == 200:
                            with zipfile.ZipFile(io.BytesIO(download.content)) as archive:
                                required = {"配置包清单.json", "防护策略.json", "waf/modsecurity.conf", "gateway/apisix.json"}
                                check(label + "_bundle_contents", required <= set(archive.namelist()))
                    if case["scenario"] == "stale_revision":
                        stale = client.post("/api/v1/code/patches", json={**body, "existing_revision": draft["revision"]})
                        check("stale_revision_rejected", stale.status_code == 409, stale.status_code)
    check("no_source_files_in_state", not list((folder / "state").rglob("*.py")))
    return {"id": case["id"], "ok": all(c["passed"] for c in checks), "checks": checks}


def evaluate() -> dict:
    data = json.loads(MANIFEST.read_text(encoding="utf-8"))
    previous = os.environ.get("POLICY_GUARD_DATA_DIR")
    details = []
    try:
        with tempfile.TemporaryDirectory(prefix="policy-guard-workflow-acceptance-") as folder:
            for index, case in enumerate(data["cases"]):
                root = Path(folder) / str(index)
                root.mkdir()
                try:
                    details.append(_case(case, root))
                except Exception as exc:
                    details.append({"id": case["id"], "ok": False, "error": f"{type(exc).__name__}: {exc}"})
    finally:
        if previous is None:
            os.environ.pop("POLICY_GUARD_DATA_DIR", None)
        else:
            os.environ["POLICY_GUARD_DATA_DIR"] = previous
    passed = sum(d["ok"] for d in details)
    return {"version": __version__, "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
            "dataset_version": data["dataset_version"], "manifest_sha256": hashlib.sha256(MANIFEST.read_bytes()).hexdigest(),
            "total": len(details), "passed": passed, "pass_rate": passed / len(details),
            "scope": "真实本地扫描引擎与TestClient接口，上传/隔离草案/版本/下载；不含实际防护产品部署与漏洞重放",
            "details": details}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "workflow-acceptance-0.3.0.json")
    args = parser.parse_args()
    result = evaluate()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"passed": result["passed"], "total": result["total"], "failed": [d for d in result["details"] if not d["ok"]]}, ensure_ascii=False, indent=2))
    raise SystemExit(0 if result["passed"] == result["total"] else 1)
