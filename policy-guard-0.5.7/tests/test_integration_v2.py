"""Batch (v2) input: vulnerability lists with dynamic-verification handoff packages."""

from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import time
import zipfile

import pytest

from app.core import integration_batch as batch
from app.core.defect_adapter import defect_type
from app.core.integration_store import Store
from test_integration_api import api
from test_integration_projects import source_zip

JSON_MIME = "application/json; charset=utf-8"
SOURCE = 'from flask import Flask\napp = Flask(__name__)\n@app.get("/run")\ndef run():\n    return "ok"\n'


def _zip(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return stream.getvalue()


def _bundle(task_id="dv-task-1", verdict="TP", *, wrapper="session",
            fmt="sast-evidence-bundle-v2", result=None):
    payload = result if result is not None else {
        "schema": "investigation-result-v1", "task_id": task_id, "verdict": verdict,
        "validation_level": "L3", "validation_scopes": [{"level": "L3", "entrypoint": "run"}],
    }
    result_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    files = {"result.json": {"size_bytes": len(result_bytes),
                             "sha256": hashlib.sha256(result_bytes).hexdigest()}}
    manifest = {"format": fmt, "report_schema": "session-report-v2", "package": wrapper,
                "entries": {"result": "result.json"}, "files": files}
    prefix = f"{wrapper}/" if wrapper else ""
    return _zip([(prefix + "manifest.json", json.dumps(manifest).encode("utf-8")),
                 (prefix + "result.json", result_bytes)])


def _handoff(project_id, archive_sha, job_id, evidence, *, raw_manifest=None):
    """evidence: [(defectId, dynamicVerificationTaskId, bundle_bytes)]"""
    if raw_manifest is not None:
        manifest = raw_manifest
    else:
        manifest = {"format": "cobot-verification-handoff", "schemaVersion": "1.0",
                    "projectId": project_id, "dynamicVerifyJobId": job_id,
                    "sourceArchiveSha256": archive_sha, "evidence": []}
    entries = []
    for index, (defect_id, task_id, payload) in enumerate(evidence, 1):
        path = f"dynamic-verification-evidence/evidence-{index}.zip"
        entries.append((path, payload))
        manifest["evidence"].append(
            {"defectId": defect_id, "dynamicVerificationTaskId": task_id, "path": path,
             "sha256": hashlib.sha256(payload).hexdigest()})
    return _zip([("manifest.json", json.dumps(manifest, ensure_ascii=False).encode("utf-8"))] + entries)


def _defect(defect_id, **extra):
    value = {"defectId": defect_id, "filePath": "app.py", "lineNum": 5, "ruleName": "命令执行",
             "dynamicVerificationCompleted": True, "dynamicVerificationResult": "TP"}
    value.update(extra)
    return value


def _upload_source(api, project="v2-P", content=None):
    return api.post("/api/v2/project/upload", data={"externalProjectId": project},
                    files={"file": ("source.zip", content or source_zip({"app.py": SOURCE}))})


def _upload_evidence(api, project, archive_id, handoff):
    return api.post(f"/api/v2/project/{project}/verification-package", data={"sourceArchiveId": archive_id},
                    files={"file": ("handoff.zip", handoff)})


def _wait_batch(api, task_id, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = api.get(f"/api/v2/task/{task_id}/status")
        assert response.status_code == 200, response.text
        body = response.json()
        if body["status"] not in {"PENDING", "RUNNING"}:
            return body
        time.sleep(0.05)
    pytest.fail("batch did not finish")


def test_defect_type_falls_back_to_vulnerability_description():
    assert defect_type({"ruleName": "输入校验", "descript": "该函数存在 SQL注入 风险"}) == "sql_injection"
    assert defect_type({"ruleName": "x", "description": "目录遍历导致读取任意文件"}) == "path_traversal"
    assert defect_type({"cweId": "CWE-89", "ruleName": "x"}) == "sql_injection"
    with pytest.raises(Exception):
        defect_type({"ruleName": "unknown-kind", "descript": "没有可识别的漏洞类型"})


def test_v2_upload_archive_is_content_addressed(api):
    content = source_zip({"app.py": SOURCE})
    expected_sha = hashlib.sha256(content).hexdigest()
    first = _upload_source(api, "v2-P", content)
    assert first.status_code == 200, first.text
    assert first.headers["content-type"] == JSON_MIME
    body = first.json()
    assert set(body) == {"projectId", "sourceArchiveId", "sha256"}
    assert body["projectId"] == "v2-P" and body["sha256"] == expected_sha
    assert body["sourceArchiveId"].startswith("src-")
    again = _upload_source(api, "v2-P", content).json()
    assert again["sourceArchiveId"] == body["sourceArchiveId"]
    other_project = _upload_source(api, "v2-Q", content).json()
    assert other_project["sourceArchiveId"] == body["sourceArchiveId"]
    changed = _upload_source(api, "v2-P", source_zip({"app.py": SOURCE + "# v2\n"})).json()
    assert changed["sourceArchiveId"] != body["sourceArchiveId"]
    missing = api.post("/api/v2/project/upload", files={"file": ("source.zip", content)})
    assert missing.status_code == 400 and set(missing.json()) == {"code", "message"}
    bad = _upload_source(api, "v2-P", b"not a zip")
    assert bad.status_code == 400 and bad.json()["code"] == "INVALID_REQUEST"


def test_v2_verification_package_upload_and_binding(api):
    archive = _upload_source(api, "v2-ev").json()
    archive_id = archive["sourceArchiveId"]
    handoff = _handoff("v2-ev", archive["sha256"], "dv-job-1", [
        ("D-1", "dv-task-1", _bundle("dv-task-1", "TP")),
        ("D-2", "dv-task-2", _bundle("dv-task-2", "FP")),
    ])
    response = _upload_evidence(api, "v2-ev", archive_id, handoff)
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body) == {"projectId", "sourceArchiveId", "verificationPackageId", "dynamicVerifyJobId",
                         "sha256", "evidenceCount"}
    assert body["verificationPackageId"].startswith("ev-")
    assert body["dynamicVerifyJobId"] == "dv-job-1" and body["evidenceCount"] == 2
    assert body["sha256"] == hashlib.sha256(handoff).hexdigest()
    duplicate = _upload_evidence(api, "v2-ev", archive_id, handoff).json()
    assert duplicate["verificationPackageId"] == body["verificationPackageId"]

    wrong_project = _upload_evidence(api, "v2-ev", archive_id,
                                     _handoff("other-P", archive["sha256"], "dv-job-1", []))
    assert wrong_project.status_code == 409 and wrong_project.json()["code"] == "BINDING_CONFLICT"
    wrong_sha = _upload_evidence(api, "v2-ev", archive_id, _handoff("v2-ev", "0" * 64, "dv-job-1", []))
    assert wrong_sha.status_code == 409 and wrong_sha.json()["code"] == "BINDING_CONFLICT"
    unknown_archive = _upload_evidence(api, "v2-ev", "src-0000000000000000", handoff)
    assert unknown_archive.status_code == 404 and unknown_archive.json()["code"] == "NOT_FOUND"

    bad_format = _handoff("v2-ev", archive["sha256"], "dv-job-1", [], raw_manifest={
        "format": "unknown-handoff", "schemaVersion": "1.0", "projectId": "v2-ev",
        "dynamicVerifyJobId": "dv-job-1", "sourceArchiveSha256": archive["sha256"], "evidence": []})
    assert _upload_evidence(api, "v2-ev", archive_id, bad_format).status_code == 400
    missing_file_manifest = {
        "format": "cobot-verification-handoff", "schemaVersion": "1.0", "projectId": "v2-ev",
        "dynamicVerifyJobId": "dv-job-1", "sourceArchiveSha256": archive["sha256"],
        "evidence": [{"defectId": "D-1", "dynamicVerificationTaskId": "dv-1",
                      "path": "dynamic-verification-evidence/missing.zip", "sha256": "a" * 64}]}
    missing = api.post(f"/api/v2/project/v2-ev/verification-package", data={"sourceArchiveId": archive_id},
                       files={"file": ("handoff.zip", _zip([("manifest.json", json.dumps(missing_file_manifest).encode())]))})
    assert missing.status_code == 400 and missing.json()["code"] == "INVALID_HANDOFF"
    traversal = _zip([("manifest.json", b"{}"), ("../evil.txt", b"x")])
    assert _upload_evidence(api, "v2-ev", archive_id, traversal).status_code == 400


def test_v2_batch_processing_status_and_delivery_package(api):
    archive = _upload_source(api, "v2-batch").json()
    archive_id, archive_sha = archive["sourceArchiveId"], archive["sha256"]
    handoff = _handoff("v2-batch", archive_sha, "dv-job-2", [
        ("D-tp", "dv-1", _bundle("dv-1", "TP")),
        ("D-mismatch", "dv-3", _bundle("dv-other", "TP")),
        ("D-unsupported", "dv-4", _bundle("dv-4", "TP", fmt="other-bundle-v1")),
    ])
    package = _upload_evidence(api, "v2-batch", archive_id, handoff).json()
    defects = [
        _defect("D-tp", dynamicVerificationTaskId="dv-1"),
        _defect("D-fp", dynamicVerificationResult="FP", dynamicVerificationTaskId="dv-2"),
        _defect("D-mismatch", dynamicVerificationTaskId="dv-3"),
        _defect("D-unsupported", dynamicVerificationTaskId="dv-4"),
        _defect("D-missing", dynamicVerificationTaskId="dv-5"),
        _defect("D-incomplete", dynamicVerificationCompleted=False, dynamicVerificationResult=None),
    ]
    payload = {"sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
               "dynamicVerifyJobId": "dv-job-2", "defects": defects}
    created = api.post("/api/v2/task/v2-batch/create-batch", json=payload, headers={"Idempotency-Key": "batch-key-1"})
    assert created.status_code == 202, created.text
    assert created.headers["content-type"] == JSON_MIME
    body = created.json()
    assert set(body) == {"taskId", "status"} and body["status"] == "PENDING" and body["taskId"].startswith("B")
    task_id = body["taskId"]

    replay = api.post("/api/v2/task/v2-batch/create-batch", json=payload, headers={"Idempotency-Key": "batch-key-1"})
    assert replay.status_code == 200 and replay.json()["taskId"] == task_id
    conflict = api.post("/api/v2/task/v2-batch/create-batch",
                        json={**payload, "defects": [{**defects[0], "lineNum": 4}]},
                        headers={"Idempotency-Key": "batch-key-1"})
    assert conflict.status_code == 409 and conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"
    no_key = api.post("/api/v2/task/v2-batch/create-batch", json=payload)
    assert no_key.status_code == 400 and no_key.json()["code"] == "INVALID_REQUEST"

    final = _wait_batch(api, task_id)
    assert final["status"] == "PARTIAL_SUCCESS", final
    data = final["data"]
    assert set(data) == {"projectId", "sourceArchiveId", "verificationPackageId", "dynamicVerifyJobId",
                         "cancellationRequested", "packageAvailable", "packageExpiresAt", "progress",
                         "results"}
    assert data["projectId"] == "v2-batch" and data["sourceArchiveId"] == archive_id
    assert data["verificationPackageId"] == package["verificationPackageId"]
    assert data["dynamicVerifyJobId"] == "dv-job-2"
    assert data["cancellationRequested"] is False and data["packageAvailable"] is True
    assert data["progress"] == {"total": 6, "processed": 6, "succeeded": 1, "failed": 1, "skipped": 4,
                                "canceled": 0}
    by_id = {item["defectId"]: item for item in data["results"]}
    assert len(by_id) == 6
    assert by_id["D-tp"]["status"] == "SUCCESS"
    assert by_id["D-tp"]["artifact"]["path"] == "policies/item-0001.zip"
    assert len(by_id["D-tp"]["artifact"]["sha256"]) == 64
    assert by_id["D-fp"]["status"] == "SKIPPED" and by_id["D-fp"]["error"]["code"] == "NOT_ELIGIBLE"
    assert by_id["D-mismatch"]["status"] == "FAILED" and by_id["D-mismatch"]["error"]["code"] == "EVIDENCE_MISMATCH"
    assert by_id["D-unsupported"]["status"] == "SKIPPED"
    assert by_id["D-unsupported"]["error"]["code"] == "EVIDENCE_UNSUPPORTED"
    assert by_id["D-missing"]["status"] == "SKIPPED" and by_id["D-missing"]["error"]["code"] == "EVIDENCE_MISSING"
    assert by_id["D-incomplete"]["status"] == "SKIPPED" and by_id["D-incomplete"]["error"]["code"] == "NOT_ELIGIBLE"

    download = api.get(f"/api/v2/task/{task_id}/package")
    assert download.status_code == 200 and download.headers["content-type"] == "application/zip"
    assert download.headers["content-disposition"] == f'attachment; filename="{task_id}.zip"'
    with zipfile.ZipFile(io.BytesIO(download.content)) as delivery:
        assert delivery.testzip() is None
        manifest = json.loads(delivery.read("manifest.json"))
        assert manifest["format"] == "cobot-temp-protection-delivery"
        assert manifest["schemaVersion"] == "1.0"
        assert manifest["taskId"] == task_id and manifest["projectId"] == "v2-batch"
        assert manifest["sourceArchiveId"] == archive_id
        assert manifest["verificationPackageId"] == package["verificationPackageId"]
        assert manifest["dynamicVerifyJobId"] == "dv-job-2"
        assert manifest["results"] == data["results"]
        policy_zip = delivery.read("policies/item-0001.zip")
        assert hashlib.sha256(policy_zip).hexdigest() == by_id["D-tp"]["artifact"]["sha256"]
        with zipfile.ZipFile(io.BytesIO(policy_zip)) as inner:
            assert {"配置包清单.json", "防护策略.json"} <= set(inner.namelist())

    assert api.get("/api/v2/task/unknown/status").status_code == 404
    assert api.get("/api/v2/task/unknown/status").json()["code"] == "NOT_FOUND"
    assert api.post(f"/api/v2/task/{task_id}/cancel").status_code == 409
    assert api.post(f"/api/v2/task/{task_id}/cancel").json()["code"] == "INVALID_STATE"


def test_v2_create_batch_validation_and_binding_errors(api):
    archive = _upload_source(api, "v2-val").json()
    archive_id = archive["sourceArchiveId"]
    package = _upload_evidence(api, "v2-val", archive_id,
                               _handoff("v2-val", archive["sha256"], "dv-job-3", [])).json()
    base = {"sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
            "dynamicVerifyJobId": "dv-job-3", "defects": [_defect("D-1")]}
    url = "/api/v2/task/v2-val/create-batch"
    def post(payload, key="k"):
        return api.post(url, json=payload, headers={"Idempotency-Key": key})
    assert post({**base, "defects": []}).status_code == 400
    assert post({**base, "defects": [_defect("D-1"), _defect("D-1")]}).status_code == 400
    bad = _defect("D-2")
    del bad["ruleName"]
    assert post({**base, "defects": [bad]}).status_code == 400
    long_task = _defect("D-long", dynamicVerificationTaskId="x" * 129)
    assert post({**base, "defects": [long_task]}).status_code == 400
    bad_cvss = _defect("D-cvss", cvssScore=11)
    assert post({**base, "defects": [bad_cvss]}).status_code == 400
    assert post({**base, "unknown": 1}).status_code == 400
    too_many = {**base, "defects": [_defect(f"D-{index}") for index in range(1001)]}
    oversized = post(too_many)
    assert oversized.status_code == 413 and oversized.json()["code"] == "TOO_LARGE"
    wrong_job = post({**base, "dynamicVerifyJobId": "dv-other"})
    assert wrong_job.status_code == 409 and wrong_job.json()["code"] == "BINDING_CONFLICT"
    wrong_package = post({**base, "verificationPackageId": "ev-0000000000000000"})
    assert wrong_package.status_code == 409 and wrong_package.json()["code"] == "BINDING_CONFLICT"
    wrong_archive = post({**base, "sourceArchiveId": "src-0000000000000000"})
    assert wrong_archive.status_code == 404 and wrong_archive.json()["code"] == "NOT_FOUND"
    wrong_project = post({**base, "defects": [_defect("D-3", projectId="someone-else")]})
    assert wrong_project.status_code == 409 and wrong_project.json()["code"] == "BINDING_CONFLICT"
    bad_json = api.post(url, content=b"{not json", headers={"Content-Type": "application/json", "Idempotency-Key": "k"})
    assert bad_json.status_code == 400 and bad_json.json()["code"] == "INVALID_REQUEST"


def test_v2_all_skipped_batch_fails_without_package(api):
    archive = _upload_source(api, "v2-fail").json()
    archive_id = archive["sourceArchiveId"]
    package = _upload_evidence(api, "v2-fail", archive_id,
                               _handoff("v2-fail", archive["sha256"], "dv-job-4", [])).json()
    payload = {"sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
               "dynamicVerifyJobId": "dv-job-4",
               "defects": [_defect("D-fp", dynamicVerificationResult="FP")]}
    created = api.post("/api/v2/task/v2-fail/create-batch", json=payload, headers={"Idempotency-Key": "fail-1"})
    assert created.status_code == 202
    final = _wait_batch(api, created.json()["taskId"])
    assert final["status"] == "FAILED"
    assert final["message"] and "无成功条目" in final["message"]
    assert final["data"]["packageAvailable"] is False
    assert final["data"]["progress"] == {"total": 1, "processed": 1, "succeeded": 0, "failed": 0,
                                         "skipped": 1, "canceled": 0}
    assert final["data"]["results"] == [{"defectId": "D-fp", "status": "SKIPPED",
                                         "error": {"code": "NOT_ELIGIBLE", "message": "本轮动态验证结论不是 TP"}}]
    package_response = api.get(f"/api/v2/task/{created.json()['taskId']}/package")
    assert package_response.status_code == 409
    assert package_response.json()["code"] == "PACKAGE_NOT_AVAILABLE"


def test_v2_success_batch_and_cancel_semantics(api, tmp_path):
    archive = _upload_source(api, "v2-ok").json()
    archive_id = archive["sourceArchiveId"]
    handoff = _handoff("v2-ok", archive["sha256"], "dv-job-5", [
        ("D-ok", "dv-ok", _bundle("dv-ok", "TP"))])
    package = _upload_evidence(api, "v2-ok", archive_id, handoff).json()
    payload = {"sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
               "dynamicVerifyJobId": "dv-job-5",
               "defects": [_defect("D-ok", dynamicVerificationTaskId="dv-ok")]}
    created = api.post("/api/v2/task/v2-ok/create-batch", json=payload, headers={"Idempotency-Key": "ok-1"})
    final = _wait_batch(api, created.json()["taskId"])
    assert final["status"] == "SUCCESS" and final["message"] == ""
    assert final["data"]["progress"] == {"total": 1, "processed": 1, "succeeded": 1, "failed": 0,
                                         "skipped": 0, "canceled": 0}
    assert final["data"]["packageAvailable"] is True

    # Store-level cancel flow (no worker): all pending items become CANCELED and the batch finalizes.
    store = Store(tmp_path / "cancel-root")
    source_zip_bytes = source_zip({"app.py": SOURCE})
    temporary = tmp_path / "upload.zip"
    temporary.write_bytes(source_zip_bytes)
    source_sha = hashlib.sha256(source_zip_bytes).hexdigest()
    archive_info = batch.commit_archive(store, "v2-cancel", temporary, source_sha)
    handoff_path = tmp_path / "handoff.zip"
    handoff_path.write_bytes(_handoff("v2-cancel", source_sha, "dv-job-6", []))
    package_info = batch.register_verification_package(
        store, "v2-cancel", archive_info["sourceArchiveId"], handoff_path,
        hashlib.sha256(handoff_path.read_bytes()).hexdigest())
    code, created_body = batch.create_batch(store, "v2-cancel", {
        "sourceArchiveId": archive_info["sourceArchiveId"],
        "verificationPackageId": package_info["verificationPackageId"],
        "dynamicVerifyJobId": "dv-job-6", "defects": [_defect("D-1"), _defect("D-2")]}, "cancel-key")
    assert code == 202
    task_id = created_body["taskId"]
    first_code, first_body = batch.cancel_batch(store, task_id)
    assert first_code == 200 and first_body["cancellationRequested"] is True
    status = batch.batch_status(store, task_id)
    assert status["status"] == "CANCELED"
    assert status["data"]["cancellationRequested"] is True
    assert status["data"]["packageAvailable"] is False
    assert status["data"]["progress"] == {"total": 2, "processed": 2, "succeeded": 0, "failed": 0,
                                          "skipped": 0, "canceled": 2}
    assert all(item["status"] == "CANCELED" for item in status["data"]["results"])
    again_code, again_body = batch.cancel_batch(store, task_id)
    assert again_code == 200 and again_body["status"] == "CANCELED"
    with pytest.raises(batch.V2Error) as package_error:
        batch.batch_package(store, task_id)
    assert package_error.value.code == "PACKAGE_NOT_AVAILABLE"


def test_v2_package_expiry_reports_expires_at_and_returns_410(api, monkeypatch):
    archive = _upload_source(api, "v2-exp").json()
    archive_id = archive["sourceArchiveId"]
    handoff = _handoff("v2-exp", archive["sha256"], "dv-job-exp", [
        ("D-ok", "dv-exp-ok", _bundle("dv-exp-ok", "TP"))])
    package = _upload_evidence(api, "v2-exp", archive_id, handoff).json()
    payload = {"sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
               "dynamicVerifyJobId": "dv-job-exp",
               "defects": [_defect("D-ok", dynamicVerificationTaskId="dv-exp-ok")]}
    created = api.post("/api/v2/task/v2-exp/create-batch", json=payload,
                       headers={"Idempotency-Key": "exp-1"})
    assert created.status_code == 202
    task_id = created.json()["taskId"]
    final = _wait_batch(api, task_id)
    assert final["status"] == "SUCCESS"
    assert final["data"]["packageAvailable"] is True
    expires = final["data"]["packageExpiresAt"]
    assert isinstance(expires, str) and expires
    assert api.get(f"/api/v2/task/{task_id}/package").status_code == 200

    monkeypatch.setenv("POLICY_GUARD_V2_RETENTION_HOURS", "0")
    expired = api.get(f"/api/v2/task/{task_id}/status")
    assert expired.status_code == 410 and expired.json()["code"] == "BATCH_EXPIRED"
    assert set(expired.json()) == {"code", "message"}
    gone = api.get(f"/api/v2/task/{task_id}/package")
    assert gone.status_code == 410 and gone.json()["code"] == "PACKAGE_EXPIRED"
    assert set(gone.json()) == {"code", "message"}
    canceled = api.post(f"/api/v2/task/{task_id}/cancel")
    assert canceled.status_code == 410 and canceled.json()["code"] == "BATCH_EXPIRED"

    monkeypatch.delenv("POLICY_GUARD_V2_RETENTION_HOURS")
    restored = api.get(f"/api/v2/task/{task_id}/status").json()
    assert restored["data"]["packageAvailable"] is True
    assert restored["data"]["packageExpiresAt"] == expires
    assert api.get(f"/api/v2/task/{task_id}/package").status_code == 200


def test_v2_create_batch_queue_full_returns_429_with_retry_after(api, monkeypatch):
    archive = _upload_source(api, "v2-busy").json()
    archive_id = archive["sourceArchiveId"]
    package = _upload_evidence(api, "v2-busy", archive_id,
                               _handoff("v2-busy", archive["sha256"], "dv-job-busy", [])).json()
    payload = {"sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
               "dynamicVerifyJobId": "dv-job-busy", "defects": [_defect("D-busy")]}
    monkeypatch.setenv("POLICY_GUARD_MAX_PENDING_BATCH_ITEMS", "0")
    busy = api.post("/api/v2/task/v2-busy/create-batch", json=payload,
                    headers={"Idempotency-Key": "busy-1"})
    assert busy.status_code == 429
    assert busy.json()["code"] == "BUSY" and set(busy.json()) == {"code", "message"}
    assert busy.headers["retry-after"] == "5"
    monkeypatch.delenv("POLICY_GUARD_MAX_PENDING_BATCH_ITEMS")
    created = api.post("/api/v2/task/v2-busy/create-batch", json=payload,
                       headers={"Idempotency-Key": "busy-1"})
    assert created.status_code == 202 and created.json()["taskId"].startswith("B")


def test_v2_cleanup_expired_batches_removes_index_and_returns_404(tmp_path):
    store = Store(tmp_path / "cleanup-root")
    task_id = "B" + "a" * 32
    old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
    with store.connection(write=True) as db:
        db.execute(
            "INSERT INTO batches(task_id,external_id,archive_id,package_id,dynamic_job_id,"
            "status,message,finished_at,created_order) VALUES (?,?,?,?,?,?,?,?,?)",
            (task_id, "P-clean", "src-1", "ev-1", "dv-job-1", "SUCCESS", "", old, 1))
        db.execute(
            "INSERT INTO batch_items(task_id,defect_id,position,defect,status,artifact,artifact_sha256) "
            "VALUES (?,?,?,?,?,?,?)",
            (task_id, "D-1", 1, "{}", "SUCCESS", "policies/item-0001.zip", "a" * 64))
    folder = store.root / "batches" / task_id
    folder.mkdir(parents=True)
    (folder / "package.zip").write_bytes(b"zip")
    assert batch.cleanup_expired_batches(store) == 1
    assert not folder.exists()
    with pytest.raises(batch.V2Error) as not_found:
        batch.batch_status(store, task_id)
    assert not_found.value.http_status == 404 and not_found.value.code == "NOT_FOUND"

    keep_id = "B" + "b" * 32
    recent = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    with store.connection(write=True) as db:
        db.execute(
            "INSERT INTO batches(task_id,external_id,archive_id,package_id,dynamic_job_id,"
            "status,finished_at,created_order) VALUES (?,?,?,?,?,?,?,?)",
            (keep_id, "P-clean", "src-1", "ev-1", "dv-job-1", "FAILED", recent, 2))
    assert batch.cleanup_expired_batches(store) == 0
    assert batch.batch_status(store, keep_id)["status"] == "FAILED"


def test_v2_openapi_contract_document_matches_routes():
    import yaml

    spec_path = Path(__file__).resolve().parents[1] / "docs" / "integration" / "openapi-v2.yaml"
    spec = yaml.safe_load(spec_path.read_text(encoding="utf-8"))
    assert spec["openapi"].startswith("3.0")
    assert spec["servers"][0]["url"] == "/api/v2"
    assert set(spec["paths"]) == {
        "/project/upload", "/project/{projectId}/verification-package",
        "/task/{projectId}/create-batch", "/task/{taskId}/status",
        "/task/{taskId}/package", "/task/{taskId}/cancel",
    }
    batch_data = spec["components"]["schemas"]["BatchData"]["properties"]
    assert {"progress", "packageAvailable", "packageExpiresAt", "results"} <= set(batch_data)
    assert "packageExpiresAt" in spec["components"]["schemas"]["BatchData"]["required"]
    status_responses = spec["paths"]["/task/{taskId}/status"]["get"]["responses"]
    assert {"200", "404", "410"} <= set(status_responses)
    package_responses = spec["paths"]["/task/{taskId}/package"]["get"]["responses"]
    assert {"200", "409", "410"} <= set(package_responses)
    assert "429" in spec["paths"]["/task/{projectId}/create-batch"]["post"]["responses"]
    create_schema = spec["components"]["schemas"]["CreateBatchRequest"]
    assert create_schema["additionalProperties"] is False
    assert {"defectId", "filePath", "lineNum", "ruleName",
            "dynamicVerificationCompleted", "dynamicVerificationResult"} <= set(
        spec["components"]["schemas"]["Defect"]["required"])
    assert "additionalProperties" in spec["components"]["schemas"]["Defect"]


def test_v2_status_reports_expiry_state_via_package_flag(tmp_path, monkeypatch):
    store = Store(tmp_path / "expiry-flag-root")
    task_id = "B" + "c" * 32
    old = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    with store.connection(write=True) as db:
        db.execute(
            "INSERT INTO batches(task_id,external_id,archive_id,package_id,dynamic_job_id,"
            "status,message,finished_at,created_order) VALUES (?,?,?,?,?,?,?,?,?)",
            (task_id, "P-exp", "src-1", "ev-1", "dv-job-1", "FAILED", "x", old, 1))
    with pytest.raises(batch.V2Error) as gone:
        batch.batch_status(store, task_id)
    assert gone.value.http_status == 410 and gone.value.code == "BATCH_EXPIRED"
    snapshot = batch.batch_status(store, task_id, allow_expired=True)
    assert snapshot["status"] == "FAILED" and snapshot["data"]["packageAvailable"] is False
    assert snapshot["data"]["packageExpiresAt"] is None
