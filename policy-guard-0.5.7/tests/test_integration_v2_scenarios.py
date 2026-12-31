"""Contract v3.0.0 /api/v2 section 7 integration scenarios (end-to-end acceptance)."""

import hashlib
import io
import json
import threading
import time
import zipfile

import pytest

from app.core import integration_batch as batch
from app.core.integration_store import Store, integration_root
from test_integration_api import api
from test_integration_projects import source_zip
from test_integration_v2 import (
    SOURCE,
    _bundle,
    _defect,
    _handoff,
    _upload_evidence,
    _upload_source,
    _wait_batch,
    _zip,
)


def _wait_v1(api, task_id, timeout=25):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        response = api.get(f"/api/v1/task/{task_id}/status")
        assert response.status_code == 200, response.text
        body = response.json()
        if body["status"] not in {"PENDING", "RUNNING"}:
            return body
        time.sleep(0.05)
    pytest.fail("v1 task did not finish")


def _store_batch(base, defects, *, evidence=None, job_id="dv-job-s7", project="v2-store", key="key"):
    base.mkdir(parents=True, exist_ok=True)
    store = Store(base / "store-root")
    source_bytes = source_zip({"app.py": SOURCE})
    temporary = base / "source.zip"
    temporary.write_bytes(source_bytes)
    archive = batch.commit_archive(store, project, temporary, hashlib.sha256(source_bytes).hexdigest())
    handoff_path = base / "handoff.zip"
    handoff_path.write_bytes(_handoff(project, archive["sha256"], job_id, evidence or []))
    package = batch.register_verification_package(
        store, project, archive["sourceArchiveId"], handoff_path,
        hashlib.sha256(handoff_path.read_bytes()).hexdigest())
    code, created = batch.create_batch(store, project, {
        "sourceArchiveId": archive["sourceArchiveId"],
        "verificationPackageId": package["verificationPackageId"],
        "dynamicVerifyJobId": job_id, "defects": defects}, key)
    assert code == 202
    return store, created["taskId"]


def _mark_item(store, task_id, defect_id, status, *, artifact="", sha="", code="", message=""):
    with store.connection(write=True) as db:
        db.execute("UPDATE batch_items SET status=?, artifact=?, artifact_sha256=?, error_code=?, error_message=? "
                   "WHERE task_id=? AND defect_id=?",
                   (status, artifact, sha, code, message, task_id, defect_id))


def _write_item(store, task_id, position, payload=b"PK\x05\x06" + b"\x00" * 18):
    folder = store.root / "batches" / task_id / "items"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"item-{position:04d}.zip").write_bytes(payload)
    return f"policies/item-{position:04d}.zip", hashlib.sha256(payload).hexdigest()


def test_scenario01_new_upload_keeps_old_archive_for_existing_tasks(api):
    source_a = source_zip({"app.py": SOURCE})
    first = _upload_source(api, "v2-s1", source_a).json()
    archive_a = first["sourceArchiveId"]
    package_a = _upload_evidence(api, "v2-s1", archive_a, _handoff(
        "v2-s1", first["sha256"], "dv-job-s1", [("D-s1", "dv-task-s1", _bundle("dv-task-s1", "TP"))])).json()

    # Legacy v1 project: a task created while source A is the current snapshot.
    assert api.post("/api/v1/project/upload", data={"externalProjectId": "v1-s1"},
                    files={"file": ("source.zip", source_a)}).status_code == 200
    legacy = api.post("/api/v1/task/v1-s1/create", json={
        "defectId": "D-legacy", "filePath": "app.py", "lineNum": 5, "ruleName": "命令执行"})
    assert legacy.status_code == 200
    legacy_task = legacy.json()["taskId"]

    # Upload source B (one line only) to both projects afterwards.
    source_b = source_zip({"app.py": "print('short B')\n"})
    second = _upload_source(api, "v2-s1", source_b).json()
    assert second["sha256"] == hashlib.sha256(source_b).hexdigest()
    assert second["sourceArchiveId"] != archive_a
    assert api.post("/api/v1/project/upload", data={"externalProjectId": "v1-s1"},
                    files={"file": ("source.zip", source_b)}).status_code == 200

    # A v2 batch that still references snapshot A resolves and reads A.
    created = api.post("/api/v2/task/v2-s1/create-batch", json={
        "sourceArchiveId": archive_a, "verificationPackageId": package_a["verificationPackageId"],
        "dynamicVerifyJobId": "dv-job-s1",
        "defects": [_defect("D-s1", dynamicVerificationTaskId="dv-task-s1")],
    }, headers={"Idempotency-Key": "s1-key"})
    assert created.status_code == 202, created.text
    final = _wait_batch(api, created.json()["taskId"])
    assert final["status"] == "SUCCESS", final
    assert final["data"]["sourceArchiveId"] == archive_a

    # The old v1 task keeps reading A (line 5 exists in A only); a fresh task sees B and fails.
    legacy_final = _wait_v1(api, legacy_task)
    assert legacy_final["status"] == "SUCCESS", legacy_final
    fresh = api.post("/api/v1/task/v1-s1/create", json={
        "defectId": "D-fresh", "filePath": "app.py", "lineNum": 5, "ruleName": "命令执行"})
    assert fresh.status_code == 200
    fresh_final = _wait_v1(api, fresh.json()["taskId"])
    assert fresh_final["status"] == "FAILED" and "SOURCE_LINE_OUT_OF_RANGE" in fresh_final["message"]


def test_scenario02_duplicate_submit_reuses_one_task(api):
    archive = _upload_source(api, "v2-s2").json()
    package = _upload_evidence(api, "v2-s2", archive["sourceArchiveId"],
                               _handoff("v2-s2", archive["sha256"], "dv-job-s2", [])).json()
    payload = {"sourceArchiveId": archive["sourceArchiveId"],
               "verificationPackageId": package["verificationPackageId"],
               "dynamicVerifyJobId": "dv-job-s2",
               "defects": [_defect("D-s2", dynamicVerificationResult="FP")]}
    url = "/api/v2/task/v2-s2/create-batch"
    first = api.post(url, json=payload, headers={"Idempotency-Key": "s2-key"})
    assert first.status_code == 202, first.text
    task_id = first.json()["taskId"]
    replay = api.post(url, json=payload, headers={"Idempotency-Key": "s2-key"})
    assert replay.status_code == 200 and replay.json()["taskId"] == task_id
    final = _wait_batch(api, task_id)
    late = api.post(url, json=payload, headers={"Idempotency-Key": "s2-key"})
    assert late.status_code == 200
    assert late.json() == {"taskId": task_id, "status": final["status"]}
    second = api.post(url, json=payload, headers={"Idempotency-Key": "s2-key-2"})
    assert second.status_code == 202 and second.json()["taskId"] != task_id
    assert _wait_batch(api, second.json()["taskId"])["status"] == "FAILED"


def test_scenario03_multiple_tp_with_missing_evidence_partially_succeeds(api):
    archive = _upload_source(api, "v2-s3").json()
    package = _upload_evidence(api, "v2-s3", archive["sourceArchiveId"], _handoff(
        "v2-s3", archive["sha256"], "dv-job-s3", [
            ("D-a", "dv-a", _bundle("dv-a", "TP")),
            ("D-b", "dv-b", _bundle("dv-b", "TP", wrapper="")),
        ])).json()
    created = api.post("/api/v2/task/v2-s3/create-batch", json={
        "sourceArchiveId": archive["sourceArchiveId"],
        "verificationPackageId": package["verificationPackageId"],
        "dynamicVerifyJobId": "dv-job-s3",
        "defects": [_defect("D-a", dynamicVerificationTaskId="dv-a"),
                    _defect("D-b", dynamicVerificationTaskId="dv-b"),
                    _defect("D-missing", dynamicVerificationTaskId="dv-missing")],
    }, headers={"Idempotency-Key": "s3-key"})
    assert created.status_code == 202, created.text
    final = _wait_batch(api, created.json()["taskId"])
    assert final["status"] == "PARTIAL_SUCCESS", final
    assert final["data"]["progress"] == {"total": 3, "processed": 3, "succeeded": 2, "failed": 0,
                                         "skipped": 1, "canceled": 0}
    by_id = {item["defectId"]: item for item in final["data"]["results"]}
    assert by_id["D-a"]["status"] == "SUCCESS" and by_id["D-b"]["status"] == "SUCCESS"
    assert by_id["D-missing"] == {"defectId": "D-missing", "status": "SKIPPED",
                                  "error": {"code": "EVIDENCE_MISSING", "message": "本轮证据清单无此缺陷"}}
    download = api.get(f"/api/v2/task/{created.json()['taskId']}/package")
    assert download.status_code == 200
    with zipfile.ZipFile(io.BytesIO(download.content)) as delivery:
        names = set(delivery.namelist())
        assert {"manifest.json", "policies/item-0001.zip", "policies/item-0002.zip"} == names


def test_scenario04_other_round_evidence_and_mismatched_task_scope(api):
    archive = _upload_source(api, "v2-s4").json()
    archive_id = archive["sourceArchiveId"]
    round1 = _upload_evidence(api, "v2-s4", archive_id, _handoff(
        "v2-s4", archive["sha256"], "dv-job-r1", [
            ("D-r1", "dv-task-r1", _bundle("dv-task-r1", "TP"))])).json()
    round2 = _upload_evidence(api, "v2-s4", archive_id, _handoff(
        "v2-s4", archive["sha256"], "dv-job-r2", [
            ("D-r2", "dv-task-r2", _bundle("dv-task-r2", "TP")),
            ("D-r2b", "dv-task-r2b", _bundle("dv-task-r2b", "TP"))])).json()
    assert round1["verificationPackageId"] != round2["verificationPackageId"]
    url = "/api/v2/task/v2-s4/create-batch"

    # Evidence from another round of the same project is rejected at batch level.
    mixed = api.post(url, json={
        "sourceArchiveId": archive_id, "verificationPackageId": round1["verificationPackageId"],
        "dynamicVerifyJobId": "dv-job-r2",
        "defects": [_defect("D-r2", dynamicVerificationTaskId="dv-task-r2")]},
        headers={"Idempotency-Key": "s4-mixed"})
    assert mixed.status_code == 409 and mixed.json()["code"] == "BINDING_CONFLICT"

    # A task id borrowed from another round (or a defect absent from this round) affects only that item.
    created = api.post(url, json={
        "sourceArchiveId": archive_id, "verificationPackageId": round2["verificationPackageId"],
        "dynamicVerifyJobId": "dv-job-r2",
        "defects": [_defect("D-r2", dynamicVerificationTaskId="dv-task-r2"),
                    _defect("D-r2b", dynamicVerificationTaskId="dv-task-r1"),
                    _defect("D-r1", dynamicVerificationTaskId="dv-task-r1")]},
        headers={"Idempotency-Key": "s4-ok"})
    assert created.status_code == 202, created.text
    final = _wait_batch(api, created.json()["taskId"])
    assert final["status"] == "PARTIAL_SUCCESS", final
    by_id = {item["defectId"]: item for item in final["data"]["results"]}
    assert by_id["D-r2"]["status"] == "SUCCESS"
    assert by_id["D-r2b"]["status"] == "FAILED" and by_id["D-r2b"]["error"]["code"] == "EVIDENCE_MISMATCH"
    assert by_id["D-r1"]["status"] == "SKIPPED" and by_id["D-r1"]["error"]["code"] == "EVIDENCE_MISSING"


def test_scenario05_risk_free_and_unknown_levels_are_kept(api):
    archive = _upload_source(api, "v2-s5").json()
    archive_id = archive["sourceArchiveId"]
    package = _upload_evidence(api, "v2-s5", archive_id, _handoff(
        "v2-s5", archive["sha256"], "dv-job-s5", [
            ("D-s5", "dv-task-s5", _bundle("dv-task-s5", "TP"))])).json()
    url = "/api/v2/task/v2-s5/create-batch"
    base = {"sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
            "dynamicVerifyJobId": "dv-job-s5"}
    defect = _defect("D-s5", dynamicVerificationTaskId="dv-task-s5", contextualSeverity="无风险",
                     dynamicVerificationLevel="L9-custom", dynamicVerificationEntry="入口B",
                     engineDefectId="engine-defect-1", agentNewlyFound=True, aiNewlyFound=False,
                     defectCategory="注入", defectSubCategory="命令注入", cweId="CWE-78", cvssScore=7.5)
    created = api.post(url, json={**base, "defects": [defect]}, headers={"Idempotency-Key": "s5-key"})
    assert created.status_code == 202, created.text
    task_id = created.json()["taskId"]
    final = _wait_batch(api, task_id)
    assert final["status"] == "SUCCESS", final
    store = Store(integration_root())
    with store.connection() as db:
        row = db.execute("SELECT defect FROM batch_items WHERE task_id=? AND defect_id=?",
                         (task_id, "D-s5")).fetchone()
    kept = json.loads(row[0])
    assert kept["dynamicVerificationLevel"] == "L9-custom"
    assert kept["dynamicVerificationEntry"] == "入口B"
    assert kept["contextualSeverity"] == "无风险"

    empty_risk = api.post(url, json={**base, "defects": [
        _defect("D-s5", dynamicVerificationTaskId="dv-task-s5", contextualSeverity=None,
                dynamicVerificationLevel="L1")]}, headers={"Idempotency-Key": "s5-key-2"})
    assert empty_risk.status_code == 202, empty_risk.text
    assert _wait_batch(api, empty_risk.json()["taskId"])["status"] == "SUCCESS"

    bad_risk = api.post(url, json={**base, "defects": [
        _defect("D-s5", dynamicVerificationTaskId="dv-task-s5", contextualSeverity="极高危")]},
        headers={"Idempotency-Key": "s5-key-3"})
    assert bad_risk.status_code == 400 and bad_risk.json()["code"] == "INVALID_REQUEST"


def test_scenario06_evidence_nesting_and_broken_manifest_errors(api):
    archive = _upload_source(api, "v2-s6").json()
    archive_id = archive["sourceArchiveId"]
    root_layout = _bundle("dv-root", "TP", wrapper="")
    nested_layout = _bundle("dv-nested", "TP", wrapper="session")
    missing_entries = _zip([
        ("manifest.json", json.dumps({"format": "sast-evidence-bundle-v2", "entries": {}, "files": {}}).encode()),
        ("result.json", b"{}"),
    ])
    escaping_member = _zip([
        ("manifest.json", json.dumps({"format": "sast-evidence-bundle-v2",
                                      "entries": {"result": "result.json"}}).encode()),
        ("result.json", json.dumps({"task_id": "dv-escape", "verdict": "TP"}).encode()),
        ("../escape.txt", b"x"),
    ])
    bad_files_meta = _zip([
        ("manifest.json", json.dumps({
            "format": "sast-evidence-bundle-v2", "entries": {"result": "result.json"},
            "files": {"result.json": {"size_bytes": 1, "sha256": "0" * 64}}}).encode()),
        ("result.json", json.dumps({"task_id": "dv-badmeta", "verdict": "TP"}).encode()),
    ])
    handoff = _handoff("v2-s6", archive["sha256"], "dv-job-s6", [
        ("D-root", "dv-root", root_layout),
        ("D-nested", "dv-nested", nested_layout),
        ("D-missing-entries", "dv-miss", missing_entries),
        ("D-escape", "dv-escape", escaping_member),
        ("D-badmeta", "dv-badmeta", bad_files_meta),
    ])
    package = _upload_evidence(api, "v2-s6", archive_id, handoff).json()
    created = api.post("/api/v2/task/v2-s6/create-batch", json={
        "sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
        "dynamicVerifyJobId": "dv-job-s6",
        "defects": [_defect(defect_id, dynamicVerificationTaskId=task_id) for defect_id, task_id in [
            ("D-root", "dv-root"), ("D-nested", "dv-nested"),
            ("D-missing-entries", "dv-miss"), ("D-escape", "dv-escape"), ("D-badmeta", "dv-badmeta")]],
    }, headers={"Idempotency-Key": "s6-key"})
    assert created.status_code == 202, created.text
    final = _wait_batch(api, created.json()["taskId"])
    assert final["status"] == "PARTIAL_SUCCESS", final
    by_id = {item["defectId"]: item for item in final["data"]["results"]}
    assert by_id["D-root"]["status"] == "SUCCESS" and by_id["D-nested"]["status"] == "SUCCESS"
    assert by_id["D-missing-entries"]["status"] == "SKIPPED"
    assert by_id["D-missing-entries"]["error"]["code"] == "EVIDENCE_UNSUPPORTED"
    assert by_id["D-escape"]["status"] == "SKIPPED" and by_id["D-escape"]["error"]["code"] == "EVIDENCE_UNSUPPORTED"
    assert by_id["D-badmeta"]["status"] == "FAILED" and by_id["D-badmeta"]["error"]["code"] == "EVIDENCE_MISMATCH"

    duplicate_manifest = {
        "format": "cobot-verification-handoff", "schemaVersion": "1.0", "projectId": "v2-s6",
        "dynamicVerifyJobId": "dv-job-dup", "sourceArchiveSha256": archive["sha256"],
        "evidence": [
            {"defectId": "D-dup", "dynamicVerificationTaskId": "t1", "path": "a.zip", "sha256": "a" * 64},
            {"defectId": "D-dup", "dynamicVerificationTaskId": "t2", "path": "b.zip", "sha256": "b" * 64},
        ],
    }
    duplicate = _upload_evidence(api, "v2-s6", archive_id, _zip([
        ("manifest.json", json.dumps(duplicate_manifest).encode()),
        ("a.zip", b"a"), ("b.zip", b"b"),
    ]))
    assert duplicate.status_code == 400 and duplicate.json()["code"] == "INVALID_HANDOFF"


def test_scenario07_cancel_accepted_during_finalize_wins_without_package(tmp_path, monkeypatch):
    store, task_id = _store_batch(tmp_path, [_defect("D-race")], key="race-key")
    artifact, sha = _write_item(store, task_id, 1)
    _mark_item(store, task_id, "D-race", "SUCCESS", artifact=artifact, sha=sha)
    original = batch._results
    observed = {}

    def racing_results(items):
        # finalize_batch already switched the batch to FINALIZING; a cancel arrives now.
        out = original(items)
        observed["cancel"] = batch.cancel_batch(store, task_id)
        return out

    monkeypatch.setattr(batch, "_results", racing_results)
    assert batch.finalize_batch(store, task_id) is True
    assert observed["cancel"][0] == 202 and observed["cancel"][1]["cancellationRequested"] is True
    status = batch.batch_status(store, task_id)
    assert status["status"] == "CANCELED"
    assert status["data"]["packageAvailable"] is False
    assert not (store.root / "batches" / task_id / "package.zip").exists()
    with pytest.raises(batch.V2Error) as error:
        batch.batch_package(store, task_id)
    assert error.value.code == "PACKAGE_NOT_AVAILABLE"
    assert batch.cancel_batch(store, task_id)[0] == 200


def test_scenario07_cancel_and_complete_race_has_single_winner(tmp_path):
    for round_no in range(4):
        store, task_id = _store_batch(tmp_path / f"race-{round_no}", [_defect("D-1")], key=f"key-{round_no}")
        artifact, sha = _write_item(store, task_id, 1)
        _mark_item(store, task_id, "D-1", "SUCCESS", artifact=artifact, sha=sha)
        barrier = threading.Barrier(2)
        outcomes = {}

        def cancel():
            barrier.wait()
            try:
                outcomes["cancel"] = batch.cancel_batch(store, task_id)[0]
            except batch.V2Error as exc:
                outcomes["cancel"] = exc.http_status

        def complete():
            barrier.wait()
            outcomes["finalize"] = batch.finalize_batch(store, task_id)

        threads = [threading.Thread(target=cancel), threading.Thread(target=complete)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        final = batch.batch_status(store, task_id)
        assert final["status"] in {"SUCCESS", "CANCELED"}
        if outcomes["cancel"] == 409:
            assert final["status"] == "SUCCESS"
        else:
            assert outcomes["cancel"] in {200, 202}
            assert final["status"] == "CANCELED"
            assert final["data"]["packageAvailable"] is False
            assert not (store.root / "batches" / task_id / "package.zip").exists()


def test_scenario07_restart_recovery_fails_interrupted_and_resumes_pending(tmp_path):
    store, task_id = _store_batch(tmp_path, [_defect("D-1"), _defect("D-2"), _defect("D-3")], key="restart-key")
    first = batch.claim_batch_item(store)
    assert first is not None and first[0] == task_id and first[1] == "D-1"
    batch.recover_batches(store)
    with store.connection() as db:
        rows = {row["defect_id"]: (row["status"], row["error_code"]) for row in db.execute(
            "SELECT defect_id,status,error_code FROM batch_items WHERE task_id=?", (task_id,))}
    assert rows == {"D-1": ("FAILED", "EXECUTION_INTERRUPTED"), "D-2": ("PENDING", ""),
                    "D-3": ("PENDING", "")}

    # Pending items are dispatched exactly once; the interrupted item is never retried.
    second = batch.claim_batch_item(store)
    third = batch.claim_batch_item(store)
    assert second is not None and second[1] == "D-2"
    assert third is not None and third[1] == "D-3"
    assert second[2] != third[2]
    assert batch.claim_batch_item(store) is None
    artifact, sha = _write_item(store, task_id, 2)
    _mark_item(store, task_id, "D-2", "SUCCESS", artifact=artifact, sha=sha)
    _mark_item(store, task_id, "D-3", "FAILED", code="FAILED", message="boom")
    assert batch.finalize_batch(store, task_id) is True
    final = batch.batch_status(store, task_id)
    assert final["status"] == "PARTIAL_SUCCESS", final
    by_id = {item["defectId"]: item for item in final["data"]["results"]}
    assert by_id["D-1"]["status"] == "FAILED" and by_id["D-1"]["error"]["code"] == "EXECUTION_INTERRUPTED"
    assert by_id["D-2"]["status"] == "SUCCESS"
    assert by_id["D-3"]["status"] == "FAILED"
    batch.recover_batches(store)
    assert batch.batch_status(store, task_id)["status"] == "PARTIAL_SUCCESS"


def test_scenario07_restart_finalizes_batch_stuck_in_finalizing(tmp_path):
    store, task_id = _store_batch(tmp_path, [_defect("D-fin")], key="fin-key")
    artifact, sha = _write_item(store, task_id, 1)
    _mark_item(store, task_id, "D-fin", "SUCCESS", artifact=artifact, sha=sha)
    with store.connection(write=True) as db:
        db.execute("UPDATE batches SET status='FINALIZING' WHERE task_id=?", (task_id,))
    batch.recover_batches(store)
    final = batch.batch_status(store, task_id)
    assert final["status"] == "SUCCESS" and final["data"]["packageAvailable"] is True
    package_path = store.root / "batches" / task_id / "package.zip"
    assert package_path.is_file()
    package_before = package_path.read_bytes()
    batch.recover_batches(store)
    assert batch.finalize_batch(store, task_id) is False
    assert batch.batch_status(store, task_id)["status"] == "SUCCESS"
    assert package_path.read_bytes() == package_before


def test_scenario08_delivery_package_is_consistent_and_bad_artifact_blocks_publish(api, tmp_path):
    archive = _upload_source(api, "v2-s8").json()
    archive_id = archive["sourceArchiveId"]
    package = _upload_evidence(api, "v2-s8", archive_id, _handoff(
        "v2-s8", archive["sha256"], "dv-job-s8", [
            ("D-ok", "dv-ok", _bundle("dv-ok", "TP")),
            ("D-ok2", "dv-ok2", _bundle("dv-ok2", "TP")),
        ])).json()
    created = api.post("/api/v2/task/v2-s8/create-batch", json={
        "sourceArchiveId": archive_id, "verificationPackageId": package["verificationPackageId"],
        "dynamicVerifyJobId": "dv-job-s8",
        "defects": [_defect("D-ok", dynamicVerificationTaskId="dv-ok"),
                    _defect("D-ok2", dynamicVerificationTaskId="dv-ok2"),
                    _defect("D-fp", dynamicVerificationResult="FP")],
    }, headers={"Idempotency-Key": "s8-key"})
    assert created.status_code == 202, created.text
    task_id = created.json()["taskId"]
    final = _wait_batch(api, task_id)
    assert final["status"] == "PARTIAL_SUCCESS", final
    download = api.get(f"/api/v2/task/{task_id}/package")
    assert download.status_code == 200
    with zipfile.ZipFile(io.BytesIO(download.content)) as delivery:
        assert delivery.testzip() is None
        names = delivery.namelist()
        assert len(names) == len(set(names))
        manifest = json.loads(delivery.read("manifest.json"))
        assert manifest["format"] == "cobot-temp-protection-delivery"
        assert manifest["taskId"] == task_id and manifest["projectId"] == "v2-s8"
        assert manifest["sourceArchiveId"] == archive_id
        assert manifest["verificationPackageId"] == package["verificationPackageId"]
        assert manifest["dynamicVerifyJobId"] == "dv-job-s8"
        results = {item["defectId"]: item for item in manifest["results"]}
        assert set(results) == {"D-ok", "D-ok2", "D-fp"}
        expected = {"manifest.json"}
        for item in results.values():
            if item["status"] == "SUCCESS":
                artifact = item["artifact"]["path"]
                assert artifact.startswith("policies/item-")
                assert hashlib.sha256(delivery.read(artifact)).hexdigest() == item["artifact"]["sha256"]
                expected.add(artifact)
            else:
                assert "artifact" not in item and item["error"]["code"]
        assert set(names) == expected

    # A missing/broken item artifact is contained: FAILED + DELIVERY_FAILED, no package or temp file left.
    store, bad_task = _store_batch(tmp_path / "bad-publish", [_defect("D-bad")], key="s8-bad")
    _mark_item(store, bad_task, "D-bad", "SUCCESS", artifact="policies/item-0001.zip", sha="0" * 64)
    assert batch.finalize_batch(store, bad_task) is False
    failed = batch.batch_status(store, bad_task)
    assert failed["status"] == "FAILED" and "DELIVERY_FAILED" in failed["message"]
    assert failed["data"]["packageAvailable"] is False
    assert not (store.root / "batches" / bad_task / "package.zip").exists()
    assert not (store.root / "batches" / bad_task / ".package.tmp").exists()
    with pytest.raises(batch.V2Error) as error:
        batch.batch_package(store, bad_task)
    assert error.value.code == "PACKAGE_NOT_AVAILABLE"
