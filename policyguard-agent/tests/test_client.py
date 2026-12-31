import hashlib
import io
import json
import time
import zipfile

import pytest

from policyguard_agent.client import PolicyGuardClient
from policyguard_agent.errors import PolicyGuardError


def test_health_and_full_cycle(stub, assets, tmp_path):
    zip_path, _defects = assets
    from policyguard_agent.config import AgentConfig

    config = AgentConfig(base_url=stub, poll_initial=0.05, task_timeout=3)
    client = PolicyGuardClient(config)
    try:
        assert client.health()["alive"] is True
        uploaded = client.upload_project("P1", zip_path)
        assert uploaded["projectId"] == "P1"

        created = client.create_task(
            "P1",
            {"defectId": "D1", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection", "cweId": "CWE-89"},
        )
        task_id = created["taskId"]
        assert created["status"] == "PENDING"

        deadline = time.monotonic() + 3
        status = client.task_status(task_id)
        while status["status"] != "SUCCESS" and time.monotonic() < deadline:
            time.sleep(0.05)
            status = client.task_status(task_id)
        assert status["status"] == "SUCCESS"
        assert status["data"]["deployable"] is True

        target = tmp_path / "pkg.zip"
        client.download_package(task_id, target)
        assert target.stat().st_size > 0
    finally:
        client.close()


def test_create_unknown_project_raises(stub, assets):
    zip_path, _defects = assets
    from policyguard_agent.config import AgentConfig

    config = AgentConfig(base_url=stub, timeout=5)
    with PolicyGuardClient(config) as client:
        with pytest.raises(PolicyGuardError) as info:
            client.create_task(
                "missing",
                {"defectId": "D1", "filePath": "app.py", "lineNum": 1, "ruleName": "xss"},
            )
    assert info.value.status == 404


def test_download_before_success_conflicts(stub, assets, tmp_path):
    zip_path, _defects = assets
    from policyguard_agent.config import AgentConfig

    config = AgentConfig(base_url=stub, timeout=5)
    with PolicyGuardClient(config) as client:
        client.upload_project("P1", zip_path)
        created = client.create_task(
            "P1", {"defectId": "D1", "filePath": "app.py", "lineNum": 1, "ruleName": "xss"}
        )
        with pytest.raises(PolicyGuardError) as info:
            client.download_package(created["taskId"], tmp_path / "x.zip")
    assert info.value.status == 409


def test_task_and_project_progress_from_stub(stub, assets):
    zip_path, _defects = assets
    from policyguard_agent.config import AgentConfig

    config = AgentConfig(base_url=stub, timeout=5)
    with PolicyGuardClient(config) as client:
        client.upload_project("P-progress", zip_path)
        created = client.create_task(
            "P-progress",
            {"defectId": "D1", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection", "cweId": "CWE-89"},
        )
        task_id = created["taskId"]
        progress = client.task_progress(task_id)
        assert progress["taskId"] == task_id
        assert progress["progress"]["totalSteps"] == 4
        assert progress["progress"]["stage"] in {"queued", "prepare", "done"}
        deadline = time.monotonic() + 3
        aggregate = client.project_progress("P-progress")
        while aggregate["completed"] < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
            aggregate = client.project_progress("P-progress")
        assert aggregate["projectId"] == "P-progress"
        assert aggregate["total"] == 1 and aggregate["completed"] == 1 and aggregate["percent"] == 100
        assert aggregate["succeeded"] == 1 and aggregate["configuration"] == 1 and aggregate["template"] == 0
        with pytest.raises(PolicyGuardError) as info:
            client.project_progress("missing")
        assert info.value.status == 404


def _v2_handoff(project: str, archive_sha: str, job: str, defect_ids: list[str]) -> bytes:
    import io
    import zipfile

    manifest = {
        "format": "cobot-verification-handoff", "schemaVersion": "1.0",
        "projectId": project, "dynamicVerifyJobId": job,
        "sourceArchiveSha256": archive_sha,
        "evidence": [{"defectId": item, "dynamicVerificationTaskId": f"dv-{item}",
                      "path": f"dynamic-verification-evidence/{item}.zip", "sha256": "a" * 64}
                     for item in defect_ids],
    }
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False))
    return stream.getvalue()


def test_v2_batch_cycle_with_stub(stub, assets, tmp_path):
    from policyguard_agent.config import AgentConfig

    zip_path, _ = assets
    archive_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    handoff = tmp_path / "handoff.zip"
    handoff.write_bytes(_v2_handoff("P-V2", archive_sha, "dv-job-1", ["D-tp"]))
    config = AgentConfig(base_url=stub, poll_initial=0.05, task_timeout=5, timeout=5)
    defects = [
        {"defectId": "D-tp", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection",
         "dynamicVerificationCompleted": True, "dynamicVerificationResult": "TP"},
        {"defectId": "D-fp", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection",
         "dynamicVerificationCompleted": True, "dynamicVerificationResult": "FP"},
    ]
    with PolicyGuardClient(config) as client:
        archive = client.v2_upload_project("P-V2", zip_path)
        assert archive["projectId"] == "P-V2" and archive["sourceArchiveId"].startswith("src-")
        assert archive["sha256"] == archive_sha
        package = client.v2_upload_verification_package("P-V2", archive["sourceArchiveId"], handoff)
        assert package["verificationPackageId"].startswith("ev-")
        assert package["dynamicVerifyJobId"] == "dv-job-1" and package["evidenceCount"] == 1
        payload = {"sourceArchiveId": archive["sourceArchiveId"],
                   "verificationPackageId": package["verificationPackageId"],
                   "dynamicVerifyJobId": "dv-job-1", "defects": defects}
        created = client.v2_create_batch("P-V2", payload, "v2-key-1")
        assert created["status"] == "PENDING" and created["taskId"].startswith("B")
        replay = client.v2_create_batch("P-V2", payload, "v2-key-1")
        assert replay["taskId"] == created["taskId"]
        status = client.v2_batch_status(created["taskId"])
        deadline = time.monotonic() + 5
        while status["status"] in {"PENDING", "RUNNING"} and time.monotonic() < deadline:
            time.sleep(0.05)
            status = client.v2_batch_status(created["taskId"])
        assert status["status"] == "PARTIAL_SUCCESS"
        assert status["data"]["progress"] == {"total": 2, "processed": 2, "succeeded": 1,
                                              "failed": 0, "skipped": 1, "canceled": 0}
        dest = tmp_path / "delivery.zip"
        client.v2_batch_package(created["taskId"], dest)
        with zipfile.ZipFile(dest) as delivery:
            manifest = json.loads(delivery.read("manifest.json"))
            assert manifest["format"] == "cobot-temp-protection-delivery"
            assert "policies/item-0001.zip" in delivery.namelist()
            with zipfile.ZipFile(io.BytesIO(delivery.read("policies/item-0001.zip"))) as inner:
                assert "防护策略.json" in inner.namelist()
        with pytest.raises(PolicyGuardError) as conflict:
            client.v2_cancel_batch(created["taskId"])
        assert conflict.value.status == 409
        second = client.v2_create_batch("P-V2", {**payload, "defects": [defects[0]]}, "v2-key-2")
        canceled = client.v2_cancel_batch(second["taskId"])
        assert canceled["status"] == "CANCELED" and canceled["cancellationRequested"] is True
