import time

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
