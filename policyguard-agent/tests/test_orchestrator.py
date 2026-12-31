from pathlib import Path

from policyguard_agent.config import AgentConfig
from policyguard_agent.models import Defect, load_defects
from policyguard_agent.orchestrator import Orchestrator


def _run(config, assets, defects, run_dir):
    zip_path, _ = assets
    orchestrator = Orchestrator(config)
    try:
        return orchestrator.run("P1", zip_path, defects, run_dir=run_dir)
    finally:
        orchestrator.close()


def test_full_run_statuses_and_artifacts(config, assets, tmp_path):
    _, defects_path = assets
    defects = load_defects(defects_path)
    summary = _run(config, assets, defects, tmp_path / "run")

    assert summary.counts["total"] == 5
    assert summary.counts["AWAITING_APPROVAL"] == 3
    assert summary.counts["TEMPLATE"] == 1
    assert summary.counts["FAILED"] == 1
    assert summary.counts["reused"] == 0

    by_id = {item.defect.defect_id: item for item in summary.outcomes}
    assert by_id["D-FLAKY-005"].attempts == 2
    assert by_id["D-UNSUPPORTED-004"].error_kind == "permanent"
    assert by_id["D-TEMPLATE-003"].missing_fields == ["targetBaseUrl", "targetPath"]

    run_dir = Path(summary.run_dir)
    assert (run_dir / "run_summary.md").is_file()
    assert (run_dir / "run_summary.json").is_file()
    assert (run_dir / "ledger.sqlite").is_file()
    package = run_dir / "packages" / "D-OK-001"
    assert (package / "防护报告.md").is_file()
    assert (package / "配置包清单.json").is_file()


def test_reuse_is_idempotent(config, assets, tmp_path):
    _, defects_path = assets
    defects = load_defects(defects_path)
    first = _run(config, assets, defects, tmp_path / "run")
    second = _run(config, assets, defects, tmp_path / "run")
    assert second.counts["reused"] == 4
    assert second.counts["FAILED"] == 1
    assert {item.defect.defect_id for item in second.outcomes} == {item.defect.defect_id for item in first.outcomes}


def test_client_timeout_cancels_task(stub, assets, tmp_path):
    zip_path, _ = assets
    config = AgentConfig(
        base_url=stub,
        engine="remote",
        workers=1,
        poll_initial=0.05,
        poll_max=0.1,
        task_timeout=0.8,
        retries=0,
        output_dir=tmp_path,
    )
    defect = Defect.from_mapping(
        {"defectId": "D-HANG", "filePath": "app.py", "lineNum": 13, "ruleName": "HANG xss", "cweId": "CWE-79"}
    )
    summary = _run(config, assets, [defect], tmp_path / "run")
    assert summary.outcomes[0].status == "TIMEOUT"


def test_orchestrator_logs_stage_progress_from_status_polling(config, assets, tmp_path):
    import io

    zip_path, _ = assets
    defect = Defect.from_mapping(
        {"defectId": "D-PROG", "filePath": "app.py", "lineNum": 13, "ruleName": "xss", "cweId": "CWE-79"}
    )
    stream = io.StringIO()
    orchestrator = Orchestrator(config, stream=stream)
    try:
        summary = orchestrator.run("P-progress", zip_path, [defect], run_dir=tmp_path / "run")
    finally:
        orchestrator.close()
    assert summary.outcomes[0].status in {"SUCCESS", "AWAITING_APPROVAL"}
    output = stream.getvalue()
    assert "D-PROG" in output
    assert ("· 排队中 0%" in output) or ("· 准备缺陷上下文 25%" in output)
    assert "已完成 1/1 个漏洞代码配置建议" in output


def test_approval_report_mode_keeps_success(stub, assets, tmp_path):
    zip_path, _ = assets
    config = AgentConfig(
        base_url=stub,
        engine="remote",
        workers=1,
        poll_initial=0.05,
        poll_max=0.2,
        task_timeout=3,
        approval="report",
        output_dir=tmp_path,
    )
    defect = Defect.from_mapping(
        {"defectId": "D1", "filePath": "app.py", "lineNum": 13, "ruleName": "sql_injection", "cweId": "CWE-89"}
    )
    summary = _run(config, assets, [defect], tmp_path / "run")
    assert summary.outcomes[0].status == "SUCCESS"
    assert summary.outcomes[0].approval_required is False
