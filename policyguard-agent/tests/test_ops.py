import json
import time
from datetime import datetime, timedelta, timezone

import pytest

from policyguard_agent.cli import main
from policyguard_agent.models import Defect, RunSummary, TaskOutcome
from policyguard_agent.ops import prune_runs, render_prune_text


def _make_run(root, name, *, run_id=None, project_id="proj", finished="2026-12-18T00:00:00+00:00",
              status="SUCCESS", error=""):
    run_dir = root / name
    packages = run_dir / "packages" / "D1"
    packages.mkdir(parents=True)
    (packages / "report.md").write_text("x" * 50, encoding="utf-8")
    defect = Defect(defect_id="D1", file_path="app.py", line_num=10, rule_name="SQL_INJECTION")
    outcome = TaskOutcome(
        defect=defect,
        status=status,
        task_id="T1",
        package_dir=str(packages),
        error_message=error,
        missing_fields=["targetBaseUrl"] if status == "TEMPLATE" else [],
    )
    summary = RunSummary(
        run_id=run_id or name,
        project_id=project_id,
        source_zip="src.zip",
        source_sha256="abc123",
        base_url="local://engine",
        run_dir=str(run_dir),
        started_at=finished,
        finished_at=finished,
        outcomes=[outcome],
        config={"engine": "local"},
    )
    summary.finalize()
    (run_dir / "run_summary.json").write_text(json.dumps(summary.to_dict(), ensure_ascii=False), encoding="utf-8")
    (run_dir / "run_summary.md").write_text(f"# 报告 {run_id or name}\n", encoding="utf-8")
    return run_dir


def test_runs_cli_json_and_text(tmp_path, capsys):
    _make_run(tmp_path, "run-a", run_id="r-a", project_id="p1", finished="2026-12-18T03:00:00+00:00")
    _make_run(tmp_path, "run-b", run_id="r-b", project_id="p2", finished="2026-12-18T02:00:00+00:00")

    code = main(["runs", "--out", str(tmp_path), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["total"] == 2
    assert {item["runId"] for item in payload["runs"]} == {"r-a", "r-b"}
    assert payload["runs"][0]["engine"] == "local"

    code = main(["runs", "--out", str(tmp_path), "--project-id", "p2"])
    text = capsys.readouterr().out
    assert code == 0
    assert "输出目录：" in text
    assert "r-b" in text and "r-a" not in text
    assert "项目=p2" in text
    assert "SUCCESS=1" in text

    code = main(["runs", "--out", str(tmp_path / "missing")])
    assert code == 0
    assert "暂无运行记录" in capsys.readouterr().out


def test_report_cli_text_json_and_markdown(tmp_path, capsys):
    run_dir = _make_run(tmp_path, "run-approve", run_id="r-approve", status="AWAITING_APPROVAL")
    copy_path = tmp_path / "out" / "copy.md"
    code = main(["report", "--run-id", "r-approve", "--out", str(tmp_path),
                 "--markdown-out", str(copy_path)])
    text = capsys.readouterr().out
    assert code == 0
    assert "r-approve" in text
    assert "AWAITING_APPROVAL=1" in text
    assert "逐条结果（共 1 条）" in text
    assert "[AWAITING_APPROVAL]" in text
    assert "待审批（1）" in text
    assert "Markdown 已写入" in text
    assert copy_path.read_text(encoding="utf-8") == "# 报告 r-approve\n"

    code = main(["report", "--run-dir", str(run_dir), "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["runId"] == "r-approve"
    assert payload["counts"]["AWAITING_APPROVAL"] == 1
    assert payload["packageCount"] == 1
    assert payload["markdown"].startswith("# 报告")

    code = main(["report", "--run-dir", str(run_dir), "--no-markdown", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert "markdown" not in payload
    assert payload["markdownPath"].endswith("run_summary.md")


def test_report_cli_template_detail(tmp_path, capsys):
    _make_run(tmp_path, "run-template", run_id="r-template", status="TEMPLATE")
    code = main(["report", "--run-id", "r-template", "--out", str(tmp_path)])
    text = capsys.readouterr().out
    assert code == 0
    assert "缺少 targetBaseUrl" in text
    assert "待绑定模板（1）" in text


def test_prune_dry_run_default(tmp_path):
    for index in range(4):
        _make_run(tmp_path, f"run-{index}", run_id=f"r-{index}",
                  finished=f"2026-01-0{index + 1}T00:00:00+00:00")
    result = prune_runs(tmp_path, keep=2)
    assert result["scanned"] == 4
    assert result["kept"] == 2
    assert result["skipped"] == 0
    assert result["apply"] is False
    assert sorted(item["name"] for item in result["candidates"]) == ["run-0", "run-1"]
    assert result["deleted"] == []
    assert result["freedBytes"] == 0
    assert result["plannedBytes"] > 0
    assert all((tmp_path / f"run-{index}").is_dir() for index in range(4))
    text = render_prune_text(result)
    assert "预演：将删除 2 个运行目录" in text
    assert "未加 --apply" in text


def test_prune_apply_removes_only_old_runs(tmp_path, capsys):
    for index in range(4):
        _make_run(tmp_path, f"run-{index}", run_id=f"r-{index}",
                  finished=f"2026-01-0{index + 1}T00:00:00+00:00")
    unrelated = tmp_path / "api"
    unrelated.mkdir()
    (unrelated / "keep.txt").write_text("x", encoding="utf-8")

    code = main(["prune", "--out", str(tmp_path), "--keep", "2", "--apply", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert sorted(payload["deleted"]) == ["run-0", "run-1"]
    assert payload["freedBytes"] == payload["plannedBytes"] > 0
    assert (tmp_path / "run-2").is_dir() and (tmp_path / "run-3").is_dir()
    assert not (tmp_path / "run-0").exists() and not (tmp_path / "run-1").exists()
    assert (unrelated / "keep.txt").is_file()


def test_prune_older_than_skips_recent_beyond_keep(tmp_path):
    now = time.time()

    def iso(days_ago):
        return (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()

    _make_run(tmp_path, "run-keep", run_id="r-keep", finished=iso(0))
    _make_run(tmp_path, "run-recent", run_id="r-recent", finished=iso(5))
    _make_run(tmp_path, "run-old", run_id="r-old", finished=iso(60))
    result = prune_runs(tmp_path, keep=1, older_than_days=30, now=now)
    assert result["kept"] == 1
    assert result["skipped"] == 1
    assert [item["name"] for item in result["candidates"]] == ["run-old"]
    assert result["olderThanDays"] == 30
    assert (tmp_path / "run-recent").is_dir()


def test_prune_cli_text_dry_run_then_apply(tmp_path, capsys):
    _make_run(tmp_path, "run-old", run_id="r-old", finished="2026-01-01T00:00:00+00:00")
    _make_run(tmp_path, "run-new", run_id="r-new", finished="2026-01-02T00:00:00+00:00")

    code = main(["prune", "--out", str(tmp_path), "--keep", "1"])
    text = capsys.readouterr().out
    assert code == 0
    assert "预演：将删除 1 个运行目录" in text
    assert "run-old" in text
    assert "未加 --apply" in text
    assert (tmp_path / "run-old").is_dir()

    code = main(["prune", "--out", str(tmp_path), "--keep", "1", "--apply"])
    text = capsys.readouterr().out
    assert code == 0
    assert "已删除 1 个运行目录" in text
    assert not (tmp_path / "run-old").exists()
    assert (tmp_path / "run-new").is_dir()


def test_prune_invalid_and_empty(tmp_path, capsys):
    with pytest.raises(ValueError):
        prune_runs(tmp_path, keep=-1)
    with pytest.raises(ValueError):
        prune_runs(tmp_path, older_than_days=-1)
    result = prune_runs(tmp_path, keep=2, apply=True)
    assert result["scanned"] == 0
    assert result["deleted"] == []
    assert "没有需要清理的运行" in render_prune_text(result)

    code = main(["prune", "--out", str(tmp_path), "--keep", "-1"])
    assert code == 1
    assert "错误：" in capsys.readouterr().err
