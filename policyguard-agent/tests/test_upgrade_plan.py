"""Phased 132-workpackage upgrade plan invariants."""

from __future__ import annotations

import csv
import subprocess
import sys
from collections import Counter
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
UP = BASE / "remediation" / "upgrade_packages"
PLAN = UP / "make_upgrade_plan.py"


def read_csv(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def test_plan_waves_cover_all_132_groups():
    rows = read_csv(UP / "upgrade_plan_waves.csv")
    workpackages = read_csv(UP / "upgrade_workpackages.csv")
    assert len(rows) == 132
    assert {r["序号"] for r in rows} == {r["序号"] for r in workpackages}
    counts = Counter(r["批次"] for r in rows)
    assert counts == {"Wave 1": 12, "Wave 2": 43, "Wave 3": 19, "Wave 4": 49, "Wave 5": 3, "Wave 6": 6}

    wave1_keys = {(r["仓库"], r["CWE"]) for r in read_csv(UP / "wave1" / "wave1_upgrade_plan.csv")}
    wave1_rows = [r for r in rows if r["批次"] == "Wave 1"]
    assert {(r["仓库"], r["CWE"]) for r in wave1_rows} == wave1_keys
    assert all(r["目标版本存在性"] == "存在" for r in wave1_rows)

    assert all(r["状态"] == "待开始" for r in rows if r["批次"] != "Wave 6")
    assert all(r["状态"] == "不适用依赖升级" for r in rows if r["批次"] == "Wave 6")
    assert all(r["执行人"] == "本人" for r in rows)
    assert all(r["当前版本（待采集）"] == "" for r in rows)
    assert all(r["升级后版本"] == "" and r["验证结果"] == "" for r in rows)
    assert all("verify_upgrade.py" in r["验证方式"] for r in rows)

    app_repos = {r["仓库"] for r in rows if r["批次"] == "Wave 6"}
    assert app_repos == {
        "binary-husky/gpt_academic", "facebook/buck", "kovidgoyal/calibre",
        "RS485/LogisticsPipes", "triplea-game/triplea", "zmister2016/mrdoc",
    }

    md_files = sorted(UP.glob("UPGRADE_PLAN_*.md"))
    assert md_files
    md = md_files[-1].read_text(encoding="utf-8")
    for needle in ("132 升级工单下一步执行计划", "Wave 1", "Wave 6", "verify_upgrade.py",
                   "当前版本", "应用自身", "不代表任何一组已升级或已修复"):
        assert needle in md, needle


def test_plan_generator_reproducible(tmp_path):
    out_csv = tmp_path / "waves.csv"
    out_xlsx = tmp_path / "waves.xlsx"
    out_md = tmp_path / "plan.md"
    proc = subprocess.run(
        [sys.executable, str(PLAN), "--csv", str(out_csv),
         "--xlsx", str(out_xlsx), "--md", str(out_md)],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr or proc.stdout
    assert len(read_csv(out_csv)) == 132

    wb = load_workbook(out_xlsx, read_only=True)
    assert wb.sheetnames == ["升级批次", "批次总览", "执行门禁", "状态说明", "说明"]
    assert wb["升级批次"].max_row == 133
    overview = list(wb["批次总览"].iter_rows(min_row=2, values_only=True))
    assert [r[0] for r in overview] == ["Wave 1", "Wave 2", "Wave 3", "Wave 4", "Wave 5", "Wave 6"]
    assert [r[3] for r in overview] == [12, 43, 19, 49, 3, 6]
    gates = list(wb["执行门禁"].iter_rows(min_row=2, values_only=True))
    assert any(row[1] == "升级后 SBOM 校验" for row in gates)
    wb.close()

    md = out_md.read_text(encoding="utf-8")
    assert "Wave 2（npm 依赖批，43 组）" in md
    assert "Wave 4（JVM 依赖批，49 组）" in md
