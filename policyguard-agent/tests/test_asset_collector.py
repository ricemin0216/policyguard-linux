"""Collector regression: synthetic SBOM/CSV must fill the 116-group inventory."""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1]
ASSET = BASE / "remediation" / "asset_inventory"
COLLECTOR = ASSET / "collector.py"

spec = importlib.util.spec_from_file_location("asset_collector", COLLECTOR)
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


def test_version_key_treats_4_1_and_4_1_0_as_equal():
    assert collector.version_key("4.1") == collector.version_key("4.1.0")
    assert collector.version_key("1.7.4.RELEASE") == collector.version_key("1.7.4")
    assert collector.version_key("2.0.202") > collector.version_key("2.0.20")


def run_collector(flag: str, sample: str, out: Path):
    subprocess.run(
        [sys.executable, str(COLLECTOR), flag, str(ASSET / "testdata" / sample), "--output", str(out)],
        check=True,
        capture_output=True,
    )
    wb = load_workbook(out)
    ws = wb["资产盘点"]
    rows = {r[1]: r for r in ws.iter_rows(min_row=2, values_only=True)}
    summary = {r[0]: r[1] for r in wb["采集结果"].iter_rows(min_row=2, values_only=True)}
    return rows, summary


def test_collector_cyclonedx(tmp_path):
    rows, summary = run_collector("--cyclonedx", "sbom_sample.json", tmp_path / "sbom.xlsx")
    assert summary["SBOM/包清单组件数"] == 6
    assert summary["受影响"] == 2
    assert summary["达到目标"] == 3
    assert summary["未匹配"] == 85
    assert summary["非依赖采集-跳过"] == 26

    fickling = rows["trailofbits/fickling"]
    assert fickling[5] == "0.1.5"
    assert fickling[15] == "已采集"
    assert "精确匹配" in fickling[16]
    assert "受影响" in fickling[17]

    camel = rows["apache/camel"]
    assert camel[5] == "4.22.0"
    assert "家族匹配" in camel[16]


def test_collector_csv(tmp_path):
    rows, summary = run_collector("--csv", "packages_sample.csv", tmp_path / "csv.xlsx")
    assert summary["SBOM/包清单组件数"] == 5
    assert summary["受影响"] == 2
    assert summary["达到目标"] == 2
    assert summary["未匹配"] == 86

    airflow = rows["apache/airflow"]
    assert airflow[5] == "2.8.0"
    assert "低于" in airflow[17]

    # no-release groups are internal patches, not dependency collection
    assert rows["ansible/ansible"][15] == "内部补丁"
