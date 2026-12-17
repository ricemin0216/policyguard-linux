"""Data invariants for the 132 upgrade work packages and 116-group inventory."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from openpyxl import load_workbook

BASE = Path(__file__).resolve().parents[1] / "remediation"


def test_all_upgrade_packages_have_coordinate_or_app_classification():
    wb = load_workbook(BASE / "upgrade_packages" / "upgrade_workpackages.xlsx", read_only=True)
    ws = wb["升级工单"]
    rows = list(ws.iter_rows(min_row=2, values_only=True))
    wb.close()
    assert len(rows) == 132
    assert all(r[13] for r in rows), "every work package needs a package or （应用自身）"
    assert all(r[15] for r in rows), "every work package needs a source"
    assert all(r[4] for r in rows), "every work package needs a target"
    assert all("<" not in str(r[10]) for r in rows), "upgrade actions must not keep placeholders"

    eco = Counter(str(r[14]) for r in rows)
    assert eco["应用"] == 6
    assert sum(1 for r in rows if r[14] != "应用") == 126

    by_repo = {r[2]: r for r in rows}
    assert by_repo["apache/lucene-solr"][4] == "4.1.0"
    assert by_repo["spring-projects/spring-amqp"][4] == "1.7.4.RELEASE"
    assert by_repo["spring-projects/spring-integration"][4] == "6.1.2"
    assert by_repo["tensorflow/tensorflow"][4] == "2.7.0"
    assert "tika-core" in by_repo["apache/tika"][13]


def test_asset_inventory_status_after_sync():
    wb = load_workbook(BASE / "asset_inventory" / "asset_inventory_116.xlsx", read_only=True)
    ws = wb["资产盘点"]
    rows = list(ws.iter_rows(min_row=2, values_only=True))
    wb.close()
    assert len(rows) == 116

    status = Counter(str(r[15]) for r in rows)
    assert status == {"未开始": 90, "内部补丁": 23, "不适用": 3}
    # every group has an explicit disposition and a package/classification
    assert all(r[11] for r in rows)
