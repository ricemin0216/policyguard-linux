import zipfile
from pathlib import Path

import pytest

from policyguard_agent.package import PackageError, inspect_package, safe_extract


def test_safe_extract_blocks_zip_slip(tmp_path):
    archive = tmp_path / "evil.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("../evil.txt", "boom")
    with pytest.raises(PackageError):
        safe_extract(archive, tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


def test_inspect_package_finds_report_and_manifest(tmp_path):
    root = tmp_path / "pkg"
    root.mkdir()
    (root / "防护报告.md").write_text("# 防护报告\n内容", encoding="utf-8")
    (root / "配置包清单.json").write_text('{"products": [{"name": "modsecurity"}]}', encoding="utf-8")
    (root / "modsecurity").mkdir()
    (root / "modsecurity" / "rules.conf").write_text("rule", encoding="utf-8")
    (root / "templates").mkdir()
    (root / "templates" / "modsecurity.template.txt").write_text("todo", encoding="utf-8")

    info = inspect_package(root)
    assert info["fileCount"] == 4
    assert info["products"] == ["modsecurity"]
    assert info["templateFiles"] == ["templates/modsecurity.template.txt"]
    assert info["deployableHint"] is False
    assert "防护报告" in info["reportExcerpt"]
    assert info["visualReportPath"] is None


def test_inspect_package_reports_visual_report(tmp_path):
    root = tmp_path / "pkg"
    root.mkdir()
    (root / "防护报告.md").write_text("# 防护报告\n内容", encoding="utf-8")
    visual = root / "防护报告.html"
    visual.write_text("<!doctype html><html></html>", encoding="utf-8")
    info = inspect_package(root)
    assert info["visualReportPath"] == str(visual)
    visual.unlink()
    assert inspect_package(root)["visualReportPath"] is None
