import json
import zipfile
from pathlib import Path

import pytest

from policyguard_agent.package import (
    PackageError,
    augment_package_zip,
    inspect_package,
    package_visual_report_data,
    safe_extract,
    summary_text,
    write_package_pdf,
)


def _engine_like_zip(path: Path) -> Path:
    manifest = {
        "project_id": "0123456789abcdef0123",
        "project_name": "演示项目",
        "revision": "r0001-abc12345",
        "created_at": "2026-12-28T08:00:00+00:00",
        "findings_count": 1,
        "combined_validation": {"integrity_passed": True, "conflict_free": True},
        "漏洞信息": [{"finding_id": "F-1"}],
        "验证说明": ["部署前需人工验证业务范围。"],
    }
    policies = [{
        "finding_id": "F-1",
        "finding": {
            "file": "app.py",
            "line": 13,
            "vuln_type": "sql_injection",
            "severity": "high",
            "message": "用户输入拼接 SQL",
            "rule_id": "sql_injection",
        },
        "generation_status": "success",
        "deployable": True,
        "policy": {
            "policy_id": "POL-1",
            "vuln_type": "sql_injection",
            "target_host": "demo.internal",
            "target_method": "GET",
            "target_path": "/search",
            "ttl_hours": 72,
            "rules": [{
                "rule_id": "R-1",
                "type": "block_uri",
                "action": "deny",
                "stage": "request",
                "priority": 10,
                "products": ["modsecurity", "apisix"],
                "conditions": [{"field": "path", "op": "equals", "value": "/search"}],
                "note": "隔离 /search",
            }],
        },
        "validation": {
            "policy_id": "POL-1",
            "integrity_passed": True,
            "conflict_free": True,
            "integrity_issues": [],
            "conflict_issues": [],
        },
        "rendered": {
            "modsecurity": 'SecRule REQUEST_URI "@streq /search" "id:1001,phase:1,deny,status:403"\n',
            "apisix": {"plugins": {"policy-guard": {"action": "deny"}}},
            "openrasp": {
                "plugin_filename": "policy-guard-f1.js",
                "plugin_source": "plugin.register('sql', function () {})",
                "notes": ["检测点：SQL 查询"],
            },
        },
        "product_results": {
            "modsecurity": {"status": "generated", "message": "已生成配置"},
            "apisix": {"status": "generated", "message": "已生成配置"},
            "openrasp": {"status": "generated", "message": "已生成配置"},
        },
        "漏洞类型": "SQL 注入",
        "漏洞严重等级": "高危",
    }]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("配置包清单.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        archive.writestr("防护策略.json", json.dumps(policies, ensure_ascii=False, indent=2))
        archive.writestr("waf/modsecurity.conf", "SecRule REQUEST_URI ...")
        archive.writestr("防护报告.md", "# 防护报告\n内容")
    return path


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
    assert info["visualReportPdfPath"] is None
    pdf = root / "防护报告.pdf"
    pdf.write_bytes(b"%PDF-1.4\n")
    assert inspect_package(root)["visualReportPdfPath"] == str(pdf)
    visual.unlink()
    assert inspect_package(root)["visualReportPath"] is None


def test_augment_package_zip_adds_native_pdf_once(tmp_path):
    archive = _engine_like_zip(tmp_path / "package.zip")
    assert augment_package_zip(archive) is True
    with zipfile.ZipFile(archive) as zf:
        names = zf.namelist()
        assert names.count("防护报告.pdf") == 1
        assert "waf/modsecurity.conf" in names and "防护报告.md" in names
        assert "配置包清单.json" in names and "防护策略.json" in names
        content = zf.read("防护报告.pdf")
    assert content.startswith(b"%PDF-")
    assert content.rstrip().endswith(b"%%EOF")
    assert len(content) > 8000
    assert augment_package_zip(archive) is False

    extracted = safe_extract(archive, tmp_path / "pkg")
    data = package_visual_report_data(extracted)
    assert data is not None
    assert data["project_name"] == "演示项目"
    assert data["warnings"] == ["部署前需人工验证业务范围。"]
    assert data["findings_count"] == 1
    assert "漏洞信息" not in data and "验证说明" not in data
    assert data["policies"][0]["finding_id"] == "F-1"

    info = inspect_package(extracted)
    assert info["visualReportPdfPath"] == str(extracted / "防护报告.pdf")
    text = summary_text(info)
    assert "PDF 报告" in text and "防护报告.pdf" in text


def test_write_package_pdf_and_skip_incompatible_packages(tmp_path):
    extracted = safe_extract(_engine_like_zip(tmp_path / "package.zip"), tmp_path / "pkg")
    target = write_package_pdf(extracted)
    assert target == extracted / "防护报告.pdf"
    assert target.read_bytes().startswith(b"%PDF-")

    (extracted / "防护策略.json").write_text(json.dumps({"defectId": "D1"}), encoding="utf-8")
    assert package_visual_report_data(extracted) is None
    assert write_package_pdf(extracted) is None

    stub_zip = tmp_path / "stub.zip"
    with zipfile.ZipFile(stub_zip, "w") as zf:
        zf.writestr("配置包清单.json", json.dumps({"packageVersion": "stub-1", "products": []}))
        zf.writestr("防护策略.json", json.dumps({"defectId": "D1"}))
    assert augment_package_zip(stub_zip) is False
    assert augment_package_zip(tmp_path / "missing.zip") is False
    broken = tmp_path / "broken.zip"
    broken.write_bytes(b"not a zip")
    assert augment_package_zip(broken) is False
