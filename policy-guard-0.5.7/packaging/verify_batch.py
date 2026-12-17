"""Verify the released upload workflow against an owned, isolated HTTP instance."""

import argparse
import io
import json
import secrets
import zipfile
import tomllib
from pathlib import Path

import httpx


def verify(base_url: str) -> dict:
    source = b'''from html import escape
from types import SimpleNamespace
request = SimpleNamespace(args={})
class Routes:
    def get(self, path):
        return lambda f: f
app = Routes()
def Markup(value):
    return escape(value)
@app.get("/preview")
def preview():
    return Markup(request.args.get("label", ""))
'''
    description = "preview.py:12 跨站脚本".encode()
    memory = io.BytesIO()
    with zipfile.ZipFile(memory, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("preview.py", source)
        archive.writestr("helper.py", "def constant():\n    return 1\n")
    vuln = {
        "vuln_id": "CVE-2026-23731", "vuln_type": "clickjacking", "cwe": "CWE-1021",
        "title": "CVE 元数据适配的配置生成样例", "severity": "medium",
        "target": {"scheme": "https", "host": "demo.example.test"},
        "poc": {"method": "GET", "uri": "/frame-demo"},
        "description": "来源 https://www.cve.org/CVERecord?id=CVE-2026-23731 ，演示路径为占位，仅验证输入与配置生成。",
    }
    results = []
    with httpx.Client(base_url=base_url, timeout=120, trust_env=False) as client:
        health = client.get("/healthz")
        health.raise_for_status()
        expected_version = tomllib.loads((Path(__file__).resolve().parent.parent / 'pyproject.toml').read_text(encoding='utf-8'))['project']['version']
        assert health.json()["version"] == expected_version
        setup = client.post("/api/v1/auth/setup", json={
            "username": "batch-verification", "password": secrets.token_urlsafe(24),
        })
        setup.raise_for_status()
        client.headers["X-CSRF-Token"] = setup.json()["user"]["csrf_token"]
        for kind, upload in [
            ("source", ("preview.py", source)), ("zip", ("project.zip", memory.getvalue())),
            ("cve_json", ("record.json", json.dumps(vuln).encode())),
        ]:
            files = {"files": upload}
            if kind != "cve_json":
                files["description_file"] = ("notes.md", description)
            response = client.post("/api/v1/code/scan", data={"project_name": "verify-" + kind}, files=files)
            response.raise_for_status()
            scan = response.json()
            assert len(scan["findings"]) == 1, scan
            result = scan["generation"]
            assert result["summary"] == {"success": 0, "template": 1, "failed": 0}, result
            item = result["policies"][0]
            report = client.get(item["report_url"])
            report.raise_for_status()
            package = client.get(item["download_url"])
            package.raise_for_status()
            with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
                assert archive.testzip() is None
                assert {"防护报告.md", "临时防护配置使用说明.txt"} <= set(archive.namelist())
                assert any(name.startswith("templates/") for name in archive.namelist())
                assert archive.read("防护报告.md").decode() == report.text
            bound = client.post("/api/v1/code/patches", json={
                "scan_id": scan["scan_id"], "selected_finding_ids": [item["finding_id"]],
                "target_base_url": "https://service.internal",
                "route_overrides": {item["finding_id"]: {"path": "/verified/" + kind, "method": "GET"}},
            })
            bound.raise_for_status()
            assert bound.json()["summary"] == {"success": 1, "template": 0, "failed": 0}, bound.text
            assert bound.json()["project_id"] == scan["project_id"]
            results.append({"input": kind, "upload": "passed", "automatic_template": "passed",
                            "markdown_and_zip": "passed", "rebind": "passed"})
        invalid = {**vuln, "vuln_type": "unsupported-demo"}
        response = client.post("/api/v1/code/scan", files={
            "files": ("unsupported.json", json.dumps(invalid).encode()),
        })
        response.raise_for_status()
        batch = response.json()["generation"]
        assert batch["summary"]["failed"] == 1 and batch["download_url"] is None
        failed = batch["policies"][0]
        assert failed["download_url"] is None
        assert client.get(failed["report_url"]).status_code == 200
        assert client.get(failed["report_url"].removesuffix("report") + "download").status_code == 404
        return {"version": client.get('/healthz').json()['version'], "cases": results, "unsupported_finding_report_only": "passed"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.url)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))
