import io
import zipfile
import json
import pytest

from test_code_workflow import source_client, _archive, _upload
from test_code_workflow import _confirmed_vuln


def test_batch_upload_requires_description_and_valid_locations(source_client):
    client, _ = source_client
    files = [("files", ("first.py", b"print(1)")), ("files", ("second.py", b"print(2)"))]
    data = {"project_name": "batch", "target_base_url": "https://app.example.com"}
    assert client.post("/api/v1/code/scan", data=data, files=files).status_code == 422
    bad = files + [("description_file", ("notes.md", "missing.py:9 SQL注入".encode()))]
    response = client.post("/api/v1/code/scan", data=data, files=bad)
    assert response.status_code == 422 and "路径" in response.json()["detail"]
    good = files + [("description_file", ("notes.md", "first.py:1 SQL注入".encode()))]
    scan = client.post("/api/v1/code/scan", data=data, files=good)
    assert scan.status_code == 200, scan.text
    assert scan.json()["uploaded_source_files"] == 2


def test_zip_has_no_fixed_entry_count(tmp_path):
    from app.core.code_workflow import unpack_sources
    content = _archive([(f"f{i}.py", "print(1)") for i in range(2001)])
    assert unpack_sources(content, "many.zip", tmp_path) == 2001


def test_individual_reports_and_packages_match_revision(source_client):
    client, _ = source_client
    scan = _upload(client).json()
    patch = client.post("/api/v1/code/patches", json={
        "scan_id": scan["scan_id"], "selected_finding_ids": [scan["findings"][0]["finding_id"]],
    }).json()
    item = patch["policies"][0]
    report = client.get(item["report_url"])
    assert report.status_code == 200
    assert item["finding_id"] in report.text and "完整性" in report.text
    package = client.get(item["download_url"])
    with zipfile.ZipFile(io.BytesIO(package.content)) as archive:
        assert {"临时防护配置使用说明.txt", "防护报告.md", "防护策略.json"} <= set(archive.namelist())
        assert not {'README.txt','report.md'} & set(archive.namelist())
        assert archive.read("防护报告.md").decode() == report.text
        assert report.text.startswith('# 防护报告\n')
        assert '## 临时防护配置使用说明' in report.text
        instructions = archive.read('临时防护配置使用说明.txt').decode()
        assert instructions.startswith('临时防护配置使用说明\n') and '防护报告.md' in instructions
        assert 'report.md' not in instructions
    from urllib.parse import unquote
    assert unquote(report.headers['content-disposition'].split("''",1)[1]) == '防护报告.md'
    assert client.get(patch["report_url"]).status_code == 200
    batch_report = client.get(patch['report_url'])
    assert unquote(batch_report.headers['content-disposition'].split("''",1)[1]) == '防护报告.md'
    batch_zip = client.get(patch['download_url'])
    with zipfile.ZipFile(io.BytesIO(batch_zip.content)) as archive:
        assert {'防护报告.md','临时防护配置使用说明.txt'} <= set(archive.namelist())


@pytest.mark.parametrize("target", ["", "演示地址", "https://demo.example.test"])
def test_optional_target_produces_explicit_templates(source_client, target):
    client, observed = source_client
    observed["route"] = None
    scan_response = _upload(client, target=target)
    assert scan_response.status_code == 200, scan_response.text
    scan = scan_response.json()
    item = client.post("/api/v1/code/patches", json={
        "scan_id": scan["scan_id"], "selected_finding_ids": [scan["findings"][0]["finding_id"]],
    }).json()["policies"][0]
    assert item["generation_status"] == "template" and not item["deployable"]
    assert set(item["missing_fields"]) == {"target_base_url", "target_path"}
    with zipfile.ZipFile(io.BytesIO(client.get(item["download_url"]).content)) as archive:
        assert any(n.startswith("templates/") for n in archive.namelist())
        assert not any(n.endswith(".js") for n in archive.namelist())
        assert archive.read("waf/modsecurity.conf") == b""
    bound = client.post("/api/v1/code/patches", json={
        "scan_id": scan["scan_id"], "selected_finding_ids": [item["finding_id"]],
        "target_base_url": "https://production.internal",
        "route_overrides": {item["finding_id"]: {"path": "/actual", "method": "POST"}},
    })
    assert bound.status_code == 200, bound.text
    assert bound.json()["project_id"] == scan["project_id"]
    final = bound.json()["policies"][0]
    assert final["generation_status"] == "success" and final["deployable"]
    assert final["policy"]["target_host"] == "production.internal"


def test_json_can_infer_target_from_request_or_use_placeholder(source_client):
    client, _ = source_client
    vuln = _confirmed_vuln()
    del vuln["target"]
    response = client.post("/api/v1/code/scan", files={
        "file": ("record.json", json.dumps(vuln).encode()),
    })
    assert response.status_code == 200
    assert response.json()["target_base_url"] == "http://127.0.0.1:8083"
    vuln["poc"]["uri"] = "/preview"
    response = client.post("/api/v1/code/scan", files={
        "file": ("record.json", json.dumps(vuln).encode()),
    })
    assert response.status_code == 200
    assert response.json()["target_status"] == "placeholder"


def test_automatic_generation_returns_per_finding_results(source_client):
    client, _ = source_client
    response = client.post("/api/v1/code/scan", data={"project_name": "automatic"}, files={
        "file": ("app.py", b"print(1)"),
        "description_file": ("notes.md", "app.py:1 SQL注入".encode()),
    })
    assert response.status_code == 200, response.text
    patch = response.json()["generation"]
    assert patch["summary"] == {"success": 0, "template": 1, "failed": 0}
    assert client.get(patch["policies"][0]["download_url"]).status_code == 200


def test_failed_finding_keeps_report_and_successful_sibling(source_client, monkeypatch):
    from app.core import code_workflow as workflow
    client, _ = source_client
    scan = _upload(client).json()
    first = scan["findings"][0]
    bad = {**first, "finding_id": "b" * 20, "vuln_type": "unsupported-kind"}
    scan["findings"].append(bad)
    workflow._write_json(workflow.data_dir() / "scans" / (scan["scan_id"] + ".json"), scan)
    response = client.post("/api/v1/code/patches", json={
        "scan_id": scan["scan_id"], "selected_finding_ids": [first["finding_id"], bad["finding_id"]],
    })
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["summary"] == {"success": 1, "template": 0, "failed": 1}
    successful, failed = result["policies"]
    assert client.get(successful["download_url"]).status_code == 200
    assert failed["download_url"] is None
    assert failed["error"]["code"] == "UNSUPPORTED_VULNERABILITY"
    assert "UNSUPPORTED_VULNERABILITY" in client.get(failed["report_url"]).text
    assert client.get(failed["report_url"].removesuffix("report") + "download").status_code == 404
    with zipfile.ZipFile(io.BytesIO(client.get(result["download_url"]).content)) as archive:
        assert len(json.loads(archive.read("防护策略.json"))) == 1
    history = client.get(f"/api/v1/code/projects/{scan['project_id']}/revisions").json()
    assert any(r["status"] == "failed" and r["download_url"] is None for r in history["records"])


def test_export_failure_never_publishes_partial_zip(source_client, monkeypatch):
    from app.core import patch_reports
    client, _ = source_client
    scan = _upload(client).json()

    def broken_export(path, result):
        path.write_bytes(b"partial")
        raise OSError("simulated disk failure")

    monkeypatch.setattr(patch_reports, "write_archive", broken_export)
    patch = client.post("/api/v1/code/patches", json={
        "scan_id": scan["scan_id"], "selected_finding_ids": [scan["findings"][0]["finding_id"]],
    }).json()
    assert patch["summary"]["failed"] == 1 and patch["download_url"] is None
    item = patch["policies"][0]
    assert item["error"]["code"] == "EXPORT_FAILED"
    assert client.get(item["report_url"]).status_code == 200
    assert client.get(item["report_url"].removesuffix("report") + "download").status_code == 404


def test_renderer_failure_is_isolated_and_reported(source_client, monkeypatch):
    from app.core import finding_generation
    client, _ = source_client
    scan = _upload(client).json()
    monkeypatch.setattr(finding_generation, "render_policy", lambda *args: 1 / 0)
    patch = client.post("/api/v1/code/patches", json={
        "scan_id": scan["scan_id"], "selected_finding_ids": [scan["findings"][0]["finding_id"]],
    }).json()
    assert patch["summary"]["failed"] == 1 and patch["download_url"] is None
    assert patch["policies"][0]["error"]["code"] == "GENERATION_ERROR"


def test_multipart_accepts_more_than_one_thousand_files(source_client):
    client, _ = source_client
    files = []
    for index in range(1001):
        vuln = {**_confirmed_vuln(), "vuln_id": f"fixture-{index}"}
        files.append(("files", (f"record-{index}.json", json.dumps(vuln).encode())))
    response = client.post("/api/v1/code/scan", data={"auto_generate": "false"}, files=files)
    assert response.status_code == 200, response.text
    findings = response.json()["findings"]
    assert len(findings) == 1001 and len({f["finding_id"] for f in findings}) == 1001


def test_failed_commit_removes_all_new_download_files(source_client, monkeypatch):
    from app.core import code_workflow as workflow
    client, _ = source_client
    scan = _upload(client).json()
    previous = workflow._write_json

    def fail_revision(path, value):
        if path.parent.name == scan["project_id"]:
            raise OSError("simulated metadata commit failure")
        previous(path, value)

    monkeypatch.setattr(workflow, "_write_json", fail_revision)
    response = client.post("/api/v1/code/patches", json={
        "scan_id": scan["scan_id"], "selected_finding_ids": [scan["findings"][0]["finding_id"]],
    })
    assert response.status_code == 503
    folder = workflow.data_dir() / "projects" / scan["project_id"]
    assert not list(folder.iterdir())
