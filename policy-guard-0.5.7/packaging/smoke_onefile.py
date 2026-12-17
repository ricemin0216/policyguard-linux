"""Exercise a built executable's upload-to-versioned-patch flow.

Run with the source environment (httpx is a dev dependency). Uploaded sample
code is parsed by the static scanner; the target application is never started.
"""

import argparse
import hashlib
import io
import json
import os
import platform
import socket
import subprocess
import tempfile
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import httpx
from make_zip import ROOT, VERSION, platform_tag

SAMPLE = b'''import os
from pathlib import Path
from flask import Flask, request
Path(os.environ["POLICY_GUARD_SMOKE_MARKER"]).write_text("uploaded source was executed")
app = Flask(__name__)
@app.get("/run")
def run():
    os.system(request.args["cmd"])
    return "ok"
'''


def run_smoke(executable: Path, timeout: float = 60) -> dict:
    executable = executable.resolve()
    with tempfile.TemporaryDirectory(prefix="policy-guard-onefile-smoke-") as directory:
        temporary = Path(directory)
        state = temporary / "persistent-state"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = os.environ.copy()
        env["POLICY_GUARD_DATA_DIR"] = str(state)
        marker = temporary / "source-executed.marker"
        env["POLICY_GUARD_SMOKE_MARKER"] = str(marker)
        log_path = temporary / "program.log"
        with log_path.open("wb") as log:
            process = subprocess.Popen([str(executable), "--no-browser", "--port", str(port)],
                                       cwd=temporary, env=env, stdout=log, stderr=log)
            try:
                with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=timeout,
                                  trust_env=False) as client:
                    deadline = time.monotonic() + timeout
                    while True:
                        if process.poll() is not None:
                            raise RuntimeError(f"程序提前退出: {log_path.read_text(errors='replace')[-8000:]}")
                        try:
                            health = client.get("/healthz")
                            if health.status_code == 200:
                                break
                        except httpx.TransportError:
                            pass
                        if time.monotonic() >= deadline:
                            raise TimeoutError("等待单文件程序启动超时")
                        time.sleep(0.25)
                    setup = client.post("/api/v1/auth/setup", json={
                        "username": "admin", "password": "Onefile-Smoke-Password-2026",
                    })
                    setup.raise_for_status()
                    client.headers["X-CSRF-Token"] = setup.json()["user"]["csrf_token"]
                    ui = client.get("/")
                    ui.raise_for_status()
                    version = health.json().get("version")
                    source_zip = io.BytesIO()
                    with zipfile.ZipFile(source_zip, "w") as archive:
                        archive.writestr("app.py", SAMPLE)
                        archive.writestr("helper.py", "def constant():\n    return 42\n")
                    scan_response = client.post("/api/v1/code/scan",
                        files={"file": ("project.zip", source_zip.getvalue(), "application/zip"), "description_file": ("notes.md", "app.py:8 命令执行".encode(), "text/markdown")},
                        data={"auto_generate": "false", "project_name": "onefile-smoke", "target_base_url": "https://service.internal"})
                    scan_response.raise_for_status()
                    scan = scan_response.json()
                    assert scan["files_scanned"] == 2, "同语言两个源文件未完整扫描"
                    assert not marker.exists(), "上传源码被执行"
                    finding = next(f for f in scan["findings"] if f["vuln_type"] == "rce")
                    request = {"scan_id": scan["scan_id"],
                               "selected_finding_ids": [finding["finding_id"]],
                               "route_overrides": {finding["finding_id"]: {"path": "/run", "method": "GET"}}}
                    first_response = client.post("/api/v1/code/patches", json=request)
                    first_response.raise_for_status()
                    first = first_response.json()
                    request["existing_revision"] = first["revision"]
                    second_response = client.post("/api/v1/code/patches", json=request)
                    second_response.raise_for_status()
                    second = second_response.json()
                    assert second["replaces_revision"] == first["revision"]
                    download = client.get(second["download_url"])
                    download.raise_for_status()
                    assert download.content.startswith(b"PK")
                    history_response = client.get(f"/api/v1/code/projects/{scan['project_id']}/revisions")
                    history_response.raise_for_status()
                    history = history_response.json()["revisions"]
                    assert len(history) == 2
                    assert (state / "scans" / f"{scan['scan_id']}.json").is_file()
                    evaluation_response = client.post("/api/v1/evaluate")
                    evaluation_response.raise_for_status()
                    evaluation = evaluation_response.json()
                    expected_vulns = len(list((ROOT / "samples" / "vulns").glob("*.json")))
                    expected_policies = len(list((ROOT / "samples" / "policy_cases").glob("*.json")))
                    assert evaluation["generation"]["total"] == expected_vulns
                    assert evaluation["checks"]["total"] == expected_policies
                    assert evaluation["generation_rate"] >= 0.9 and evaluation["check_accuracy"] >= 0.9
                    return {
                        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
                        "platform": platform.platform(), "version": version,
                        "executable": str(executable),
                        "sha256": hashlib.sha256(executable.read_bytes()).hexdigest(),
                        "health_status": health.status_code, "setup_status": setup.status_code, "ui_status": ui.status_code,
                        "scan_status": scan_response.status_code, "findings": len(scan["findings"]),
                        "same_language_files_scanned": scan["files_scanned"],
                        "rce_finding_status": finding["status"],
                        "first_revision": first["revision"], "updated_revision": second["revision"],
                        "history_count": len(history), "download_status": download.status_code,
                        "download_bytes": len(download.content), "state_outside_bundle": True,
                        "uploaded_source_executed": False,
                        "packaged_evaluation": {
                            "status": evaluation_response.status_code,
                            "generation_success": evaluation["generation"]["success"],
                            "generation_total": evaluation["generation"]["total"],
                            "check_correct": evaluation["checks"]["correct"],
                            "check_total": evaluation["checks"]["total"],
                            "exact_integrity_cases": evaluation["checks"]["exact_integrity_cases"],
                        },
                    }
            finally:
                if os.name == "nt":
                    # PyInstaller onefile has a bootloader parent and app child;
                    # terminate the owned tree so Windows CI leaves no service.
                    subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                else:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    tag = platform_tag()
    suffix = ".exe" if tag.startswith("win") else ""
    parser.add_argument("executable", type=Path, nargs="?",
                        default=ROOT / "dist" / f"policy-guard-{VERSION}-{tag}{suffix}")
    parser.add_argument("--output", type=Path, default=Path("reports/onefile-smoke.json"))
    parser.add_argument("--timeout", type=float, default=60)
    args = parser.parse_args()
    result = run_smoke(args.executable, args.timeout)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
