import json

from policyguard_agent import doctor
from policyguard_agent.cli import main
from policyguard_agent.config import AgentConfig


def _checks(report):
    return {item["name"]: item for item in report["checks"]}


def test_doctor_local_without_core_warns(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "discover_core", lambda: None)
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "runs")
    report = doctor.run_checks(config, check_service=False)
    checks = _checks(report)
    assert report["ok"] is True
    assert report["engine"] == "local"
    assert report["engineVersion"] == "0.5.7"
    assert checks["python"]["status"] == "ok"
    assert checks["rules"]["status"] == "ok"
    assert checks["semgrep-core"]["status"] == "warn"
    assert checks["semgrep-core"]["hint"]
    assert checks["engine-data"]["status"] == "ok"
    assert "首次运行时创建" in checks["engine-data"]["detail"]
    assert checks["output-dir"]["status"] == "ok"
    assert checks["service"]["status"] == "skipped"
    assert report["summary"] == {"ok": 4, "warn": 1, "fail": 0, "skipped": 1}
    assert "toolPolicy" in report and "servePolicy" in report


def test_doctor_reports_found_core(tmp_path, monkeypatch):
    core = tmp_path / "semgrep-core"
    core.write_text("stub", encoding="utf-8")
    monkeypatch.setattr(doctor, "discover_core", lambda: core)
    config = AgentConfig(engine="local", engine_data_dir=tmp_path / "engine", output_dir=tmp_path / "runs")
    report = doctor.run_checks(config, check_service=True)
    checks = _checks(report)
    assert checks["semgrep-core"]["status"] == "ok"
    assert str(core) in checks["semgrep-core"]["detail"]
    assert checks["service"]["status"] == "ok"
    assert "进程内引擎" in checks["service"]["detail"]


def test_doctor_fails_when_paths_are_files(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "discover_core", lambda: None)
    engine_file = tmp_path / "engine-file"
    engine_file.write_text("x", encoding="utf-8")
    output_file = tmp_path / "runs-file"
    output_file.write_text("x", encoding="utf-8")
    config = AgentConfig(engine="local", engine_data_dir=engine_file, output_dir=output_file)
    report = doctor.run_checks(config, check_service=False)
    checks = _checks(report)
    assert report["ok"] is False
    assert checks["engine-data"]["status"] == "fail"
    assert checks["output-dir"]["status"] == "fail"
    assert "不是目录" in checks["engine-data"]["detail"]
    assert report["summary"]["fail"] == 2


def test_doctor_sqlite_unreadable(tmp_path, monkeypatch):
    monkeypatch.setattr(doctor, "discover_core", lambda: None)
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "integration.sqlite3").write_bytes(b"not a sqlite database at all" * 10)
    config = AgentConfig(engine="local", engine_data_dir=engine_dir, output_dir=tmp_path / "runs")
    report = doctor.run_checks(config, check_service=False)
    checks = _checks(report)
    assert report["ok"] is False
    assert checks["engine-data"]["status"] == "fail"
    assert "integration.sqlite3 不可读" in checks["engine-data"]["detail"]


def test_doctor_remote_service_ok_with_stub(config):
    report = doctor.run_checks(config, check_service=True)
    checks = _checks(report)
    assert checks["service"]["status"] == "ok"
    assert "alive=true" in checks["service"]["detail"]
    assert checks["engine-data"]["status"] == "skipped"
    assert report["engine"] == "remote"
    assert report["ok"] is True


def test_doctor_remote_service_failure_fails(tmp_path, monkeypatch):
    class BrokenClient:
        def health(self):
            raise OSError("connection refused")

        def close(self):
            pass

    monkeypatch.setattr(doctor, "build_client", lambda cfg: BrokenClient())
    config = AgentConfig(base_url="http://127.0.0.1:27080", engine="remote", output_dir=tmp_path / "runs")
    report = doctor.run_checks(config)
    checks = _checks(report)
    assert report["ok"] is False
    assert checks["service"]["status"] == "fail"
    assert "connection refused" in checks["service"]["detail"]
    assert checks["service"]["hint"]


def test_doctor_cli_json(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(doctor, "discover_core", lambda: None)
    code = main([
        "doctor", "--engine", "local",
        "--engine-data", str(tmp_path / "engine"),
        "--out", str(tmp_path / "runs"),
        "--no-service", "--json",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert code == 0
    assert payload["ok"] is True
    assert payload["summary"] == {"ok": 4, "warn": 1, "fail": 0, "skipped": 1}
    assert any(item["name"] == "engine-data" for item in payload["checks"])


def test_doctor_cli_text(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(doctor, "discover_core", lambda: None)
    code = main([
        "doctor", "--engine", "local",
        "--engine-data", str(tmp_path / "engine"),
        "--out", str(tmp_path / "runs"),
        "--no-service",
    ])
    out = capsys.readouterr().out
    assert code == 0
    assert "PolicyGuard Agent 自检" in out
    assert "[OK] python" in out
    assert "[WARN] semgrep-core" in out
    assert "[SKIP] service" in out
    assert "结论：通过" in out


def test_doctor_cli_exit_nonzero_on_failure(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(doctor, "discover_core", lambda: None)
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    code = main([
        "doctor", "--engine", "local",
        "--engine-data", str(blocker),
        "--out", str(tmp_path / "runs"),
        "--no-service",
    ])
    assert code == 1
    assert "结论：未通过" in capsys.readouterr().out
