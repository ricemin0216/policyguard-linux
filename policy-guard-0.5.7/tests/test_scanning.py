"""Scanner acceptance: actual native engine plus explicit failure handling."""

import json
import subprocess
import time
from pathlib import Path

import pytest

from app.scanning import ScannerError, discover_core, scan_directory
from app.scanning import scanner
from app.scanning.category_analysis import find_category_findings


requires_engine = pytest.mark.skipif(discover_core() is None, reason="Native Semgrep core is not installed")


@requires_engine
def test_multilanguage_untrusted_data_reaches_dangerous_sinks(tmp_path):
    examples = {
        "app.py": '''from flask import request
@app.get("/user")
def user():
    value = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id=" + value)
''',
        "App.java": '''class App {
    @GetMapping("/java-user")
    void user(HttpServletRequest request) {
        String value = request.getParameter("id");
        statement.executeQuery("SELECT * FROM users WHERE id=" + value);
    }
}
''',
        "app.js": '''app.get("/run", (req, res) => {
    const value = req.query.cmd;
    child_process.exec(value);
});
''',
        "app.ts": '''app.get("/fetch", (req: Request, res: Response) => {
    const url = req.query.url;
    fetch(url);
});
''',
        "index.php": '''<?php
$value = $_GET["id"];
mysqli_query($db, "SELECT * FROM users WHERE id=" . $value);
''',
    }
    for name, content in examples.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    result = scan_directory(tmp_path)
    assert result["status"] == "completed"
    assert result["files_scanned"] == 5
    by_file = {f["file"]: f for f in result["findings"]}
    assert set(by_file) == set(examples)
    assert by_file["app.py"]["vuln_type"] == "sql_injection"
    assert by_file["app.py"]["route"] == "/user"
    assert by_file["app.js"]["route"] == "/run"
    assert by_file["app.ts"]["language"] == "typescript"
    assert all(f["status"] == "candidate" for f in result["findings"])
    assert all(f["detection_source"] == "semgrep" for f in result["findings"])
    assert result["description_assistance"] is None


@requires_engine
def test_same_language_multifile_project_is_scanned_without_core_cli_failure(tmp_path):
    (tmp_path / "users.py").write_text('''from flask import request
@app.get("/users")
def users():
    cursor.execute("SELECT * FROM users WHERE id=" + request.args["id"])
''', encoding="utf-8")
    (tmp_path / "worker.py").write_text('''from flask import request
import subprocess
@app.post("/run")
def run():
    subprocess.check_output(request.form["cmd"], shell=True)
''', encoding="utf-8")
    result = scan_directory(tmp_path)
    assert result["status"] == "completed"
    assert result["files_scanned"] == 2
    assert {(finding["file"], finding["vuln_type"]) for finding in result["findings"]} == {
        ("users.py", "sql_injection"), ("worker.py", "rce")}


@requires_engine
def test_description_assists_native_scan_without_excluding_unlisted_vulnerabilities(tmp_path):
    (tmp_path / "app.py").write_text('''from flask import request
import subprocess
@app.get("/users")
def users():
    cursor.execute("SELECT * FROM users WHERE id=" + request.args["id"])
@app.post("/run")
def run():
    subprocess.check_output(request.form["cmd"], shell=True)
@app.get("/profile")
def profile():
    return "ok"
''', encoding="utf-8")
    description = {"text": "app.py:5 SQL注入\napp.py:11 跨站脚本"}
    result = scan_directory(tmp_path, description)

    assert result["status"] == "completed"
    assert result["description_assistance"] == {"recognized": 2, "matched": 1, "added": 1}
    by_type = {finding["vuln_type"]: finding for finding in result["findings"]}
    assert set(by_type) == {"sql_injection", "rce", "xss"}
    assert by_type["sql_injection"]["detection_source"] == "semgrep+description"
    assert by_type["rce"]["detection_source"] == "semgrep"
    assert by_type["xss"]["detection_source"] == "description"
    assert by_type["xss"]["confidence"] == "low"
    assert by_type["xss"]["route"] == "/profile"


@requires_engine
@pytest.mark.parametrize("sink", ["check_output", "check_call", "Popen", "run"])
def test_python_subprocess_shell_flow_and_safe_argument_array(tmp_path, sink):
    (tmp_path / "app.py").write_text(f'''import subprocess
from flask import request
@app.get("/run")
def run():
    return subprocess.{sink}(request.args["cmd"], shell=True)
@app.get("/safe")
def safe():
    return subprocess.{sink}(["echo", request.args["text"]], shell=False)
''', encoding="utf-8")
    result = scan_directory(tmp_path)
    rce = [f for f in result["findings"] if f["vuln_type"] == "rce"]
    assert len(rce) == 1
    assert rce[0]["route"] == "/run"


@requires_engine
def test_parameterized_queries_constants_and_target_code_are_not_executed(tmp_path):
    marker = tmp_path / "executed.txt"
    (tmp_path / "app.py").write_text(f'''from flask import request
open({str(marker)!r}, "w").write("executed")
def safe():
    value = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = ?", (value,))
    cursor.execute("SELECT * FROM users LIMIT 1")
''', encoding="utf-8")
    result = scan_directory(tmp_path)
    assert result["findings"] == []
    assert not marker.exists()


@requires_engine
def test_parse_errors_are_visible_and_do_not_mean_clean_scan(tmp_path):
    (tmp_path / "bad.py").write_text("def broken(:\n", encoding="utf-8")
    result = scan_directory(tmp_path)
    assert result["status"] == "partial"
    assert any("扫描不完整" in warning for warning in result["warnings"])


def test_description_hints_match_static_findings_and_add_candidates_without_limiting_scan():
    sources = {"app.py": "first\nsecond\nthird\nfourth\n"}
    findings = [
        {"file": "app.py", "line": 2, "vuln_type": "sql_injection", "detection_source": "semgrep"},
        {"file": "app.py", "line": 4, "vuln_type": "rce", "detection_source": "semgrep"},
    ]
    warnings = []
    result = scanner._apply_description_hints(
        {"text": "app.py:2 SQL注入\napp.py:3 命令执行\napp.py:2 SQL注入"},
        findings, sources, warnings)

    assert result == {"recognized": 2, "matched": 1, "added": 1}
    assert len(findings) == 3
    assert findings[0]["description_hint"] is True
    assert findings[0]["detection_source"] == "semgrep+description"
    supplementary = next(item for item in findings if item["line"] == 3)
    assert supplementary["rule_id"] == "description.hint.rce"
    assert supplementary["confidence"] == "low"
    assert supplementary["status"] == "candidate"
    assert supplementary["detection_source"] == "description"
    assert supplementary["excerpt"] == "third"
    unrelated = next(item for item in findings if item["line"] == 4)
    assert unrelated["detection_source"] == "semgrep"
    assert "description_hint" not in unrelated
    assert any("非穷举" in warning for warning in warnings)


def test_invalid_ambiguous_and_fixed_description_hints_are_ignored():
    sources = {"nested/app.py": "one\ntwo\n", "other/app.py": "one\ntwo\n"}
    findings = []
    warnings = []
    result = scanner._apply_description_hints({"text": "\n".join([
        "missing.py:1 SQL注入",
        "app.py:1 命令执行",
        "nested/app.py:99 SQL注入",
        "nested/app.py:1 命令执行 已修复",
        "nested/app.py:2 SQL注入 不是漏洞",
        "../nested/app.py:1 命令执行",
    ])}, findings, sources, warnings)

    assert result == {"recognized": 0, "matched": 0, "added": 0}
    assert findings == []


def test_buffer_overflow_description_hint_is_recognized_and_unmapped():
    from app.core.registry import VULN_STRATEGY_MAP

    sources = {"devname.c": "void f(char *in) {\n    char buf[32];\n    strcpy(buf, in);\n}\n"}
    findings = []
    warnings = []
    result = scanner._apply_description_hints({"text": "devname.c:3 缓冲区溢出"}, findings, sources, warnings)

    assert result == {"recognized": 1, "matched": 0, "added": 1}
    assert findings[0]["vuln_type"] == "buffer_overflow"
    assert findings[0]["rule_id"] == "description.hint.buffer_overflow"
    assert findings[0]["detection_source"] == "description"
    assert findings[0]["language"] == "c"
    assert "buffer_overflow" not in VULN_STRATEGY_MAP


def test_uninitialized_memory_description_hint_is_recognized_and_unmapped():
    from app.core.registry import VULN_STRATEGY_MAP

    sources = {"pin_check.c": "int verify(void) {\n    int ok;\n    return ok;\n}\n"}
    findings = []
    warnings = []
    result = scanner._apply_description_hints({"text": "pin_check.c:3 未初始化内存"}, findings, sources, warnings)

    assert result == {"recognized": 1, "matched": 0, "added": 1}
    assert findings[0]["vuln_type"] == "uninitialized_memory"
    assert findings[0]["rule_id"] == "description.hint.uninitialized_memory"
    assert findings[0]["detection_source"] == "description"
    assert findings[0]["language"] == "c"
    assert "uninitialized_memory" not in VULN_STRATEGY_MAP


@requires_engine
def test_cross_language_function_summaries_and_safe_call_controls(tmp_path):
    examples = {
        "app.py": '''from flask import request
def run_query(db, sql):
    db.execute(sql)
def handler(db):
    run_query(db, "SELECT " + request.args["id"])
''',
        "App.java": '''class App {
    void runQuery(java.sql.Connection db, String sql) throws Exception {
        db.createStatement().executeQuery(sql);
    }
    void handle(javax.servlet.http.HttpServletRequest request, java.sql.Connection db) throws Exception {
        runQuery(db, "SELECT " + request.getParameter("id"));
        runQuery(db, String.valueOf(Integer.parseInt(request.getParameter("safe"))));
    }
}
''',
        "app.js": '''function runQuery(db, sql) { return db.query(sql); }
exports.search = (req, db) => {
    runQuery(db, "SELECT " + req.query.id);
    runQuery(db, Number(req.query.safe));
};
''',
        "index.php": '''<?php
function run_query($db, $sql) { $db->query($sql); }
run_query($db, "SELECT " . $_GET["id"]);
run_query($db, intval($_GET["safe"]));
''',
    }
    for name, content in examples.items():
        (tmp_path / name).write_text(content, encoding="utf-8")
    result = scan_directory(tmp_path)
    findings = {(item["file"], item["vuln_type"]): item for item in result["findings"]}
    assert set(findings) == {("app.py", "sql_injection"), ("App.java", "sql_injection"),
                             ("app.js", "sql_injection"), ("index.php", "sql_injection")}
    assert findings[("app.py", "sql_injection")]["line"] == 3
    assert findings[("App.java", "sql_injection")]["line"] == 3
    assert findings[("app.js", "sql_injection")]["line"] == 1
    assert findings[("index.php", "sql_injection")]["line"] == 2
    assert all(item["detection_source"].endswith("summary") for item in findings.values())


@requires_engine
def test_python_crossfile_summary_reports_caller_with_sink_trace(tmp_path):
    (tmp_path / "app.py").write_text('''from flask import request
from helper import run_query
@app.get("/users")
def users():
    run_query(request.args["id"])
''', encoding="utf-8")
    (tmp_path / "helper.py").write_text('''def run_query(value):
    cursor.execute("SELECT * FROM users WHERE id=" + value)
''', encoding="utf-8")
    result = scan_directory(tmp_path)
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert (finding["file"], finding["line"], finding["route"]) == ("app.py", 5, "/users")
    assert finding["related_locations"] == [{"file": "helper.py", "line": 2, "role": "sql_sink"}]
    assert finding["detection_source"] == "python-ast-summary"
    assert any("app.py:5" in step for step in finding["summary_trace"])


@requires_engine
def test_rejecting_guards_do_not_sanitize_non_rejecting_branches(tmp_path):
    (tmp_path / "app.js").write_text('''exports.read = (req, res) => {
    const name = req.query.file;
    if (name !== "public.txt") res.send("other");
    fs.readFileSync("/srv/public/" + name, "utf8");
};
''', encoding="utf-8")
    (tmp_path / "switch.js").write_text('''exports.read = (req, res) => {
    const name = req.query.file;
    switch (name) {
        case "public.txt": return fs.readFileSync("/srv/public/" + name, "utf8");
        default: res.send("other");
    }
};
''', encoding="utf-8")
    (tmp_path / "index.php").write_text('''<?php
$id = $_GET["id"];
if (!is_numeric($id)) { error_log("invalid"); }
$db->query("SELECT * FROM users WHERE id=" . $id);
''', encoding="utf-8")
    result = scan_directory(tmp_path)
    assert {(item["file"], item["vuln_type"]) for item in result["findings"]} == {
        ("app.js", "path_traversal"), ("switch.js", "path_traversal"),
        ("index.php", "sql_injection")}


def test_bounded_category_semantics_match_frozen_development_labels():
    root = Path(__file__).resolve().parents[1] / "samples" / "scanning_cases"
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    prior_cases = {"python_refund_bounds_check", "java_gap_integer_overflow",
                   "java_gap_cross_tenant_update", "javascript_gap_session_fixation"}
    cases = [case for case in manifest["cases"]
             if (case.get("evaluation_split") == "security_category_expansion_2026_11_02"
                 and case["security_category"] not in {"injection_dynamic_execution", "filesystem_path_file"})
             or case["case_id"] in prior_cases]
    assert len(cases) == 30
    for case in cases:
        directory = root / case["case_id"]
        sources = {path.name: path.read_text(encoding="utf-8") for path in directory.iterdir()
                   if path.suffix in {".py", ".java", ".js", ".c"}}
        actual = {(item["vuln_type"], item["file"], item["line"])
                  for item in find_category_findings(sources, time.monotonic() + 5)}
        expected = {(item["vuln_type"], item["file"], item["line"]) for item in case["expected_findings"]}
        assert actual == expected, case["case_id"]


def test_missing_scanner_is_an_error(tmp_path, monkeypatch):
    monkeypatch.setattr(scanner, "discover_core", lambda: None)
    with pytest.raises(ScannerError) as error:
        scan_directory(tmp_path)
    assert error.value.code == "engine_unavailable"


def test_scanner_timeout_is_an_error(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr(scanner, "discover_core", lambda: Path("/fake/semgrep-core"))
    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])
    monkeypatch.setattr(scanner.subprocess, "run", timeout)
    with pytest.raises(ScannerError) as error:
        scan_directory(tmp_path)
    assert error.value.code == "scan_timeout"


def test_invalid_scanner_output_is_an_error(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr(scanner, "discover_core", lambda: Path("/fake/semgrep-core"))
    monkeypatch.setattr(scanner.subprocess, "run", lambda *args, **kwargs:
                        subprocess.CompletedProcess(args[0], 0, "not JSON", ""))
    with pytest.raises(ScannerError) as error:
        scan_directory(tmp_path)
    assert error.value.code == "invalid_engine_output"


@requires_engine
def test_mixed_language_project_uses_single_targets_invocation(tmp_path, monkeypatch):
    (tmp_path / "a.py").write_text(
        "from flask import request\n@app.get('/users')\ndef users():\n    cursor.execute('SELECT * FROM t WHERE id=' + request.args['id'])\n",
        encoding="utf-8")
    (tmp_path / "b.js").write_text(
        "app.get('/users', (req, res) => { db.query('SELECT * FROM t WHERE id=' + req.query.id); });\n",
        encoding="utf-8")
    (tmp_path / "c.php").write_text(
        "<?php\nmysqli_query($db, 'SELECT * FROM t WHERE id=' . $_GET['id']);\n",
        encoding="utf-8")
    (tmp_path / "d.go").write_text(
        "package main\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\nfunc f(db *sql.DB, r *http.Request) {\n\tq := \"SELECT \" + r.FormValue(\"id\")\n\tdb.Query(q)\n}\n",
        encoding="utf-8")
    calls = []
    real_run = scanner.subprocess.run

    def recording(args, *a, **kw):
        calls.append(args)
        return real_run(args, *a, **kw)

    monkeypatch.setattr(scanner.subprocess, "run", recording)
    result = scan_directory(tmp_path)
    assert result["status"] == "completed"
    assert len(calls) == 1
    assert "-targets" in calls[0] and "-lang" not in calls[0]
    assert {f["file"]: f["vuln_type"] for f in result["findings"]} == {
        "a.py": "sql_injection", "b.js": "sql_injection", "c.php": "sql_injection", "d.go": "sql_injection"}
    assert result["languages"] == ["go", "javascript", "php", "python"]


def test_scan_budget_env_and_overrides(monkeypatch):
    from app.scanning import scan_budget
    monkeypatch.setenv("POLICY_GUARD_SCAN_TIMEOUT", "12.5")
    monkeypatch.setenv("POLICY_GUARD_SCAN_RULE_TIMEOUT", "1.5")
    monkeypatch.setenv("POLICY_GUARD_SCAN_MAX_FILE_BYTES", "12345")
    monkeypatch.setenv("POLICY_GUARD_SCAN_JOBS", "2")
    monkeypatch.setenv("POLICY_GUARD_SCAN_MEMORY_MB", "256")
    monkeypatch.setenv("POLICY_GUARD_SCAN_MAX_MATCH_PER_FILE", "7")
    monkeypatch.setenv("POLICY_GUARD_MAX_FINDINGS", "9")
    budget = scan_budget()
    assert budget == {
        "timeout_seconds": 12.5, "rule_timeout_seconds": 1.5, "max_file_bytes": 12345,
        "max_findings": 9, "jobs": 2, "memory_mb": 256, "max_match_per_file": 7,
        "include_tests": False,
    }
    assert scan_budget({"include_tests": True})["include_tests"] is True
    monkeypatch.setenv("POLICY_GUARD_SCAN_INCLUDE_TESTS", "1")
    assert scan_budget()["include_tests"] is True
    monkeypatch.delenv("POLICY_GUARD_SCAN_INCLUDE_TESTS")
    override = scan_budget({"timeout_seconds": 3, "jobs": 99, "max_findings": 0})
    assert override["timeout_seconds"] == 3
    assert override["jobs"] == 16
    assert override["max_findings"] == 0
    clamped = scan_budget({"timeout_seconds": -5, "max_file_bytes": 0})
    assert clamped["timeout_seconds"] == 0.1
    assert clamped["max_file_bytes"] == 1


@requires_engine
def test_scan_diagnostics_report_skipped_files_and_budget(tmp_path):
    (tmp_path / "big.py").write_text("print('x')\n" * 50, encoding="utf-8")
    result = scan_directory(tmp_path, budget={"max_file_bytes": 10, "timeout_seconds": 5})
    assert result["status"] == "no_supported_files"
    diagnostics = result["diagnostics"]
    assert diagnostics["partial"] is True
    assert diagnostics["issue_counts"] == {"skipped_large_file": 1}
    assert diagnostics["issues"][0]["code"] == "skipped_large_file"
    assert diagnostics["issues"][0]["file"] == "big.py"
    assert diagnostics["budget"]["max_file_bytes"] == 10
    assert diagnostics["budget"]["timeout_seconds"] == 5


@requires_engine
def test_scan_diagnostics_report_truncated_findings(tmp_path):
    (tmp_path / "a.py").write_text(
        "from flask import request\n@app.get('/users')\ndef users():\n"
        "    cursor.execute('SELECT * FROM t WHERE id=' + request.args['id'])\n",
        encoding="utf-8",
    )
    (tmp_path / "b.go").write_text(
        "package main\nimport (\n\t\"database/sql\"\n\t\"net/http\"\n)\n\n"
        "func f(db *sql.DB, r *http.Request) {\n\tq := \"SELECT \" + r.FormValue(\"id\")\n\tdb.Query(q)\n}\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path, budget={"max_findings": 1})
    assert result["status"] == "partial"
    assert len(result["findings"]) == 1
    diagnostics = result["diagnostics"]
    assert diagnostics["partial"] is True
    assert diagnostics["issue_counts"]["findings_truncated"] >= 1
    assert diagnostics["budget"]["max_findings"] == 1
    assert any("发现数量超过上限" in warning for warning in result["warnings"])


def test_semgrep_error_code_classification():
    from app.scanning.scanner import _semgrep_error_code
    assert _semgrep_error_code("Timeout") == "semgrep_timeout"
    assert _semgrep_error_code("Too many matches") == "semgrep_too_many_matches"
    assert _semgrep_error_code("Out of memory") == "semgrep_out_of_memory"
    assert _semgrep_error_code("Syntax error") == "semgrep_parse_error"
    assert _semgrep_error_code("Lexical error") == "semgrep_parse_error"
    assert _semgrep_error_code("Something else") == "semgrep_error"


@requires_engine
def test_cpp_rust_csharp_rules_and_extensions(tmp_path):
    (tmp_path / "a.cpp").write_text(
        '#include <cstdlib>\n#include <cstdio>\n'
        'int main(int argc, char** argv) {\n'
        '  const char* x = getenv("CMD");\n'
        '  system(x);\n'
        '  fopen(argv[1], "r");\n'
        '  return 0;\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "a.h").write_text("int helper(void);\n", encoding="utf-8")
    (tmp_path / "b.rs").write_text(
        'use std::process::Command;\n'
        'fn main() {\n'
        '    let cmd = std::env::var("CMD").unwrap();\n'
        '    Command::new(cmd);\n'
        '    std::fs::File::open(std::env::var("P").unwrap());\n'
        '}\n',
        encoding="utf-8",
    )
    (tmp_path / "c.cs").write_text(
        'using System.Diagnostics;\n'
        'class Handler {\n'
        '  void Run(HttpRequest Request) {\n'
        '    var q = Request.Query["q"];\n'
        '    var s = Request.Query["s"];\n'
        '    Process.Start(q);\n'
        '    new SqlCommand(q, conn);\n'
        '    Response.Write(s);\n'
        '  }\n'
        '}\n',
        encoding="utf-8",
    )
    result = scan_directory(tmp_path)
    assert result["status"] == "completed"
    assert result["files_scanned"] == 4
    assert {"cpp", "rust", "csharp"} <= set(result["languages"])
    found = {(f["file"], f["vuln_type"]) for f in result["findings"]}
    assert ("a.cpp", "rce") in found and ("a.cpp", "path_traversal") in found
    assert ("b.rs", "rce") in found and ("b.rs", "path_traversal") in found
    assert {("c.cs", "rce"), ("c.cs", "sql_injection"), ("c.cs", "xss")} <= found


@requires_engine
def test_go_php_js_category_semantics_for_real_patterns(tmp_path):
    (tmp_path / "client.go").write_text(
        "package main\n"
        "// InsecureSkipVerify: true\n"
        "var cfg = tls.Config{InsecureSkipVerify: true}\n",
        encoding="utf-8",
    )
    (tmp_path / "handler.php").write_text(
        "<?php\n"
        '$data = unserialize($_GET["payload"]);\n'
        "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n"
        "function make_token() { return mt_rand(); }\n",
        encoding="utf-8",
    )
    (tmp_path / "agent.js").write_text(
        "const agent = new https.Agent({ rejectUnauthorized: false });\n",
        encoding="utf-8",
    )
    result = scan_directory(tmp_path)
    assert result["status"] == "completed"
    found = {(f["file"], f["vuln_type"], f["line"]) for f in result["findings"]}
    assert ("client.go", "insecure_tls", 3) in found
    assert ("handler.php", "deserialization", 2) in found
    assert ("handler.php", "insecure_tls", 3) in found
    assert ("handler.php", "weak_randomness", 4) in found
    assert ("agent.js", "insecure_tls", 1) in found


@requires_engine
def test_test_files_excluded_by_default_and_includable(tmp_path):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_app.py").write_text(
        "from flask import request\n@app.get('/x')\ndef x():\n"
        "    cursor.execute('SELECT * FROM t WHERE id=' + request.args['q'])\n",
        encoding="utf-8",
    )
    (tmp_path / "app.py").write_text("print('ok')\n", encoding="utf-8")
    default = scan_directory(tmp_path)
    assert default["status"] == "completed"
    assert default["files_scanned"] == 1
    assert default["findings"] == []
    assert any("测试文件" in warning for warning in default["warnings"])

    included = scan_directory(tmp_path, budget={"include_tests": True})
    assert included["files_scanned"] == 2
    assert any(
        f["file"] == "tests/test_app.py" and f["vuln_type"] == "sql_injection"
        for f in included["findings"]
    )
