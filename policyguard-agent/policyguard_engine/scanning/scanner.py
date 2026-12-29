"""Run a local Semgrep CE binary with the project's reviewed local rules.

Only source parsing is performed. The uploaded project's code, package manager,
build scripts and tests are never executed, and no remote rules are requested.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import yaml

from policyguard_engine.type_aliases import JsonDict
from policyguard_engine.paths import engine_root
from policyguard_engine.core.upload_contract import _description_vuln_type
from policyguard_engine.scanning.category_analysis import find_category_findings
from policyguard_engine.scanning.helper_summary import build_rules, capture_match, connect_findings
from policyguard_engine.scanning.python_summary import find_summary_findings
from policyguard_engine.scanning.java_response import valid_html_response

EXTENSIONS = {".py": "python", ".java": "java", ".js": "javascript",
              ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
              ".php": "php", ".phtml": "php", ".c": "c", ".go": "go",
              ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
              ".hh": "cpp", ".h": "cpp", ".rs": "rust", ".cs": "csharp"}
EXCLUDED_PARTS = {".git", ".svn", "node_modules", "vendor", "build", "dist",
                  "__pycache__", ".venv", ".venv-macos", ".venv-scanner"}
TEST_DIR_NAMES = {"test", "tests", "__tests__", "spec", "specs", "testdata",
                  "test_data", "fixtures", "autotests"}
TEST_FILE_PATTERNS = (
    re.compile(r"^test_.*\.(?:py|js|jsx|ts|tsx|java|php|c|cc|cpp|rs|cs)$", re.I),
    re.compile(r"^.*_test\.(?:py|go|rb|js|jsx|ts|tsx|java|php|c|cc|cpp|rs|cs)$", re.I),
    re.compile(r"^.*\.(?:test|spec)\.(?:js|jsx|ts|tsx)$", re.I),
    re.compile(r"^.*(?:Test|Tests|IT|Spec)\.(?:java|kt|scala|cs|php)$"),
    re.compile(r"^conftest\.py$", re.I),
)
DEFAULT_SCAN_TIMEOUT_SECONDS = 60.0
DEFAULT_RULE_TIMEOUT_SECONDS = 3.0
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_MEMORY_MB = 512
DEFAULT_MAX_MATCH_PER_FILE = 1000
MAX_FILE_BYTES = DEFAULT_MAX_FILE_BYTES
SCAN_TIMEOUT_SECONDS = DEFAULT_SCAN_TIMEOUT_SECONDS
MAX_FINDINGS = 0
DESCRIPTION_LOCATION = re.compile(
    r"(?P<file>[^\s|,:：，]+\.(?:py|java|js|jsx|ts|tsx|php|phtml|cpp|cc|cxx|hpp|hh|h|c|go|rs|cs))\s*"
    r"(?:[:：|,#，]|\s)\s*(?:第\s*)?(?:line|行号)?\s*[:：]?\s*(?P<line>\d+)", re.IGNORECASE)



class ScannerError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _budget_number(overrides: JsonDict, key: str, envs: tuple[str, ...], default: float) -> float:
    raw: object = overrides.get(key)
    if raw is None:
        for name in envs:
            value = os.environ.get(name)
            if value not in (None, ""):
                raw = value
                break
    if raw in (None, ""):
        return default
    try:
        return float(str(raw))
    except (TypeError, ValueError):
        return default


def _budget_bool(overrides: JsonDict, key: str, envs: tuple[str, ...], default: bool) -> bool:
    raw: object = overrides.get(key)
    if raw is None:
        for name in envs:
            value = os.environ.get(name)
            if value not in (None, ""):
                raw = value
                break
    if raw in (None, ""):
        return default
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in {"1", "true", "yes", "on"}


def scan_budget(overrides: JsonDict | None = None) -> JsonDict:
    """Effective scan budget from overrides, environment variables and defaults."""
    values = overrides or {}
    timeout = max(0.1, _budget_number(values, "timeout_seconds",
                                      ("POLICY_GUARD_SCAN_TIMEOUT", "PG_AGENT_SCAN_TIMEOUT"),
                                      DEFAULT_SCAN_TIMEOUT_SECONDS))
    rule_timeout = max(0.1, _budget_number(values, "rule_timeout_seconds",
                                           ("POLICY_GUARD_SCAN_RULE_TIMEOUT", "PG_AGENT_SCAN_RULE_TIMEOUT"),
                                           DEFAULT_RULE_TIMEOUT_SECONDS))
    max_file = max(1, int(_budget_number(values, "max_file_bytes",
                                         ("POLICY_GUARD_SCAN_MAX_FILE_BYTES", "PG_AGENT_SCAN_MAX_FILE_BYTES"),
                                         float(DEFAULT_MAX_FILE_BYTES))))
    max_findings = max(0, int(_budget_number(values, "max_findings",
                                             ("POLICY_GUARD_MAX_FINDINGS", "PG_AGENT_SCAN_MAX_FINDINGS"), 0.0)))
    requested_jobs = max(0, int(_budget_number(values, "jobs",
                                               ("POLICY_GUARD_SCAN_JOBS", "PG_AGENT_SCAN_JOBS"), 0.0)))
    jobs = min(16, requested_jobs) if requested_jobs > 0 else min(4, os.cpu_count() or 1)
    memory = max(16, int(_budget_number(values, "memory_mb",
                                        ("POLICY_GUARD_SCAN_MEMORY_MB", "PG_AGENT_SCAN_MEMORY_MB"),
                                        float(DEFAULT_MAX_MEMORY_MB))))
    max_match = max(1, int(_budget_number(values, "max_match_per_file",
                                          ("POLICY_GUARD_SCAN_MAX_MATCH_PER_FILE", "PG_AGENT_SCAN_MAX_MATCH_PER_FILE"),
                                          float(DEFAULT_MAX_MATCH_PER_FILE))))
    include_tests = _budget_bool(values, "include_tests",
                                 ("POLICY_GUARD_SCAN_INCLUDE_TESTS", "PG_AGENT_SCAN_INCLUDE_TESTS"), False)
    return {
        "timeout_seconds": timeout,
        "rule_timeout_seconds": rule_timeout,
        "max_file_bytes": max_file,
        "max_findings": max_findings,
        "jobs": jobs,
        "memory_mb": memory,
        "max_match_per_file": max_match,
        "include_tests": include_tests,
    }


def _is_test_relative(relative: Path) -> bool:
    if any(part.lower() in TEST_DIR_NAMES for part in relative.parts[:-1]):
        return True
    return any(pattern.match(relative.name) for pattern in TEST_FILE_PATTERNS)


def _new_diagnostics(budget: JsonDict) -> JsonDict:
    return {"partial": False, "issue_counts": {}, "issues": [], "issues_truncated": False, "budget": budget}


def _add_issue(diagnostics: JsonDict, code: str, file: str | None = None, detail: str = "") -> None:
    counts = diagnostics["issue_counts"]
    counts[code] = int(counts.get(code, 0)) + 1
    issues = diagnostics["issues"]
    if len(issues) < 100:
        issues.append({"code": code, "file": file, "detail": detail[:300]})
    else:
        diagnostics["issues_truncated"] = True


def _semgrep_error_code(error_type: str) -> str:
    lowered = error_type.strip().lower()
    if "timeout" in lowered:
        return "semgrep_timeout"
    if "too many matches" in lowered:
        return "semgrep_too_many_matches"
    if "out of memory" in lowered:
        return "semgrep_out_of_memory"
    if "syntax" in lowered or "parse" in lowered or "lexical" in lowered:
        return "semgrep_parse_error"
    return "semgrep_error"


def discover_core() -> Path | None:
    """Resolve the native engine: env override, bundled assets, pip-installed semgrep, PATH."""
    root = engine_root()
    basename = "semgrep-core.exe" if sys.platform == "win32" else "semgrep-core"
    override = os.environ.get("POLICY_GUARD_SEMGREP_CORE") or os.environ.get("PG_AGENT_SEMGREP_CORE")
    candidates = [Path(override)] if override else []
    candidates.append(root / "assets" / "bin" / basename)
    candidates.append(Path(sys.prefix) / "Lib" / "site-packages" / "semgrep" / "bin" / basename)
    candidates.extend(sorted(Path(sys.prefix).glob(f"lib/python*/site-packages/semgrep/bin/{basename}")))
    on_path = shutil.which(basename)
    if on_path:
        candidates.append(Path(on_path))
    return next((p.resolve() for p in candidates if p.is_file()), None)


def _core_environment() -> dict[str, str]:
    env = os.environ.copy()
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy",
                 "all_proxy", "SEMGREP_APP_TOKEN"):
        env.pop(name, None)
    env.update({"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
                "OTEL_SDK_DISABLED": "true"})
    bundle = engine_root() / "assets" / "cacert.pem"
    if not bundle.is_file():
        try:
            import certifi
            bundle = Path(certifi.where())
        except ImportError:
            bundle = engine_root() / "assets" / "cacert.pem"
    if bundle.is_file():
        # Some Semgrep core builds initialize TLS trust even for entirely local
        # scanning. A bundled CA prevents platform trust-store initialization
        # failures; no URL, remote rule set or telemetry endpoint is supplied.
        env["SSL_CERT_FILE"] = str(bundle)
    return env


def _python_route(source: str, line: int, tree: ast.AST | None = None) -> JsonDict:
    if tree is None:
        try:
            tree = ast.parse(source)
        except (SyntaxError, ValueError):
            return {}
    functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and n.lineno <= line <= (n.end_lineno or n.lineno)]
    for function in sorted(functions, key=lambda n: (n.end_lineno or n.lineno) - n.lineno):
        for decorator in function.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            kind = decorator.func.attr.lower()
            if kind not in {"route", "api_route", "get", "post", "put", "patch", "delete", "head", "options"}:
                continue
            path = decorator.args[0] if decorator.args else next(
                (k.value for k in decorator.keywords if k.arg == "path"), None)
            if not isinstance(path, ast.Constant) or not isinstance(path.value, str) or not path.value.startswith("/"):
                continue
            method = kind.upper() if kind not in {"route", "api_route"} else "GET"
            methods = next((k.value for k in decorator.keywords if k.arg == "methods"), None)
            if isinstance(methods, (ast.List, ast.Tuple)):
                values = [n.value.upper() for n in methods.elts if isinstance(n, ast.Constant)
                          and isinstance(n.value, str)]
                if len(values) == 1:
                    method = values[0]
                elif values:
                    method = "*"
            return {"route": path.value, "method": method, "route_source": "source_annotation"}
    return {}


def _route_hint(source: str, language: str, line: int, tree: ast.AST | None = None,
                lines: list[str] | None = None) -> JsonDict:
    if language == "python":
        return _python_route(source, line, tree)
    # Conservative hints only: frontend routing, mount points, class-level
    # prefixes and deployment rewriting still require user verification.
    before = (lines if lines is not None else source.splitlines())[:line]
    if language in {"javascript", "typescript"}:
        for index in range(len(before) - 1, max(-1, len(before) - 100), -1):
            match = re.search(r"\b(?:app|router)\.(get|post|put|patch|delete|head|options)\s*\(\s*['\"](/[^'\"]*)['\"]", before[index])
            if match:
                section = "\n".join(before[index:])
                if section.count("{") > section.count("}"):
                    return {"route": match.group(2), "method": match.group(1).upper(),
                            "route_source": "source_annotation"}
    if language == "java":
        class_index = next((i for i in range(len(before) - 1, -1, -1)
                            if re.search(r"\bclass\s+\w+", before[i])), -1)
        prefix = ""
        if class_index >= 0:
            class_annotations = "\n".join(before[max(0, class_index - 8):class_index])
            prefix_match = re.search(r"@RequestMapping\s*\(\s*(?:(?:value|path)\s*=\s*)?['\"](/[^'\"]*)['\"]", class_annotations)
            if prefix_match:
                prefix = prefix_match.group(1).rstrip("/")
        for text in reversed(before[max(class_index + 1, len(before) - 12):]):
            if "}" in text:
                break
            match = re.search(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?['\"](/[^'\"]*)['\"]", text)
            if match:
                kind, path = match.groups()
                method = kind.upper() if kind != "Request" else "*"
                return {"route": prefix + path, "method": method, "route_source": "source_annotation"}
    return {}




def _description_source_file(value: str, sources: dict[str, str]) -> str | None:
    candidate = value.replace("\\", "/").removeprefix("./")
    if candidate.startswith("/") or ".." in candidate.split("/"):
        return None
    if candidate in sources:
        return candidate
    matches = [name for name in sources if name.endswith("/" + candidate)]
    if not matches and "/" not in candidate:
        matches = [name for name in sources if name.rsplit("/", 1)[-1] == candidate]
    return matches[0] if len(matches) == 1 else None


def _apply_description_hints(description: JsonDict | None, findings: list[JsonDict],
                             sources: dict[str, str], warnings: list[str],
                             max_findings: int = 0, diagnostics: JsonDict | None = None,
                             trees: dict[str, ast.Module] | None = None,
                             lines_cache: dict[str, list[str]] | None = None) -> JsonDict | None:
    if not description:
        return None

    def _lines(name: str) -> list[str]:
        if lines_cache is not None:
            cached = lines_cache.get(name)
            if cached is not None:
                return cached
        lines = sources[name].splitlines()
        if lines_cache is not None:
            lines_cache[name] = lines
        return lines

    hints: list[JsonDict] = []
    seen_hints: set[tuple[str, int, str]] = set()
    for raw_line in description.get("text", "").splitlines():
        if re.search(r"已修复|不存在|未发现|没有漏洞|不是漏洞", raw_line):
            continue
        location = DESCRIPTION_LOCATION.search(raw_line)
        kind = _description_vuln_type(raw_line)
        if not location or not kind:
            continue
        file = _description_source_file(location.group("file"), sources)
        line = int(location.group("line"))
        if not file or not 0 < line <= len(_lines(file)):
            continue
        key = (file, line, kind)
        if key not in seen_hints:
            seen_hints.add(key)
            hints.append({"file": file, "line": line, "vuln_type": kind})
    hint_keys: set[tuple[str, int, str]] = {(str(item["file"]), int(item["line"]), str(item["vuln_type"])) for item in hints}
    existing: set[tuple[str, int, str]] = set()
    matched = 0
    for finding in findings:
        locations: set[tuple[str, int, str]] = {(str(finding["file"]), int(finding["line"]), str(finding["vuln_type"]))}
        locations.update((str(location["file"]), int(location["line"]), str(finding["vuln_type"]))
                         for location in finding.get("related_locations", [])
                         if location.get("role") == "sql_sink")
        existing.update(locations)
        if locations & hint_keys:
            finding["description_hint"] = True
            source = finding["detection_source"]
            finding["detection_source"] = source if source.endswith("+description") else source + "+description"
            matched += 1
    added = 0
    for hint in hints:
        key = (str(hint["file"]), int(hint["line"]), str(hint["vuln_type"]))
        if key in existing:
            continue
        if max_findings and len(findings) >= max_findings:
            warnings.append("代码说明补充发现超过结果上限，部分线索未加入")
            if diagnostics is not None:
                _add_issue(diagnostics, "description_hints_truncated", None, f"max_findings={max_findings}")
            break
        source = sources[hint["file"]]
        language = EXTENSIONS[Path(hint["file"]).suffix.lower()]
        lines = _lines(hint["file"])
        new_finding: JsonDict = {
            "rule_id": f"description.hint.{hint['vuln_type']}", **hint, "language": language,
            "message": "代码说明文件提示此处可能存在漏洞；请结合源码数据流和业务语义人工核对。",
            "severity": "medium", "confidence": "low", "status": "candidate", "cwe": None,
            "description_hint": True, "detection_source": "description",
            "excerpt": lines[hint["line"] - 1][:300] if 0 < hint["line"] <= len(lines) else "",
        }
        new_finding.update(_route_hint(source, language, hint["line"],
                                       trees.get(hint["file"]) if trees is not None else None, lines))
        findings.append(new_finding)
        existing.add(key)
        added += 1
    warnings.append(f"代码说明识别出 {len(hints)} 条有效位置线索，补充 {added} 项候选发现")
    warnings.append("说明文件仅提供非穷举辅助线索，未限制其他静态规则检测；所有发现仍需人工确认")
    return {"recognized": len(hints), "matched": matched, "added": added}


def scan_directory(root: Path, description: JsonDict | None = None, rule_path: Path | None = None,
                   budget: JsonDict | None = None) -> JsonDict:
    effective_budget = scan_budget(budget)
    diagnostics = _new_diagnostics(effective_budget)
    timeout_seconds = float(effective_budget["timeout_seconds"])
    rule_timeout = float(effective_budget["rule_timeout_seconds"])
    max_file_bytes = int(effective_budget["max_file_bytes"])
    max_findings = int(effective_budget["max_findings"])
    jobs = int(effective_budget["jobs"])
    memory_mb = int(effective_budget["memory_mb"])
    max_match = int(effective_budget["max_match_per_file"])
    include_tests = bool(effective_budget.get("include_tests", False))
    root = Path(root).resolve()
    if not root.is_dir():
        raise ScannerError("invalid_scan_root", "待扫描目录不存在")
    rule_path = (rule_path or engine_root() / "assets" / "rules" / "scanning.yml").resolve()
    if not rule_path.is_file():
        raise ScannerError("rules_unavailable", "本地扫描规则未安装")
    core = discover_core()
    if core is None:
        raise ScannerError("engine_unavailable", "Semgrep 本地扫描引擎未安装或未随程序打包")
    try:
        raw_rules = rule_path.read_text(encoding="utf-8")
        try:
            loaded_rules: Any = json.loads(raw_rules)
        except ValueError:
            loaded_rules = yaml.safe_load(raw_rules)
        base_rules: list[JsonDict] = loaded_rules["rules"]
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        raise ScannerError("rules_unavailable", "本地扫描规则无法读取") from exc
    rules = base_rules + build_rules(base_rules)
    metadata = {r["id"]: r["metadata"] for r in rules}
    messages = {r["id"]: r["message"] for r in rules}
    engine_rule_path = rule_path
    temporary_rules = None
    if len(rules) > len(base_rules):
        temporary_rules = tempfile.TemporaryDirectory(prefix="policy-guard-scan-")
        engine_rule_path = Path(temporary_rules.name) / "rules.yml"
        engine_rule_path.write_text(json.dumps({"rules": rules}, ensure_ascii=False), encoding="utf-8")
    analysis_matches: list[JsonDict] = []
    warnings: list[str] = []
    grouped: dict[str, list[Path]] = {}
    sources: dict[str, str] = {}
    trees: dict[str, ast.Module] = {}
    skipped_tests = 0
    candidates: list[tuple[Path, Path]] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(name for name in dirnames
                             if name not in EXCLUDED_PARTS
                             and not (current_path / name).is_symlink())
        for filename in filenames:
            path = current_path / filename
            candidates.append((path.relative_to(root), path))
    for relative, path in sorted(candidates, key=lambda item: item[0]):
        if path.is_symlink() or not path.is_file():
            continue
        language = EXTENSIONS.get(path.suffix.lower())
        if not language:
            continue
        if any(part in EXCLUDED_PARTS for part in relative.parts):
            continue
        if not include_tests and _is_test_relative(relative):
            skipped_tests += 1
            continue
        name = relative.as_posix()
        size = path.stat().st_size
        if size > max_file_bytes:
            limit_mb = max_file_bytes / (1024 * 1024)
            warnings.append(f"{name}：超过 {limit_mb:g} MiB，未扫描")
            _add_issue(diagnostics, "skipped_large_file", name, f"size={size} > max_file_bytes={max_file_bytes}")
            continue
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (UnicodeError, OSError) as exc:
            warnings.append(f"{name}：无法按 UTF-8 读取，未扫描")
            _add_issue(diagnostics, "skipped_unreadable", name, f"{type(exc).__name__}: {exc}")
            continue
        sources[name] = text
        if language == "python":
            try:
                trees[name] = ast.parse(text)
            except (SyntaxError, ValueError) as exc:
                # Semgrep's recovery parser may still scan a broken Python
                # file without emitting a parser error. Surface that case.
                warnings.append(f"{name}：扫描不完整，Python 语法解析失败")
                _add_issue(diagnostics, "python_parse_error", name, str(exc)[:200])
        grouped.setdefault(language, []).append(relative)
    if not grouped:
        if skipped_tests:
            warnings.append(f"默认未扫描 {skipped_tests} 个测试文件（可用 include_tests / --include-tests 包含）")
        diagnostics["partial"] = bool(diagnostics["issue_counts"])
        return {"engine": "semgrep-ce", "version": None, "status": "no_supported_files",
                "findings": [], "warnings": warnings + ["没有可扫描的受支持源代码文件"],
                "files_scanned": 0, "languages": [], "diagnostics": diagnostics}
    if skipped_tests:
        warnings.append(f"默认未扫描 {skipped_tests} 个测试文件（可用 include_tests / --include-tests 包含）")
    findings: list[JsonDict] = []
    analysis_truncated = False
    seen: set[tuple[str, str, int]] = set()
    scanned: set[str] = set()
    version: str | None = None
    environment = _core_environment()
    deadline = time.monotonic() + timeout_seconds
    limit_reached = False
    file_languages = {path.as_posix(): language for language, paths in grouped.items() for path in paths}
    targets = ["Targets", [
        ["CodeTarget", {
            "path": {"fpath": relative, "ppath": "/" + relative},
            "analyzer": language,
            "products": ["sast"],
        }]
        for relative, language in sorted(file_languages.items())
    ]]
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ScannerError("scan_timeout", "扫描超时；请缩小代码包后重试")
    analysis_result: dict[str, Any] = {}
    lines_cache: dict[str, list[str]] = {}

    def _lines_of(name: str) -> list[str]:
        cached = lines_cache.get(name)
        if cached is None:
            cached = sources[name].splitlines()
            lines_cache[name] = cached
        return cached

    def _analyze() -> None:
        try:
            analysis_result["findings"] = (find_summary_findings(sources, deadline, trees),
                                           find_category_findings(sources, deadline, trees))
        except BaseException as exc:
            analysis_result["error"] = exc

    analysis_worker = threading.Thread(target=_analyze, name="policy-guard-analysis", daemon=True)
    analysis_worker.start()
    with tempfile.TemporaryDirectory(prefix="policy-guard-targets-") as targets_dir:
        targets_path = Path(targets_dir) / "targets.json"
        targets_path.write_text(json.dumps(targets, ensure_ascii=False), encoding="utf-8")
        args = [str(core), "-json_nodots", "-rules", str(engine_rule_path), "-targets", str(targets_path),
                "-j", str(jobs), "-timeout", str(rule_timeout), "-timeout_threshold", "3",
                "-max_memory", str(memory_mb), "-max_match_per_file", str(max_match)]
        try:
            result = subprocess.run(args, cwd=root, env=environment, text=True,
                                    encoding="utf-8", errors="replace", capture_output=True,
                                    timeout=remaining,
                                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired as exc:
            analysis_worker.join()
            raise ScannerError("scan_timeout", "扫描超时；请缩小代码包后重试") from exc
        except OSError as exc:
            analysis_worker.join()
            raise ScannerError("engine_start_failed", "无法启动本地扫描引擎") from exc
    try:
        payload = json.loads(result.stdout)
    except (ValueError, TypeError) as exc:
        analysis_worker.join()
        raise ScannerError("invalid_engine_output", "扫描引擎未返回有效 JSON 结果") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
        analysis_worker.join()
        raise ScannerError("invalid_engine_output", "扫描引擎结果结构无效")
    version = payload.get("version", version)
    errors = payload.get("errors", [])
    if any(e.get("error_type") == "Fatal error" for e in errors) or (result.returncode != 0 and not errors):
        analysis_worker.join()
        raise ScannerError("scan_failed", "扫描引擎执行失败，请检查本地规则或扫描环境")
    for error in errors[:20]:
        warnings.append("扫描不完整：" + str(error.get("error_type", "解析错误")))
    for error in errors:
        error_type = str(error.get("error_type", "解析错误"))
        location = error.get("location")
        raw_error_path = location.get("path") if isinstance(location, dict) else None
        error_file: str | None = None
        if isinstance(raw_error_path, str):
            try:
                error_file = Path(raw_error_path).relative_to(root).as_posix() if Path(raw_error_path).is_absolute() else Path(raw_error_path).as_posix().removeprefix("./")
            except ValueError:
                error_file = raw_error_path.removeprefix("./")
        rule_value = str(error.get("rule_id") or "")
        message = str(error.get("message", ""))[:160]
        detail = error_type + (f" [{rule_value}]" if rule_value else "") + (f": {message}" if message else "")
        _add_issue(diagnostics, _semgrep_error_code(error_type), error_file, detail)
    for path in payload.get("paths", {}).get("scanned", []):
        item = Path(path)
        if item.is_absolute():
            try:
                item = item.relative_to(root)
            except ValueError:
                continue
        scanned.add(item.as_posix().removeprefix("./"))
    for match in payload["results"]:
        rule_id = match.get("check_id") or match.get("rule_id")
        if isinstance(rule_id, dict):
            rule_id = rule_id.get("id")
        if rule_id not in metadata:
            continue
        raw_path = Path(match.get("path", ""))
        if raw_path.is_absolute():
            try:
                raw_path = raw_path.relative_to(root)
            except ValueError:
                continue
        file = raw_path.as_posix().removeprefix("./")
        if file not in sources:
            continue
        language = file_languages.get(file, "")
        line = int(match.get("start", {}).get("line", 1))
        meta = metadata[rule_id]
        if meta.get("analysis_role"):
            if len(analysis_matches) < 4000:
                captured = capture_match(meta, match, file, line, language)
                if captured:
                    analysis_matches.append(captured)
            else:
                analysis_truncated = True
            continue
        if meta.get('java_response_xss') and not valid_html_response(sources[file], match):
            continue
        key = ('java-response-xss' if meta.get('java_response_xss') else rule_id, file, line)
        if key in seen:
            continue
        seen.add(key)
        source = sources[file]
        lines = _lines_of(file)
        finding: JsonDict = {"rule_id": rule_id, "file": file, "line": line,
                   "language": language, "vuln_type": meta["vuln_type"],
                   "message": messages[rule_id], "severity": "high",
                   "confidence": meta["confidence"], "status": "candidate",
                   "detection_source": "semgrep", "cwe": meta.get("cwe"),
                   "excerpt": (lines[line - 1] if 0 < line <= len(lines) else "")[:300]}
        finding.update(_route_hint(source, language, line, trees.get(file), lines))
        findings.append(finding)
        if max_findings and len(findings) >= max_findings:
            limit_reached = True
            _add_issue(diagnostics, "findings_truncated", None, f"max_findings={max_findings}")
            break
    if limit_reached:
        warnings.append("发现数量超过上限，结果已截断")
    if analysis_truncated:
        warnings.append("辅助分析匹配数量超过上限，部分摘要未收集")
        _add_issue(diagnostics, "analysis_matches_truncated", None, "analysis_matches limit 4000")
    if temporary_rules:
        temporary_rules.cleanup()
    analysis_worker.join()
    analysis_error = analysis_result.get("error")
    if isinstance(analysis_error, TimeoutError):
        raise ScannerError("scan_timeout", "扫描超时；请缩小代码包后重试") from analysis_error
    if isinstance(analysis_error, BaseException):
        raise analysis_error
    summary_findings, category_findings = analysis_result["findings"]
    summary_findings = summary_findings + connect_findings(analysis_matches, sources) + category_findings
    by_location: dict[tuple[Any, ...], JsonDict] = {(item["vuln_type"], item["file"], item["line"]): item for item in findings}
    for finding in summary_findings:
        key = (finding["vuln_type"], finding["file"], finding["line"])
        call_file = finding.pop("summary_call_file")
        call_line = finding.pop("summary_call_line")
        finding.update(_route_hint(sources[call_file], finding["language"], call_line,
                                   trees.get(call_file), _lines_of(call_file)))
        existing = by_location.get(key)
        if existing:
            existing["summary_confirmed"] = True
            continue
        if max_findings and len(findings) >= max_findings:
            warnings.append("函数摘要补充发现超过结果上限，部分候选未加入")
            _add_issue(diagnostics, "findings_truncated", None, f"max_findings={max_findings} (summary)")
            break
        findings.append(finding)
        by_location[key] = finding
    description_assistance = _apply_description_hints(
        description, findings, sources, warnings, max_findings, diagnostics, trees, lines_cache)
    warnings.append("静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全")
    if any(f.get("route") for f in findings):
        warnings.append("路由为静态注解提示，需核对路由挂载前缀、反向代理与实际部署路径")
    diagnostics["partial"] = bool(diagnostics["issue_counts"])
    incomplete = bool(diagnostics["partial"])
    return {"engine": "semgrep-ce", "version": version,
            "status": "partial" if incomplete else "completed",
            "ruleset_sha256": hashlib.sha256(rule_path.read_bytes()).hexdigest(),
            "findings": sorted(findings, key=lambda f: (f["file"], f["line"], f["rule_id"])),
            "warnings": warnings, "files_scanned": len(scanned), "languages": sorted(grouped),
            "description_assistance": description_assistance, "diagnostics": diagnostics}
