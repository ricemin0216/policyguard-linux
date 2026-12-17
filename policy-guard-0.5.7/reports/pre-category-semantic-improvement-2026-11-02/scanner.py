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
import time
from pathlib import Path

import yaml

from app.core.paths import project_root
from app.scanning.helper_summary import build_rules, capture_match, connect_findings
from app.scanning.python_summary import find_summary_findings

EXTENSIONS = {".py": "python", ".java": "java", ".js": "javascript",
              ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript",
              ".php": "php", ".phtml": "php"}
EXCLUDED_PARTS = {".git", ".svn", "node_modules", "vendor", "build", "dist",
                  "__pycache__", ".venv", ".venv-macos", ".venv-scanner"}
MAX_FILE_BYTES = 2 * 1024 * 1024
SCAN_TIMEOUT_SECONDS = 60
MAX_FINDINGS = 2000
DESCRIPTION_LOCATION = re.compile(
    r"(?P<file>[^\s|,:：，]+\.(?:py|java|js|jsx|ts|tsx|php|phtml))\s*"
    r"(?:[:：|,#，]|\s)\s*(?:第\s*)?(?:line|行号)?\s*[:：]?\s*(?P<line>\d+)", re.IGNORECASE)
DESCRIPTION_ALIASES = {
    "SQL注入": "sql_injection", "sql_injection": "sql_injection",
    "远程命令执行": "rce", "远程代码执行": "rce", "命令执行": "rce", "代码执行": "rce", "rce": "rce",
    "跨站脚本": "xss", "xss": "xss", "服务端请求伪造": "ssrf", "服务器端请求伪造": "ssrf", "ssrf": "ssrf",
    "路径遍历": "path_traversal", "目录遍历": "path_traversal", "path_traversal": "path_traversal",
    "任意文件上传": "file_upload", "文件上传": "file_upload", "file_upload": "file_upload",
    "跨站请求伪造": "csrf", "csrf": "csrf", "越权访问": "idor", "idor": "idor",
    "XML外部实体": "xxe", "xxe": "xxe", "服务端模板注入": "ssti", "模板注入": "ssti", "ssti": "ssti",
    "NoSQL注入": "nosql_injection", "nosql_injection": "nosql_injection",
    "LDAP注入": "ldap_injection", "ldap_injection": "ldap_injection",
    "XPath注入": "xpath_injection", "xpath_injection": "xpath_injection",
    "CRLF注入": "crlf_injection", "响应头拆分": "crlf_injection", "crlf_injection": "crlf_injection",
    "开放重定向": "open_redirect", "open_redirect": "open_redirect",
    "点击劫持": "clickjacking", "clickjacking": "clickjacking",
    "反序列化": "deserialization", "deserialization": "deserialization",
    "原型链污染": "prototype_pollution", "prototype_pollution": "prototype_pollution",
    "未授权访问": "unauthorized_access", "unauthorized_access": "unauthorized_access",
}


class ScannerError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def discover_core() -> Path | None:
    """Resolve the native engine independently of the application's Python env."""
    root = project_root()
    basename = "semgrep-core.exe" if sys.platform == "win32" else "semgrep-core"
    override = os.environ.get("POLICY_GUARD_SEMGREP_CORE")
    candidates = [Path(override)] if override else []
    candidates.extend([root / "scanner" / basename,
                       root / "build" / "scanner-runtime" / "semgrep" / "bin" / basename,
                       root / ".venv-scanner" / "Lib" / "site-packages" / "semgrep" / "bin" / basename])
    candidates.extend(sorted((root / ".venv-scanner" / "lib").glob(
        f"python*/site-packages/semgrep/bin/{basename}")))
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
    bundle = project_root() / "scanner" / "cacert.pem"
    if not bundle.is_file():
        try:
            import certifi
            bundle = Path(certifi.where())
        except ImportError:
            choices = sorted((project_root() / ".venv-scanner" / "lib").glob(
                "python*/site-packages/certifi/cacert.pem"))
            if choices:
                bundle = choices[0]
    if bundle.is_file():
        # Some Semgrep core builds initialize TLS trust even for entirely local
        # scanning. A bundled CA prevents platform trust-store initialization
        # failures; no URL, remote rule set or telemetry endpoint is supplied.
        env["SSL_CERT_FILE"] = str(bundle)
    return env


def _batches(paths: list[Path]) -> list[list[Path]]:
    # Semgrep CE core 1.182.1 accepts `-lang` with one positional target.
    # Passing multiple files produces no JSON and previously made ordinary
    # same-language projects fail. Keep each invocation unambiguous while the
    # caller retains a single wall-clock deadline across the entire upload.
    return [[path] for path in paths]


def _python_route(source: str, line: int) -> dict:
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


def _route_hint(source: str, language: str, line: int) -> dict:
    if language == "python":
        return _python_route(source, line)
    # Conservative hints only: frontend routing, mount points, class-level
    # prefixes and deployment rewriting still require user verification.
    before = source.splitlines()[:line]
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


def _description_vuln_type(text: str) -> str | None:
    compact = re.sub(r"[\s_\-]+", "", text.casefold())
    for alias, kind in sorted(DESCRIPTION_ALIASES.items(), key=lambda item: len(item[0]), reverse=True):
        normalized = re.sub(r"[\s_\-]+", "", alias.casefold())
        if normalized.isascii() and normalized.isalnum():
            if re.search(rf"(?<![a-z0-9]){re.escape(normalized)}(?![a-z0-9])", compact):
                return kind
        elif normalized in compact:
            return kind
    return None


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


def _apply_description_hints(description: dict | None, findings: list[dict],
                             sources: dict[str, str], warnings: list[str]) -> dict | None:
    if not description:
        return None
    hints = []
    seen_hints = set()
    for raw_line in description.get("text", "").splitlines():
        if re.search(r"已修复|不存在|未发现|没有漏洞|不是漏洞", raw_line):
            continue
        location = DESCRIPTION_LOCATION.search(raw_line)
        kind = _description_vuln_type(raw_line)
        if not location or not kind:
            continue
        file = _description_source_file(location.group("file"), sources)
        line = int(location.group("line"))
        if not file or not 0 < line <= len(sources[file].splitlines()):
            continue
        key = (file, line, kind)
        if key not in seen_hints:
            seen_hints.add(key)
            hints.append({"file": file, "line": line, "vuln_type": kind})
    hint_keys = {(item["file"], item["line"], item["vuln_type"]) for item in hints}
    existing = {(item["file"], item["line"], item["vuln_type"]) for item in findings}
    matched = 0
    for finding in findings:
        if (finding["file"], finding["line"], finding["vuln_type"]) in hint_keys:
            finding["description_hint"] = True
            source = finding["detection_source"]
            finding["detection_source"] = source if source.endswith("+description") else source + "+description"
            matched += 1
    added = 0
    for hint in hints:
        key = (hint["file"], hint["line"], hint["vuln_type"])
        if key in existing:
            continue
        if len(findings) >= MAX_FINDINGS:
            warnings.append("代码说明补充发现超过结果上限，部分线索未加入")
            break
        source = sources[hint["file"]]
        language = EXTENSIONS[Path(hint["file"]).suffix.lower()]
        finding = {
            "rule_id": f"description.hint.{hint['vuln_type']}", **hint, "language": language,
            "message": "代码说明文件提示此处可能存在漏洞；请结合源码数据流和业务语义人工核对。",
            "severity": "medium", "confidence": "low", "status": "candidate", "cwe": None,
            "description_hint": True, "detection_source": "description",
            "excerpt": source.splitlines()[hint["line"] - 1][:300],
        }
        finding.update(_route_hint(source, language, hint["line"]))
        findings.append(finding)
        existing.add(key)
        added += 1
    warnings.append(f"代码说明识别出 {len(hints)} 条有效位置线索，补充 {added} 项候选发现")
    warnings.append("说明文件仅提供非穷举辅助线索，未限制其他静态规则检测；所有发现仍需人工确认")
    return {"recognized": len(hints), "matched": matched, "added": added}


def scan_directory(root: Path, description: dict | None = None, rule_path: Path | None = None) -> dict:
    root = Path(root).resolve()
    if not root.is_dir():
        raise ScannerError("invalid_scan_root", "待扫描目录不存在")
    rule_path = (rule_path or project_root() / "rules" / "scanning.yml").resolve()
    if not rule_path.is_file():
        raise ScannerError("rules_unavailable", "本地扫描规则未安装")
    core = discover_core()
    if core is None:
        raise ScannerError("engine_unavailable", "Semgrep 本地扫描引擎未安装或未随程序打包")
    try:
        base_rules = yaml.safe_load(rule_path.read_text(encoding="utf-8"))["rules"]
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
        engine_rule_path.write_text(yaml.safe_dump({"rules": rules}, allow_unicode=True), encoding="utf-8")
    analysis_matches: list[dict] = []
    warnings: list[str] = []
    grouped: dict[str, list[Path]] = {}
    sources: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if any(part in EXCLUDED_PARTS for part in relative.parts) or path.is_symlink() or not path.is_file():
            continue
        language = EXTENSIONS.get(path.suffix.lower())
        if not language:
            continue
        if not path.resolve().is_relative_to(root):
            continue
        if path.stat().st_size > MAX_FILE_BYTES:
            warnings.append(f"{relative.as_posix()}：超过 2 MiB，未扫描")
            continue
        try:
            sources[relative.as_posix()] = path.read_text(encoding="utf-8-sig")
        except (UnicodeError, OSError):
            warnings.append(f"{relative.as_posix()}：无法按 UTF-8 读取，未扫描")
            continue
        if language == "python":
            try:
                ast.parse(sources[relative.as_posix()])
            except (SyntaxError, ValueError):
                # Semgrep's recovery parser may still scan a broken Python
                # file without emitting a parser error. Surface that case.
                warnings.append(f"{relative.as_posix()}：扫描不完整，Python 语法解析失败")
        grouped.setdefault(language, []).append(relative)
    if not grouped:
        return {"engine": "semgrep-ce", "version": None, "status": "no_supported_files",
                "findings": [], "warnings": warnings + ["没有可扫描的受支持源代码文件"],
                "files_scanned": 0, "languages": []}
    findings: list[dict] = []
    seen: set[tuple] = set()
    scanned: set[str] = set()
    version = None
    environment = _core_environment()
    deadline = time.monotonic() + SCAN_TIMEOUT_SECONDS
    limit_reached = False
    for language, paths in sorted(grouped.items()):
        if limit_reached:
            break
        for batch in _batches(paths):
            if limit_reached:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ScannerError("scan_timeout", "扫描超时；请缩小代码包后重试")
            args = [str(core), "-json_nodots", "-rules", str(engine_rule_path), "-lang", language,
                    "-j", "1", "-timeout", "3", "-timeout_threshold", "3", "-max_memory", "512",
                    "-max_match_per_file", "100"] + ["./" + p.as_posix() for p in batch]
            try:
                result = subprocess.run(args, cwd=root, env=environment, text=True,
                                        encoding="utf-8", errors="replace", capture_output=True,
                                        timeout=remaining,
                                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            except subprocess.TimeoutExpired as exc:
                raise ScannerError("scan_timeout", "扫描超时；请缩小代码包后重试") from exc
            except OSError as exc:
                raise ScannerError("engine_start_failed", "无法启动本地扫描引擎") from exc
            try:
                payload = json.loads(result.stdout)
            except (ValueError, TypeError) as exc:
                raise ScannerError("invalid_engine_output", "扫描引擎未返回有效 JSON 结果") from exc
            if not isinstance(payload, dict) or not isinstance(payload.get("results"), list):
                raise ScannerError("invalid_engine_output", "扫描引擎结果结构无效")
            version = payload.get("version", version)
            errors = payload.get("errors", [])
            if any(e.get("error_type") == "Fatal error" for e in errors) or (result.returncode != 0 and not errors):
                raise ScannerError("scan_failed", "扫描引擎执行失败，请检查本地规则或扫描环境")
            for error in errors[:20]:
                warnings.append("扫描不完整：" + str(error.get("error_type", "解析错误")))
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
                line = int(match.get("start", {}).get("line", 1))
                meta = metadata[rule_id]
                if meta.get("analysis_role"):
                    if len(analysis_matches) < 4000:
                        captured = capture_match(meta, match, file, line, language)
                        if captured:
                            analysis_matches.append(captured)
                    continue
                key = (rule_id, file, line)
                if key in seen:
                    continue
                seen.add(key)
                source = sources[file]
                finding = {"rule_id": rule_id, "file": file, "line": line,
                           "language": language, "vuln_type": meta["vuln_type"],
                           "message": messages[rule_id], "severity": "high",
                           "confidence": meta["confidence"], "status": "candidate",
                           "detection_source": "semgrep", "cwe": meta.get("cwe"),
                           "excerpt": (source.splitlines()[line - 1] if 0 < line <= len(source.splitlines()) else "")[:300]}
                finding.update(_route_hint(source, language, line))
                findings.append(finding)
                if len(findings) >= MAX_FINDINGS:
                    limit_reached = True
                    break
    if limit_reached:
        warnings.append("发现数量超过上限，结果已截断")
    if temporary_rules:
        temporary_rules.cleanup()
    try:
        summary_findings = find_summary_findings(sources, deadline) + connect_findings(analysis_matches, sources)
    except TimeoutError as exc:
        raise ScannerError("scan_timeout", "扫描超时；请缩小代码包后重试") from exc
    by_location = {(item["vuln_type"], item["file"], item["line"]): item for item in findings}
    for finding in summary_findings:
        key = (finding["vuln_type"], finding["file"], finding["line"])
        call_file = finding.pop("summary_call_file")
        call_line = finding.pop("summary_call_line")
        finding.update(_route_hint(sources[call_file], finding["language"], call_line))
        existing = by_location.get(key)
        if existing:
            existing["summary_confirmed"] = True
            continue
        if len(findings) >= MAX_FINDINGS:
            warnings.append("函数摘要补充发现超过结果上限，部分候选未加入")
            break
        findings.append(finding)
        by_location[key] = finding
    description_assistance = _apply_description_hints(description, findings, sources, warnings)
    warnings.append("静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全")
    if any(f.get("route") for f in findings):
        warnings.append("路由为静态注解提示，需核对路由挂载前缀、反向代理与实际部署路径")
    incomplete = any(not w.startswith(("静态扫描结果", "路由为静态注解提示", "代码说明", "说明文件")) for w in warnings)
    return {"engine": "semgrep-ce", "version": version,
            "status": "partial" if incomplete else "completed",
            "ruleset_sha256": hashlib.sha256(rule_path.read_bytes()).hexdigest(),
            "findings": sorted(findings, key=lambda f: (f["file"], f["line"], f["rule_id"])),
            "warnings": warnings, "files_scanned": len(scanned), "languages": sorted(grouped),
            "description_assistance": description_assistance}
