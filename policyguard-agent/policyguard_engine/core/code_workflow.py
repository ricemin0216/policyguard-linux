"""Local code-upload workflow and versioned draft virtual patches.

Uploaded source is only read by the static scanner and removed after scanning.
Static findings remain candidates; route isolation is not a verified exploit fix.
"""

import hashlib
import io
import json
import os
import re
import stat
import sys
import threading
import uuid
import zipfile
import zlib
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import urlparse, urlunparse
from xml.etree import ElementTree

from pydantic import ValidationError

from policyguard_engine.type_aliases import JsonDict
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.models.policy import Condition, Policy, PolicyRule
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.core.http_scope import authority, host_pattern, scoped_conditions

MAX_UPLOAD = int(os.environ.get("POLICY_GUARD_MAX_UPLOAD_BYTES", 512 * 1024 * 1024))
MAX_UNPACKED = int(os.environ.get("POLICY_GUARD_MAX_UNPACKED_BYTES", 2048 * 1024 * 1024))
MAX_ARCHIVE_MEMBERS = int(os.environ.get("POLICY_GUARD_MAX_ARCHIVE_MEMBERS", 20000))


def _upload_limit_label(size: int) -> str:
    if size > 0 and size % (1024 * 1024) == 0:
        return f"{size // (1024 * 1024)} MiB"
    return f"{size} 字节"
MAX_FILE = 2 * 1024 * 1024
MAX_DESCRIPTION = 2 * 1024 * 1024
MAX_DESCRIPTION_CHARS = 200_000
DESCRIPTION_EXTENSIONS = {".txt", ".md", ".docx"}
SOURCE_EXTENSIONS = {".py", ".java", ".js", ".jsx", ".ts", ".tsx", ".php", ".phtml", ".c", ".go",
                     ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".h", ".rs", ".cs"}
IGNORED = {"node_modules", "vendor", ".git", ".venv", "venv", "build", "dist", "__pycache__"}
_REVISION_LOCK = threading.Lock()


def _write_json(path: Path, value: JsonDict) -> None:
    temporary = path.with_suffix(f".{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


_DATA_DIR_OVERRIDE: Path | None = None


def set_data_dir(path: str | Path | None) -> None:
    """Pin the workflow data dir in-process (used by the local API); None restores env defaults."""
    global _DATA_DIR_OVERRIDE
    _DATA_DIR_OVERRIDE = Path(path).expanduser() if path is not None else None


def data_dir() -> Path:
    if _DATA_DIR_OVERRIDE is not None:
        result = _DATA_DIR_OVERRIDE
    else:
        override = os.environ.get("PG_AGENT_ENGINE_DATA") or os.environ.get("POLICY_GUARD_DATA_DIR")
        if override:
            result = Path(override).expanduser()
        elif sys.platform == "win32":
            result = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "PolicyGuard"
        elif sys.platform == "darwin":
            result = Path.home() / "Library" / "Application Support" / "PolicyGuard"
        else:
            result = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "policy-guard"
    result.mkdir(parents=True, exist_ok=True)
    return result


def normalize_target(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("目标地址须为完整的 http:// 或 https:// 服务地址")
    if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"", "/"}:
        raise ValueError("目标地址只填写协议、主机和端口；接口路径在发现列表中配置")
    try:
        port = parsed.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("端口超出范围")
    except ValueError as exc:
        raise ValueError("目标端口无效") from exc
    return value.strip().rstrip("/")


def _docx_description_text(content: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            entries = archive.infolist()
            if len(entries) > 500 or sum(item.file_size for item in entries) > 10 * 1024 * 1024:
                raise ValueError("DOCX 说明文件解压内容超过 10 MiB 或包含过多条目")
            info = archive.getinfo("word/document.xml")
            if info.file_size > 10 * 1024 * 1024 or info.flag_bits & 1:
                raise ValueError("DOCX 正文过大或已加密")
            xml = archive.read(info)
    except (zipfile.BadZipFile, KeyError, RuntimeError, NotImplementedError, OSError) as exc:
        raise ValueError("文件不是有效的 DOCX 文档") from exc
    if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
        raise ValueError("DOCX 文档包含不支持的声明")
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ValueError("DOCX 正文无法解析") from exc
    namespace = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    parts = []
    for node in root.iter():
        if node.tag == f"{namespace}p":
            parts.append("\n")
        elif node.tag == f"{namespace}t":
            parts.append(node.text or "")
        elif node.tag == f"{namespace}tab":
            parts.append("\t")
        elif node.tag == f"{namespace}br":
            parts.append("\n")
    return "".join(parts)


def parse_description(content: bytes, filename: str) -> JsonDict:
    name = Path(filename.replace("\\", "/")).name
    suffix = Path(name).suffix.lower()
    if suffix not in DESCRIPTION_EXTENSIONS or len(name) > 255:
        raise ValueError("代码说明文件仅支持 TXT、DOCX 或 MD 格式")
    if not content or len(content) > MAX_DESCRIPTION:
        raise ValueError("代码说明文件为空或超过 2 MiB")
    if suffix == ".docx":
        text = _docx_description_text(content)
    else:
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValueError("TXT 和 MD 说明文件须使用 UTF-8 编码") from exc
    text = "\n".join(line.strip() for line in text.splitlines() if line.strip()).strip()
    if not text:
        raise ValueError("代码说明文件未包含可读取文本")
    if len(text) > MAX_DESCRIPTION_CHARS:
        raise ValueError("代码说明文字超过 200000 字符")
    return {"filename": name, "format": suffix.removeprefix("."), "size_bytes": len(content),
            "character_count": len(text), "text": text}


def parse_vulnerability_json(content: bytes, filename: str) -> VulnRecord:
    name = Path(filename.replace("\\", "/")).name
    if Path(name).suffix.lower() != ".json" or len(name) > 255:
        raise ValueError("漏洞输入仅支持 JSON 文件")
    if not content or len(content) > MAX_FILE:
        raise ValueError("漏洞 JSON 为空或超过 2 MiB")
    try:
        raw = json.loads(content.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("漏洞 JSON 须为 UTF-8 编码的有效 JSON 对象") from exc
    if isinstance(raw, dict) and "vuln" in raw:
        raw = raw["vuln"]
    if not isinstance(raw, dict):
        raise ValueError("漏洞 JSON 须包含漏洞对象")
    raw = dict(raw)
    from policyguard_engine.core.target_binding import resolve_target
    poc = dict(raw.get("poc") or {})
    target = dict(raw.get("target") or {})
    inferred = urlparse(poc.get("uri") or "")
    origin, _ = resolve_target((str(target.get("scheme", "https")) + "://" + authority(str(target["host"]), target.get('port')))
                              if target.get("host") else
                              (urlunparse((inferred.scheme, inferred.netloc, "", "", "", "")) if inferred.netloc else ""))
    parsed = urlparse(origin)
    raw["target"] = {"scheme": parsed.scheme, "host": parsed.hostname, "port": parsed.port}
    if poc:
        poc["uri"] = urlunparse(inferred._replace(scheme=parsed.scheme, netloc=parsed.netloc, path=inferred.path or "/"))
        raw["poc"] = poc
    try:
        return VulnRecord.model_validate(raw)
    except ValidationError as exc:
        raise ValueError("漏洞 JSON 字段不完整或类型不正确") from exc


def vulnerability_json_scan(vuln: VulnRecord, filename: str) -> JsonDict:
    host = f"[{vuln.target.host}]" if ":" in vuln.target.host else vuln.target.host
    port = f":{vuln.target.port}" if vuln.target.port is not None else ""
    target = f"{vuln.target.scheme}://{host}{port}"
    name = Path(filename.replace("\\", "/")).name
    finding: JsonDict = {
        "rule_id": vuln.vuln_id,
        "file": name,
        "line": 1,
        "language": "漏洞 JSON",
        "vuln_type": vuln.vuln_type,
        "severity": vuln.severity.value,
        "message": vuln.title,
        "route": urlparse(vuln.poc.uri).path or "/",
        "method": vuln.poc.method.upper(),
        "status": "confirmed",
        "detection_source": "confirmed_json",
    }
    return {
        "engine": "confirmed-vulnerability-json",
        "input_type": "vulnerability_json",
        "target_base_url": target,
        "vuln": vuln.model_dump(mode="json"),
        "findings": [finding],
        "warnings": ["该 JSON 按已确认漏洞处理；配置生成后仍需在目标产品中做动态拦截与正常业务验证。"],
    }


def unpack_sources(content: bytes | Path, filename: str, destination: Path) -> int:
    if isinstance(content, Path):
        size = content.stat().st_size if content.exists() else 0
        if size <= 0 or size > MAX_UPLOAD:
            raise ValueError(f"上传文件为空或超过 {_upload_limit_label(MAX_UPLOAD)}")
        archive_source: Path | io.BytesIO = content
    else:
        size = len(content)
        if not content or size > MAX_UPLOAD:
            raise ValueError(f"上传文件为空或超过 {_upload_limit_label(MAX_UPLOAD)}")
        archive_source = io.BytesIO(content)
    if filename.lower().endswith(".zip"):
        try:
            archive = zipfile.ZipFile(archive_source)
        except zipfile.BadZipFile as exc:
            raise ValueError("文件不是有效的 ZIP 压缩包") from exc
        with archive:
            entries = archive.infolist()
            if len(entries) > MAX_ARCHIVE_MEMBERS:
                raise ValueError("ZIP 条目数超过允许上限")
            if sum(i.file_size for i in entries) > MAX_UNPACKED:
                raise ValueError("ZIP 解压大小超过允许上限")
            count = 0
            seen = set()
            extracted = 0
            for info in entries:
                name = info.filename.replace("\\", "/")
                path = PurePosixPath(name)
                if path.is_absolute() or ".." in path.parts or ":" in name:
                    raise ValueError("ZIP 包含不安全的文件路径")
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise ValueError("ZIP 不允许包含符号链接")
                if info.flag_bits & 1:
                    raise ValueError("ZIP 不允许包含加密文件")
                if info.is_dir() or any(part.lower() in IGNORED for part in path.parts):
                    continue
                if path.suffix.lower() not in SOURCE_EXTENSIONS:
                    continue
                if info.file_size > MAX_FILE:
                    raise ValueError(f"源文件超过 2 MiB: {path.name}")
                key = path.as_posix().casefold()
                if key in seen:
                    raise ValueError("ZIP 中存在重复或大小写冲突的源文件路径")
                seen.add(key)
                target = destination.joinpath(*path.parts)
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with archive.open(info) as member, target.open("wb") as output:
                        written = 0
                        while chunk := member.read(64 * 1024):
                            written += len(chunk)
                            if written > MAX_FILE:
                                raise ValueError(f"源文件超过 2 MiB: {path.name}")
                            extracted += len(chunk)
                            if extracted > MAX_UNPACKED:
                                raise ValueError("ZIP 解压大小超过允许上限")
                            output.write(chunk)
                except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError,
                        EOFError, zlib.error) as exc:
                    target.unlink(missing_ok=True)
                    raise ValueError("ZIP 文件损坏、加密或使用了不支持的压缩方式") from exc
                except ValueError:
                    target.unlink(missing_ok=True)
                    raise
                count += 1
    else:
        name = Path(filename.replace("\\", "/")).name
        if Path(name).suffix.lower() not in SOURCE_EXTENSIONS or size > MAX_FILE:
            raise ValueError("请上传 ZIP 或受支持的源代码文件（单文件不超过 2 MiB）")
        target_file = destination / name
        if isinstance(content, Path):
            with content.open("rb") as reader, target_file.open("wb") as output:
                while chunk := reader.read(64 * 1024):
                    output.write(chunk)
        else:
            target_file.write_bytes(content)
        count = 1
    if not count:
        raise ValueError("上传内容中没有受支持的 Python、Java、JS/TS、PHP、C 或 Go 源文件")
    return count


def description_scope_locations(scan: JsonDict) -> list[JsonDict]:
    """Locations listed by the uploaded description document (the authorized analysis scope)."""
    description = scan.get("description_document")
    locations = description.get("locations") if isinstance(description, dict) else None
    if isinstance(locations, list) and locations:
        return locations
    return []


def save_scan(project_name: str, target: str, scan: JsonDict) -> JsonDict:
    scan_id = uuid.uuid4().hex
    project_id = hashlib.sha256(f"{project_name}|{target}".encode()).hexdigest()[:20]
    scope_locations = description_scope_locations(scan)
    findings: list[JsonDict] = []
    excluded = 0
    for finding in scan.get("findings", []):
        item = dict(finding)
        item.pop("excerpt", None)  # retain locations and metadata, not uploaded source text
        identity = f"{item.get('file')}:{item.get('line')}:{item.get('rule_id')}"
        if item.get("vuln"):
            identity += json.dumps(item["vuln"], sort_keys=True, ensure_ascii=True)
        item["finding_id"] = hashlib.sha256(identity.encode()).hexdigest()[:20]
        item["status"] = "confirmed" if scan.get("input_type") == "vulnerability_json" or item.get("vuln") else "candidate"
        if scope_locations and not (item.get("description_hint") or item["status"] == "confirmed"):
            excluded += 1
            continue
        findings.append(item)
    result: JsonDict = {**scan, "scan_id": scan_id, "project_id": project_id,
              "project_name": project_name, "target_base_url": target,
              "created_at": datetime.now(timezone.utc).isoformat(), "findings": findings}
    if scope_locations:
        result["analysis_scope"] = {"mode": "description-list", "listed": len(scope_locations),
                                    "kept": len(findings), "excluded": excluded}
        warnings = list(result.get("warnings") or [])
        if excluded:
            warnings.append(
                f"已按代码说明列表限定分析范围：仅分析列表内 {len(findings)} 条发现，"
                f"列表外 {excluded} 条扫描发现已忽略（不分析、不生成策略、不上报）"
            )
        else:
            warnings.append(f"已按代码说明列表限定分析范围：仅分析列表内 {len(findings)} 条发现，不分析其它漏洞")
        result["warnings"] = warnings
    else:
        result["analysis_scope"] = {"mode": "input-list", "kept": len(findings), "excluded": 0}
    folder = data_dir() / "scans"
    folder.mkdir(exist_ok=True)
    stored: JsonDict = dict(result)
    if result.get("description_document"):
        stored["description_document"] = {key: value for key, value in result["description_document"].items()
                                          if key != "text"}
    _write_json(folder / f"{scan_id}.json", stored)
    return result


def read_scan(scan_id: str) -> JsonDict:
    if not re.fullmatch(r"[0-9a-f]{32}", scan_id):
        raise ValueError("无效扫描标识")
    result: JsonDict = json.loads((data_dir() / "scans" / f"{scan_id}.json").read_text(encoding="utf-8"))
    return result


def route_pattern(path: str) -> str:
    if not path.startswith("/") or len(path) > 400 or any(c in path for c in "?#\r\n"):
        raise ValueError("接口路径须以 / 开头，不含查询参数、换行或片段")
    pattern = "^"
    segments = path.split("/")[1:]
    for index, segment in enumerate(segments):
        if re.fullmatch(r"\{\*[A-Za-z_][A-Za-z0-9_]*\}", segment):
            if index != len(segments) - 1:
                raise ValueError("Spring 跨段路径变量须位于路径末尾")
            pattern += "(?:/.*)?"
            continue
        if re.fullmatch(r"<path:[^<>/]+>", segment):
            value = ".+"
        elif re.fullmatch(r"\{[^{}:/]+:path\}", segment):
            value = ".*"
        elif re.fullmatch(r"(<[^<>/]+>|\{[^{}\/]+\}|:[A-Za-z_][A-Za-z0-9_]*)", segment):
            value = "[^/]+"
        elif segment == "*":
            value = ".*"
        else:
            value = re.escape(segment)
        pattern += "/" + value
    return pattern + "$"


def _combined_validation(policies: list[JsonDict]) -> JsonDict:
    request_rules: list[PolicyRule] = []
    runtime_groups: dict[str, list[PolicyRule]] = {}
    for item in policies:
        policy = item["policy"]
        for raw_rule in policy["rules"]:
            rule = PolicyRule(**raw_rule)
            if policy.get("target_host"):
                rule.conditions.append(Condition(field="header:Host", op="regex", value=host_pattern(policy['target_host'])))
            if rule.stage == "runtime":
                rule.conditions = scoped_conditions(rule.conditions, policy['target_path_pattern'], policy.get('target_method'))
                runtime_groups.setdefault(policy["vuln_type"], []).append(rule)
            else:
                request_rules.append(rule)
    report = validate_policy(Policy(policy_id="combined", vuln_id="combined", vuln_type="combined",
                                    rules=request_rules))
    # Distinct vulnerability types use distinct RASP checkpoints. Compare
    # runtime rules only inside the same checkpoint family and retain scope.
    for kind, rules in runtime_groups.items():
        runtime = validate_policy(Policy(policy_id=f"runtime-{kind}", vuln_id="combined",
                                         vuln_type=kind, rules=rules))
        report.integrity_issues.extend(runtime.integrity_issues)
        report.conflict_issues.extend(runtime.conflict_issues)
    report.integrity_passed = not any(i.severity == "error" for i in report.integrity_issues)
    report.conflict_free = not report.conflict_issues
    return report.model_dump(mode="json")


def make_draft_policy(scan: JsonDict, finding: JsonDict, path: str, method: str, ttl: int) -> Policy:
    pattern = route_pattern(path)
    parsed = urlparse(scan["target_base_url"])
    conditions = [Condition(field="uri", op="regex", value=pattern)]
    if method != "*":
        conditions.append(Condition(field="method", op="eq", value=method))
    prefix = f"CODE-{scan['project_id']}-{finding['finding_id']}"
    return Policy(
        policy_id=prefix, vuln_id=finding["finding_id"], vuln_type=finding["vuln_type"],
        target_host=parsed.hostname, target_path=path, target_method=None if method == "*" else method,
        target_path_pattern=pattern, ttl_hours=ttl,
        rules=[
            PolicyRule(rule_id=f"{prefix}-isolate", type="block_uri", conditions=conditions,
                       ttl_hours=ttl, action="deny", products=["waf", "api_gateway"],
                       note="静态候选漏洞的临时路由隔离；部署后该接口会暂停服务，需验证实际漏洞与业务影响"),
            PolicyRule(rule_id=f"{prefix}-sink-isolate", type="rasp_hook", stage="runtime",
                       conditions=[Condition(field="hook", op="regex", value=".+")],
                       ttl_hours=ttl, action="deny", products=["rasp"],
                       note="候选漏洞路由触达相关非空 sink 时临时阻断；未基于真实 PoC 验证"),
        ],
    )


def revisions(project_id: str) -> list[JsonDict]:
    if not re.fullmatch(r"[0-9a-f]{20}", project_id):
        raise ValueError("无效项目标识")
    folder = data_dir() / "projects" / project_id
    if not folder.exists():
        return []
    result: list[JsonDict] = []
    for path in sorted(folder.glob("r*.json"), key=lambda p: int(p.stem.split("-", 1)[0][1:]), reverse=True):
        item = json.loads(path.read_text(encoding="utf-8"))
        result.append({key: item[key] for key in ("project_id", "revision", "created_at", "findings_count", "download_url")})
    return result


def protection_history(project_id: str) -> list[JsonDict]:
    if not re.fullmatch(r"[0-9a-f]{20}", project_id):
        raise ValueError("无效项目标识")
    folder = data_dir() / "projects" / project_id
    if not folder.exists():
        return []
    paths = sorted(folder.glob("r*.json"), key=lambda p: int(p.stem.split("-", 1)[0][1:]), reverse=True)
    latest = paths[0].stem if paths else None
    now = datetime.now(timezone.utc)
    records: list[JsonDict] = []
    for path in paths:
        item: JsonDict = json.loads(path.read_text(encoding="utf-8"))
        for entry in item.get("policies", []):
            policy: JsonDict = entry.get("policy", {})
            report: JsonDict = entry.get("validation", {})
            generated_at = policy.get("generated_at") or item["created_at"]
            generated = datetime.fromisoformat(str(generated_at).replace("Z", "+00:00"))
            expires = generated + timedelta(hours=policy.get("ttl_hours", 72))
            combined = item.get("combined_validation", {})
            if entry.get("generation_status") == "failed":
                status, label = "failed", "生成失败"
            elif entry.get("generation_status") == "template":
                status, label = "template", "待绑定模板"
            elif not report.get("integrity_passed") or not report.get("conflict_free") or not combined.get("conflict_free", True):
                status, label = "validation_failed", "校验未通过"
            elif now >= expires:
                status, label = "expired", "已到期"
            elif item["revision"] != latest:
                status, label = "superseded", "已被新版本替代"
            else:
                status, label = "pending_verification", "待部署验证"
            records.append({
                "project_id": project_id, "revision": item["revision"],
                "created_at": item["created_at"], "finding_id": entry.get("finding_id"),
                "policy_id": policy.get("policy_id"), "vuln_type": policy.get("vuln_type"),
                "vulnerability_status": entry.get("vulnerability_status", "candidate"),
                "target_path": policy.get("target_path"), "target_method": policy.get("target_method") or "*",
                "strategy_types": sorted({rule.get("type") for rule in policy.get("rules", []) if rule.get("type")}),
                "products": sorted({product for rule in policy.get("rules", []) for product in rule.get("products", [])}),
                "status": status, "status_label": label, "expires_at": expires.isoformat(),
                "download_url": entry.get("download_url") if "generation_status" in entry else item.get("download_url"),
                "report_url": entry.get("report_url"), "error": entry.get("error"),
                "visual_report_url": entry.get("visual_report_url"),
                "strategy_analysis": entry.get("strategy_analysis"),
            })
    return records


def create_revision(scan: JsonDict, selected: list[str], overrides: dict[str, JsonDict], ttl: int, existing_revision: str | None,
                    finalize: Callable[[JsonDict, list[JsonDict]], list[JsonDict]] | None = None) -> JsonDict:
    available = {f["finding_id"]: f for f in scan["findings"]}
    if not selected or any(identifier not in available for identifier in selected):
        raise ValueError("请选择本次扫描中的有效发现")
    policies: list[JsonDict] = []
    confirmed_json = scan.get("input_type") == "vulnerability_json"
    warnings: list[str]
    if confirmed_json:
        warnings = ["漏洞 JSON 按已确认漏洞处理；本包只完成结构与冲突校验，未替代目标环境中的动态复现和拦截验证。",
                    "配置更新在本地生成新版本，未自动下发到 WAF、RASP 或网关。",
                    "部署前需验证合法请求、产品兼容性及撤回方式。"]
    else:
        warnings = ["静态扫描发现尚未确认为可利用漏洞；本包是候选路由隔离草案，不包含漏洞复现验证。",
                    "配置更新在本地生成新版本，未自动下发到 WAF、RASP 或网关。",
                    "隔离会暂停相关接口；每次部署前需验证合法请求、产品兼容性及撤回方式。"]
    warnings.extend(str(item) for item in scan.get("warnings", []))
    from policyguard_engine.core.finding_generation import generate_finding
    for identifier in dict.fromkeys(selected):
        policies.append(generate_finding(scan, available[identifier], overrides.get(identifier, {}), ttl))
    if finalize is not None:
        policies = finalize(scan, policies)
    valid_policies = [item for item in policies if item["generation_status"] != "failed"]
    combined_validation = _combined_validation(valid_policies)
    if not combined_validation["conflict_free"]:
        warnings.append("候选策略之间存在冗余或冲突，请查看 combined_validation 并在部署前调整。")
    with _REVISION_LOCK:
        previous = revisions(scan["project_id"])
        latest = previous[0]["revision"] if previous else None
        if existing_revision is not None and existing_revision != latest:
            raise FileExistsError("项目已有新版本，请刷新版本列表后重新生成")
        revision = f"r{len(previous) + 1:04d}-{uuid.uuid4().hex[:8]}"
        if latest:
            warnings.append(f"本包作为完整新版本替换 {latest}；未选择的发现不会自动保留在新包中。")
        result: JsonDict = {"project_id": scan["project_id"], "project_name": scan["project_name"],
                  "revision": revision, "replaces_revision": latest,
                  "created_at": datetime.now(timezone.utc).isoformat(), "findings_count": len(policies),
                  "draft": True, "policies": policies, "warnings": warnings,
                  "summary": {status: sum(item["generation_status"] == status for item in policies)
                              for status in ("success", "template", "failed")},
                  "combined_validation": combined_validation,
                  "download_url": f"/api/v1/code/projects/{scan['project_id']}/revisions/{revision}/download"}
        folder = data_dir() / "projects" / scan["project_id"]
        folder.mkdir(parents=True, exist_ok=True)
        from policyguard_engine.core.patch_reports import write_revision_files
        write_revision_files(folder, result)
    return result


def revision_archive(project_id: str, revision: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{20}", project_id) or not re.fullmatch(r"r[0-9]{4,}-[0-9a-f]{8}", revision):
        raise ValueError("无效版本标识")
    return data_dir() / "projects" / project_id / f"{revision}.zip"
