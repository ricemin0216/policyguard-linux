"""Batch input (v2): vulnerability lists with dynamic-verification handoff packages."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import uuid
import zipfile
import zlib
from typing import Any

from policyguard_engine.core.defect_adapter import TaskFailure, adapt_defect
from policyguard_engine.core.finding_generation import generate_finding
from policyguard_engine.core.integration_projects import safe_member, validate_zip
from policyguard_engine.core.patch_reports import write_archive
from policyguard_engine.models.integration import IntegrationError

HANDOFF_FORMAT = "cobot-verification-handoff"
BUNDLE_FORMAT = "sast-evidence-bundle-v2"
DELIVERY_FORMAT = "cobot-temp-protection-delivery"
MAX_BATCH_DEFECTS = 1000
MAX_BATCH_BYTES = 10 * 1024 * 1024
MAX_EVIDENCE_MEMBERS = 5000
DEFAULT_EVIDENCE_BYTES = 512 * 1024 * 1024
DEFAULT_RETENTION_HOURS = 168.0
DEFAULT_MAX_PENDING_ITEMS = 2000
DEFAULT_RETRY_AFTER_SECONDS = 5
DEFAULT_CLEANUP_GRACE_HOURS = 24.0
VERDICTS = {"TP", "FP", "inconclusive"}
SEVERITIES = {"超危", "高危", "中危", "低危", "无风险"}
REQUIRED_DEFECT_FIELDS = ("defectId", "filePath", "lineNum", "ruleName",
                          "dynamicVerificationCompleted", "dynamicVerificationResult")
BATCH_KEYS = {"sourceArchiveId", "verificationPackageId", "dynamicVerifyJobId", "defects"}


class V2Error(Exception):
    """Batch (v2) request error carrying the HTTP status and machine-readable code."""

    def __init__(self, http_status: int, code: str, message: str,
                 headers: dict[str, str] | None = None):
        super().__init__(message)
        self.http_status = http_status
        self.code = code
        self.message = message
        self.headers = headers or {}


class EvidenceFormatError(Exception):
    """Per-defect evidence bundle cannot be trusted (code: unsupported | mismatch)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _max_evidence_bytes() -> int:
    raw = os.environ.get("POLICY_GUARD_MAX_EVIDENCE_BYTES")
    try:
        value = int(raw) if raw is not None and raw.strip() else DEFAULT_EVIDENCE_BYTES
    except ValueError:
        value = DEFAULT_EVIDENCE_BYTES
    return value if value > 0 else DEFAULT_EVIDENCE_BYTES


def _retention_hours() -> float:
    raw = os.environ.get("POLICY_GUARD_V2_RETENTION_HOURS")
    try:
        value = float(raw) if raw is not None and raw.strip() else DEFAULT_RETENTION_HOURS
    except ValueError:
        value = DEFAULT_RETENTION_HOURS
    return value if value >= 0 else DEFAULT_RETENTION_HOURS


def _max_pending_items() -> int:
    raw = os.environ.get("POLICY_GUARD_MAX_PENDING_BATCH_ITEMS")
    try:
        value = int(raw) if raw is not None and raw.strip() else DEFAULT_MAX_PENDING_ITEMS
    except ValueError:
        value = DEFAULT_MAX_PENDING_ITEMS
    return value if value >= 0 else DEFAULT_MAX_PENDING_ITEMS


def _retry_after_seconds() -> int:
    raw = os.environ.get("POLICY_GUARD_RETRY_AFTER_SECONDS")
    try:
        value = int(raw) if raw is not None and raw.strip() else DEFAULT_RETRY_AFTER_SECONDS
    except ValueError:
        value = DEFAULT_RETRY_AFTER_SECONDS
    return value if value > 0 else DEFAULT_RETRY_AFTER_SECONDS


def _cleanup_grace_hours() -> float:
    raw = os.environ.get("POLICY_GUARD_V2_CLEANUP_GRACE_HOURS")
    try:
        value = float(raw) if raw is not None and raw.strip() else DEFAULT_CLEANUP_GRACE_HOURS
    except ValueError:
        value = DEFAULT_CLEANUP_GRACE_HOURS
    return value if value >= 0 else DEFAULT_CLEANUP_GRACE_HOURS


def _finished_at(row: dict[str, Any]) -> datetime | None:
    raw = row.get("finished_at")
    if not isinstance(raw, str) or not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _batch_expires_at(row: dict[str, Any]) -> datetime | None:
    if row.get("status") not in {"SUCCESS", "PARTIAL_SUCCESS", "FAILED", "CANCELED"}:
        return None
    finished = _finished_at(row)
    if finished is None:
        return None
    return finished + timedelta(hours=_retention_hours())


def _package_expires_at(row: dict[str, Any]) -> datetime | None:
    if row.get("status") not in {"SUCCESS", "PARTIAL_SUCCESS"}:
        return None
    return _batch_expires_at(row)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _split_failure(message: str) -> tuple[str, str]:
    code, separator, detail = message.partition(": ")
    if separator and code and " " not in code:
        return code, detail
    return "FAILED", message or "任务失败"


def _safe_handoff_name(name: str) -> str:
    try:
        return safe_member(name)
    except IntegrationError as exc:
        raise V2Error(400, "INVALID_HANDOFF", "证据包包含不安全的文件路径") from exc


# ---------------------------------------------------------------- evidence parsing
def parse_handoff_zip(path: Path) -> dict[str, Any]:
    """Validate a cobot-verification-handoff ZIP and index its evidence sub-packages."""
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise V2Error(400, "INVALID_HANDOFF", "证据包不是有效的 ZIP 压缩包") from exc
    with archive:
        members = archive.infolist()
        if len(members) > MAX_EVIDENCE_MEMBERS:
            raise V2Error(413, "TOO_LARGE", "证据包条目数超过上限")
        files: dict[str, zipfile.ZipInfo] = {}
        total = 0
        for member in members:
            name = _safe_handoff_name(member.filename)
            if member.flag_bits & 1 or stat.S_ISLNK(member.external_attr >> 16):
                raise V2Error(400, "INVALID_HANDOFF", "证据包不允许加密文件或符号链接")
            if member.is_dir():
                continue
            total += member.file_size
            if total > _max_evidence_bytes() * 2:
                raise V2Error(413, "TOO_LARGE", "证据包解压大小超过上限")
            files[name] = member
        manifest_member = files.get("manifest.json")
        if manifest_member is None:
            raise V2Error(400, "INVALID_HANDOFF", "证据包根目录缺少 manifest.json")
        try:
            manifest = json.loads(archive.read(manifest_member).decode("utf-8-sig"))
        except (ValueError, UnicodeError, RuntimeError, zipfile.BadZipFile) as exc:
            raise V2Error(400, "INVALID_HANDOFF", "manifest.json 不是有效的 JSON") from exc
        if not isinstance(manifest, dict):
            raise V2Error(400, "INVALID_HANDOFF", "manifest.json 必须是 JSON 对象")
        if manifest.get("format") != HANDOFF_FORMAT or manifest.get("schemaVersion") != "1.0":
            raise V2Error(400, "INVALID_HANDOFF", "证据包清单格式或版本不受支持")
        project_id = manifest.get("projectId")
        job_id = manifest.get("dynamicVerifyJobId")
        archive_sha = manifest.get("sourceArchiveSha256")
        evidence = manifest.get("evidence")
        if (not isinstance(project_id, str) or not project_id.strip()
                or not isinstance(job_id, str) or not job_id.strip()
                or not isinstance(archive_sha, str) or not re.fullmatch(r"[a-f0-9]{64}", archive_sha)
                or not isinstance(evidence, list)):
            raise V2Error(400, "INVALID_HANDOFF", "manifest.json 缺少必填字段或取值无效")
        entries: dict[str, dict[str, str]] = {}
        seen_paths: set[str] = set()
        for item in evidence:
            if not isinstance(item, dict):
                raise V2Error(400, "INVALID_HANDOFF", "evidence 条目必须是对象")
            defect_id = item.get("defectId")
            task_id = item.get("dynamicVerificationTaskId")
            path_text = item.get("path")
            sha = item.get("sha256")
            if (not isinstance(defect_id, str) or not defect_id.strip()
                    or not isinstance(task_id, str) or not task_id.strip()
                    or not isinstance(path_text, str) or not path_text.strip()
                    or not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{64}", sha)):
                raise V2Error(400, "INVALID_HANDOFF", "evidence 条目缺少必填字段或取值无效")
            if defect_id in entries or path_text in seen_paths:
                raise V2Error(400, "INVALID_HANDOFF", "evidence 中存在重复 defectId 或 path")
            seen_paths.add(path_text)
            evidence_member = files.get(path_text)
            if evidence_member is None:
                raise V2Error(400, "INVALID_HANDOFF", "evidence 清单列出的文件不存在：" + path_text)
            digest = hashlib.sha256()
            try:
                with archive.open(evidence_member) as stream:
                    while chunk := stream.read(65536):
                        digest.update(chunk)
            except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, UnicodeError,
                    zlib.error) as exc:
                raise V2Error(400, "INVALID_HANDOFF", "证据包内文件损坏：" + path_text) from exc
            if digest.hexdigest() != sha:
                raise V2Error(400, "INVALID_HANDOFF", "evidence 子包 sha256 与清单不一致：" + path_text)
            entries[defect_id] = {"taskId": task_id, "path": path_text, "sha256": sha}
    return {"projectId": project_id, "dynamicVerifyJobId": job_id,
            "sourceArchiveSha256": archive_sha, "evidence": entries, "manifest": manifest}


def _bundle_member(name: str) -> str:
    if "\\" in name or name.startswith("/") or ":" in name:
        raise EvidenceFormatError("unsupported", "证据子包包含不安全的路径")
    parts = [part for part in name.split("/") if part]
    if any(part in {".", ".."} for part in parts):
        raise EvidenceFormatError("unsupported", "证据子包包含不安全的路径")
    return "/".join(parts)


def parse_evidence_bundle(data: bytes) -> dict[str, Any]:
    """Read a sast-evidence-bundle-v2 sub-package: verdict, task_id and scope for cross-checks."""
    if len(data) > _max_evidence_bytes():
        raise EvidenceFormatError("unsupported", "证据子包超过大小上限")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise EvidenceFormatError("unsupported", "证据子包不是有效的 ZIP") from exc
    with archive:
        names: dict[str, zipfile.ZipInfo] = {}
        for member in archive.infolist():
            if member.is_dir():
                continue
            if member.flag_bits & 1 or stat.S_ISLNK(member.external_attr >> 16):
                raise EvidenceFormatError("unsupported", "证据子包包含加密文件或符号链接")
            names[_bundle_member(member.filename)] = member

        def find_manifest() -> tuple[str, zipfile.ZipInfo | None]:
            if "manifest.json" in names:
                return "", names["manifest.json"]
            tops = {name.split("/", 1)[0] for name in names if "/" in name}
            if len(tops) == 1:
                top = next(iter(tops))
                candidate = top + "/manifest.json"
                if candidate in names:
                    return top, names[candidate]
            return "", None

        root, manifest_member = find_manifest()
        if manifest_member is None:
            raise EvidenceFormatError("unsupported", "证据子包缺少 manifest.json")
        try:
            manifest = json.loads(archive.read(manifest_member).decode("utf-8-sig"))
        except (ValueError, UnicodeError, zipfile.BadZipFile, RuntimeError) as exc:
            raise EvidenceFormatError("unsupported", "证据子包 manifest.json 无法解析") from exc
        if not isinstance(manifest, dict) or manifest.get("format") != BUNDLE_FORMAT:
            raise EvidenceFormatError("unsupported", "未知的证据子包格式")
        entries = manifest.get("entries")
        result_rel = entries.get("result") if isinstance(entries, dict) else None
        if not isinstance(result_rel, str) or not result_rel.strip():
            raise EvidenceFormatError("unsupported", "证据子包清单缺少 entries.result")
        result_rel = result_rel.removeprefix("./")
        key = _bundle_member((root + "/" + result_rel) if root else result_rel)
        result_member = names.get(key)
        if result_member is None:
            raise EvidenceFormatError("unsupported", "证据子包缺少结果文件")
        try:
            result_bytes = archive.read(result_member)
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, zlib.error) as exc:
            raise EvidenceFormatError("unsupported", "证据子包结果文件损坏") from exc
        files = manifest.get("files")
        if isinstance(files, dict):
            info = files.get(result_rel) if result_rel in files else files.get(key)
            if isinstance(info, dict):
                size = info.get("size_bytes")
                if isinstance(size, int) and size != len(result_bytes):
                    raise EvidenceFormatError("mismatch", "证据结果文件大小与清单不一致")
                sha = info.get("sha256")
                if isinstance(sha, str) and sha and hashlib.sha256(result_bytes).hexdigest() != sha:
                    raise EvidenceFormatError("mismatch", "证据结果文件 sha256 与清单不一致")
        try:
            result = json.loads(result_bytes.decode("utf-8-sig"))
        except (ValueError, UnicodeError) as exc:
            raise EvidenceFormatError("mismatch", "证据 result.json 无法解析") from exc
        if not isinstance(result, dict):
            raise EvidenceFormatError("unsupported", "证据 result.json 必须是对象")
        task_id = result.get("task_id")
        verdict = result.get("verdict")
        if not isinstance(task_id, str) or not task_id.strip():
            raise EvidenceFormatError("mismatch", "证据 result.json 缺少 task_id")
        if verdict not in VERDICTS:
            raise EvidenceFormatError("unsupported", "证据 result.json verdict 不受支持")
        return {"task_id": task_id, "verdict": verdict, "schema": result.get("schema"),
                "validation_level": result.get("validation_level")}


# ------------------------------------------------------------------ source archives
def commit_archive(store: Any, external_id: str, temporary: Path, sha256: str) -> dict[str, str]:
    """Store an immutable v2 source archive (content addressed) without touching v1 project rows."""
    index = validate_zip(temporary)
    folder = store.root / "sources" / sha256
    folder.mkdir(parents=True, exist_ok=True)
    archive_path = folder / "source.zip"
    if archive_path.exists():
        temporary.unlink(missing_ok=True)
    else:
        temporary.replace(archive_path)
    archive_id = "src-" + sha256[:16]
    with store.connection(write=True) as db:
        db.execute("INSERT OR IGNORE INTO revisions(revision,archive,file_index) VALUES (?,?,?)",
                   (sha256, str(archive_path), json.dumps(index, ensure_ascii=False)))
        db.execute("INSERT OR IGNORE INTO archives(archive_id,sha256,archive,file_index) VALUES (?,?,?,?)",
                   (archive_id, sha256, str(archive_path), json.dumps(index, ensure_ascii=False)))
        db.execute("INSERT OR IGNORE INTO project_archives(external_id,archive_id) VALUES (?,?)",
                   (external_id, archive_id))
    return {"projectId": external_id, "sourceArchiveId": archive_id, "sha256": sha256}


def _require_archive(store: Any, external_id: str, archive_id: str) -> tuple[str, str, str]:
    with store.connection() as db:
        row = db.execute(
            "SELECT a.sha256, a.archive, a.file_index FROM archives a "
            "JOIN project_archives pa ON pa.archive_id=a.archive_id "
            "WHERE pa.external_id=? AND a.archive_id=?", (external_id, archive_id)).fetchone()
    if row is None:
        raise V2Error(404, "NOT_FOUND", "源码快照不存在或不属于该项目")
    return row[0], row[1], row[2]


def _archive_sha(store: Any, archive_id: str) -> str:
    with store.connection() as db:
        row = db.execute("SELECT sha256 FROM archives WHERE archive_id=?", (archive_id,)).fetchone()
    if row is None:
        raise TaskFailure("SOURCE_FILE_NOT_FOUND: 源码快照不存在")
    return str(row[0])


# ------------------------------------------------------------ verification packages
def register_verification_package(store: Any, external_id: str, archive_id: str,
                                  temporary: Path, sha256: str) -> dict[str, Any]:
    """Validate and register a cobot-verification-handoff ZIP for one source archive."""
    archive_sha, _archive_path, _index = _require_archive(store, external_id, archive_id)
    parsed = parse_handoff_zip(temporary)
    if parsed["projectId"] != external_id:
        raise V2Error(409, "BINDING_CONFLICT", "证据包 projectId 与路径不一致")
    if parsed["sourceArchiveSha256"] != archive_sha:
        raise V2Error(409, "BINDING_CONFLICT", "证据包 sourceArchiveSha256 与源码快照不一致")
    package_id = "ev-" + sha256[:16]
    with store.connection(write=True) as db:
        existing = db.execute(
            "SELECT external_id,archive_id,dynamic_job_id FROM verification_packages WHERE package_id=?",
            (package_id,)).fetchone()
        if existing is not None:
            if existing[0] != external_id or existing[1] != archive_id:
                raise V2Error(409, "BINDING_CONFLICT", "证据包与已登记的快照绑定冲突")
            return {"projectId": external_id, "sourceArchiveId": archive_id, "verificationPackageId": package_id,
                    "dynamicVerifyJobId": existing[2], "sha256": sha256,
                    "evidenceCount": len(parsed["evidence"])}
        folder = store.root / "verification_packages" / package_id
        folder.mkdir(parents=True, exist_ok=True)
        temporary.replace(folder / "handoff.zip")
        order = db.execute("SELECT COALESCE(MAX(created_order),0)+1 FROM verification_packages").fetchone()[0]
        db.execute(
            "INSERT INTO verification_packages(package_id,external_id,archive_id,dynamic_job_id,sha256,"
            "manifest,evidence,created_order) VALUES (?,?,?,?,?,?,?,?)",
            (package_id, external_id, archive_id, parsed["dynamicVerifyJobId"], sha256,
             json.dumps(parsed["manifest"], ensure_ascii=False),
             json.dumps(parsed["evidence"], ensure_ascii=False), order))
    return {"projectId": external_id, "sourceArchiveId": archive_id, "verificationPackageId": package_id,
            "dynamicVerifyJobId": parsed["dynamicVerifyJobId"], "sha256": sha256,
            "evidenceCount": len(parsed["evidence"])}


# ------------------------------------------------------------------- batch creation
def _validate_defect(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise V2Error(400, "INVALID_REQUEST", "defects 条目必须是 JSON 对象")
    for field in REQUIRED_DEFECT_FIELDS:
        if field not in item:
            raise V2Error(400, "INVALID_REQUEST", f"defect 缺少必填字段 {field}")
    for field in ("defectId", "filePath", "ruleName"):
        if not isinstance(item[field], str) or not item[field].strip():
            raise V2Error(400, "INVALID_REQUEST", f"defect.{field} 必须是非空字符串")
    line = item["lineNum"]
    if isinstance(line, bool) or not isinstance(line, int) or line < 1:
        raise V2Error(400, "INVALID_REQUEST", "defect.lineNum 必须是大于 0 的整数")
    completed = item["dynamicVerificationCompleted"]
    if completed is not None and not isinstance(completed, bool):
        raise V2Error(400, "INVALID_REQUEST", "defect.dynamicVerificationCompleted 必须是布尔或 null")
    verdict = item["dynamicVerificationResult"]
    if verdict is not None and verdict not in VERDICTS:
        raise V2Error(400, "INVALID_REQUEST", "defect.dynamicVerificationResult 必须是 TP/FP/inconclusive 或 null")
    for field in ("dynamicVerificationTaskId", "dynamicVerificationLevel", "dynamicVerificationEntry",
                  "cweId", "defectCategory", "defectSubCategory", "descript", "ruleId", "projectId"):
        value = item.get(field)
        if value is not None and not isinstance(value, str):
            raise V2Error(400, "INVALID_REQUEST", f"defect.{field} 必须是字符串或 null")
    severity = item.get("contextualSeverity")
    if severity is not None and severity not in SEVERITIES:
        raise V2Error(400, "INVALID_REQUEST", "defect.contextualSeverity 取值无效")
    task_id = item.get("dynamicVerificationTaskId")
    if isinstance(task_id, str) and len(task_id) > 128:
        raise V2Error(400, "INVALID_REQUEST", "defect.dynamicVerificationTaskId 长度不能超过 128")
    cvss = item.get("cvssScore")
    if cvss is not None:
        if isinstance(cvss, bool) or not isinstance(cvss, (int, float)) or not 0 <= float(cvss) <= 10:
            raise V2Error(400, "INVALID_REQUEST", "defect.cvssScore 必须是 0-10 的数值")
    return item


def _validate_defects(defects: Any) -> list[dict[str, Any]]:
    if not isinstance(defects, list):
        raise V2Error(400, "INVALID_REQUEST", "defects 必须是数组")
    if len(defects) > MAX_BATCH_DEFECTS:
        raise V2Error(413, "TOO_LARGE", "defects 条目数超过上限 1000")
    if not defects:
        raise V2Error(400, "INVALID_REQUEST", "defects 至少需要 1 条")
    return [_validate_defect(item) for item in defects]


def create_batch(store: Any, external_id: str, payload: Any,
                 idempotency_key: str | None) -> tuple[int, dict[str, Any]]:
    """Create (or idempotently replay) one batch of a vulnerability list."""
    if not isinstance(idempotency_key, str) or not idempotency_key.strip() or len(idempotency_key) > 128:
        raise V2Error(400, "INVALID_REQUEST", "Idempotency-Key 请求头必填（1-128 字符）")
    if not isinstance(payload, dict) or set(payload) - BATCH_KEYS:
        raise V2Error(400, "INVALID_REQUEST",
                      "批次 JSON 必须是仅含 sourceArchiveId/verificationPackageId/dynamicVerifyJobId/defects 的对象")
    for field in ("sourceArchiveId", "verificationPackageId", "dynamicVerifyJobId"):
        if not isinstance(payload.get(field), str) or not payload[field].strip():
            raise V2Error(400, "INVALID_REQUEST", f"缺少必填字段 {field}")
    defects = _validate_defects(payload["defects"])
    seen: set[str] = set()
    for item in defects:
        if item["defectId"] in seen:
            raise V2Error(400, "INVALID_REQUEST", "defects 中存在重复 defectId：" + item["defectId"])
        seen.add(item["defectId"])
        if item.get("projectId") not in (None, "") and item.get("projectId") != external_id:
            raise V2Error(409, "BINDING_CONFLICT", "缺陷 projectId 与路径 projectId 不一致")
    archive_id = payload["sourceArchiveId"]
    package_id = payload["verificationPackageId"]
    job_id = payload["dynamicVerifyJobId"]
    _require_archive(store, external_id, archive_id)
    with store.connection() as db:
        package = db.execute(
            "SELECT external_id,archive_id,dynamic_job_id FROM verification_packages WHERE package_id=?",
            (package_id,)).fetchone()
    if package is None or package[0] != external_id or package[1] != archive_id or package[2] != job_id:
        raise V2Error(409, "BINDING_CONFLICT", "源码快照、证据包与验证作业绑定不一致")
    request_hash = hashlib.sha256(json.dumps(payload, ensure_ascii=False, sort_keys=True,
                                             separators=(",", ":")).encode("utf-8")).hexdigest()
    with store.connection(write=True) as db:
        existing = db.execute("SELECT task_id,status,request_hash FROM batches WHERE external_id=? AND idempotency_key=?",
                              (external_id, idempotency_key)).fetchone()
        if existing is not None:
            if existing[2] != request_hash:
                raise V2Error(409, "IDEMPOTENCY_CONFLICT", "相同 Idempotency-Key 对应了不同的请求内容")
            return 200, {"taskId": existing[0], "status": _public_status(existing[1])}
        queued = db.execute(
            "SELECT COUNT(*) FROM batch_items WHERE status IN ('PENDING','RUNNING')").fetchone()[0]
        if queued + len(defects) > _max_pending_items():
            raise V2Error(429, "BUSY", "批次队列已满，请稍后重试",
                          headers={"Retry-After": str(_retry_after_seconds())})
        task_id = "B" + uuid.uuid4().hex
        order = db.execute("SELECT COALESCE(MAX(created_order),0)+1 FROM batches").fetchone()[0]
        db.execute("INSERT INTO batches(task_id,external_id,archive_id,package_id,dynamic_job_id,"
                   "idempotency_key,request_hash,created_order) VALUES (?,?,?,?,?,?,?,?)",
                   (task_id, external_id, archive_id, package_id, job_id, idempotency_key, request_hash, order))
        for position, item in enumerate(defects, 1):
            db.execute("INSERT INTO batch_items(task_id,defect_id,position,defect) VALUES (?,?,?,?)",
                       (task_id, item["defectId"], position, json.dumps(item, ensure_ascii=False)))
    return 202, {"taskId": task_id, "status": "PENDING"}


def _public_status(status: str) -> str:
    return "RUNNING" if status == "FINALIZING" else status


# ------------------------------------------------------------------ batch workers
def claim_batch_item(store: Any) -> tuple[str, str, str] | None:
    with store.connection(write=True) as db:
        row = db.execute(
            "SELECT i.task_id, i.defect_id FROM batch_items i JOIN batches b ON b.task_id=i.task_id "
            "WHERE i.status='PENDING' AND b.cancel_requested=0 AND b.status IN ('PENDING','RUNNING') "
            "ORDER BY b.created_order, i.position LIMIT 1").fetchone()
        if row is None:
            return None
        token = uuid.uuid4().hex
        db.execute("UPDATE batch_items SET status='RUNNING',run_token=?,attempted=1 "
                   "WHERE task_id=? AND defect_id=? AND status='PENDING'", (token, row[0], row[1]))
        db.execute("UPDATE batches SET status='RUNNING' WHERE task_id=? AND status='PENDING'", (row[0],))
        return row[0], row[1], token


def batch_item_state(store: Any, task_id: str, defect_id: str) -> dict[str, Any] | None:
    with store.connection() as db:
        row = db.execute("SELECT status,run_token FROM batch_items WHERE task_id=? AND defect_id=?",
                         (task_id, defect_id)).fetchone()
    return dict(row) if row is not None else None


def _finish_item(store: Any, task_id: str, defect_id: str, token: str | None, status: str, *,
                 code: str = "", message: str = "", artifact: str = "", artifact_sha: str = "") -> bool:
    with store.connection(write=True) as db:
        row = db.execute("SELECT status,run_token FROM batch_items WHERE task_id=? AND defect_id=?",
                         (task_id, defect_id)).fetchone()
        if row is None or row[0] != "RUNNING" or (token is not None and row[1] != token):
            return False
        db.execute("UPDATE batch_items SET status=?,error_code=?,error_message=?,artifact=?,artifact_sha256=? "
                   "WHERE task_id=? AND defect_id=?",
                   (status, code, message, artifact, artifact_sha, task_id, defect_id))
    return True


def fail_batch_item(store: Any, task_id: str, defect_id: str, message: str, token: str | None = None) -> bool:
    code, detail = _split_failure(message)
    return _finish_item(store, task_id, defect_id, token, "FAILED", code=code, message=detail)


def _evidence_verdict(store: Any, batch_row: dict[str, Any],
                      defect: dict[str, Any]) -> tuple[str, str, str] | None:
    """Return (item_status, code, message) when the item cannot be generated, else None."""
    if defect.get("dynamicVerificationCompleted") is not True:
        return "SKIPPED", "NOT_ELIGIBLE", "本轮动态验证未完成"
    if defect.get("dynamicVerificationResult") != "TP":
        return "SKIPPED", "NOT_ELIGIBLE", "本轮动态验证结论不是 TP"
    with store.connection() as db:
        package = db.execute("SELECT evidence FROM verification_packages WHERE package_id=?",
                             (batch_row["package_id"],)).fetchone()
    if package is None:
        return "SKIPPED", "EVIDENCE_MISSING", "批次绑定的证据包不存在"
    evidence = json.loads(package[0] or "{}")
    entry = evidence.get(defect["defectId"]) if isinstance(evidence, dict) else None
    if not isinstance(entry, dict):
        return "SKIPPED", "EVIDENCE_MISSING", "本轮证据清单无此缺陷"
    task_id = defect.get("dynamicVerificationTaskId")
    if not isinstance(task_id, str) or not task_id.strip():
        return "FAILED", "EVIDENCE_MISMATCH", "缺陷缺少 dynamicVerificationTaskId，无法核对证据"
    if task_id != entry.get("taskId"):
        return "FAILED", "EVIDENCE_MISMATCH", "缺陷 dynamicVerificationTaskId 与证据清单不一致"
    handoff = store.root / "verification_packages" / batch_row["package_id"] / "handoff.zip"
    try:
        with zipfile.ZipFile(handoff) as archive:
            data = archive.read(str(entry.get("path")))
    except (OSError, KeyError, zipfile.BadZipFile, RuntimeError, zlib.error):
        return "SKIPPED", "EVIDENCE_MISSING", "证据子包文件缺失或损坏"
    if hashlib.sha256(data).hexdigest() != entry.get("sha256"):
        return "FAILED", "EVIDENCE_MISMATCH", "证据子包 sha256 与清单不一致"
    try:
        parsed = parse_evidence_bundle(data)
    except EvidenceFormatError as exc:
        if exc.code == "unsupported":
            return "SKIPPED", "EVIDENCE_UNSUPPORTED", exc.message
        return "FAILED", "EVIDENCE_MISMATCH", exc.message
    if parsed["task_id"] != task_id:
        return "FAILED", "EVIDENCE_MISMATCH", "证据子包 task_id 与缺陷不一致"
    if parsed["verdict"] != "TP":
        return "FAILED", "EVIDENCE_MISMATCH", "证据子包结论不是 TP：" + str(parsed["verdict"])
    return None


def execute_batch_item(store: Any, task_id: str, defect_id: str, token: str, prepare: Any = None) -> None:
    """Run one batch item: evidence/binding gate, defect adaptation, policy generation, packaging."""
    with store.connection() as db:
        item = db.execute("SELECT status,run_token,position,defect FROM batch_items WHERE task_id=? AND defect_id=?",
                          (task_id, defect_id)).fetchone()
        batch = db.execute("SELECT * FROM batches WHERE task_id=?", (task_id,)).fetchone()
    if item is None or batch is None or item[0] != "RUNNING" or item[1] != token:
        return
    batch_row = dict(batch)
    defect = json.loads(item[3])
    position = int(item[2])
    try:
        blocked = _evidence_verdict(store, batch_row, defect)
        if blocked is not None:
            status, code, message = blocked
            _finish_item(store, task_id, defect_id, token, status, code=code, message=message)
            return
        sha = _archive_sha(store, batch_row["archive_id"])
        scan, finding = adapt_defect(store, {"defect": defect, "revision": sha,
                                             "external_id": batch_row["external_id"]})
        item_result = generate_finding(scan, finding, {}, 72)
        if prepare is not None:
            item_result = prepare(scan, finding, item_result)
        if item_result["generation_status"] == "failed":
            raise TaskFailure(item_result["error"]["code"] + ": " + item_result["error"]["message"])
        private = {**scan, "revision": task_id, "created_at": datetime.now(timezone.utc).isoformat(),
                   "findings_count": 1, "policies": [item_result],
                   "warnings": ["输入为上游静态缺陷（含动态验证结论），未做目标产品加载验证。"],
                   "combined_validation": item_result["validation"]}
        folder = store.root / "batches" / task_id / "items"
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / f"item-{position:04d}.zip"
        temporary = folder / f".item-{position:04d}.{uuid.uuid4().hex}.tmp"
        write_archive(temporary, private)
        with zipfile.ZipFile(temporary) as archive:
            if archive.testzip() is not None:
                raise TaskFailure("EXPORT_FAILED: 无法完整导出防护包，请检查存储或服务日志")
        temporary.replace(target)
        _finish_item(store, task_id, defect_id, token, "SUCCESS",
                     artifact=f"policies/item-{position:04d}.zip", artifact_sha=_sha256_file(target))
    except TaskFailure as exc:
        code, detail = _split_failure(str(exc))
        _finish_item(store, task_id, defect_id, token, "FAILED", code=code or "FAILED", message=detail)
    except Exception as exc:  # noqa: BLE001 - one bad item must not kill the worker
        _finish_item(store, task_id, defect_id, token, "FAILED", code="EXECUTION_ERROR",
                     message=f"任务执行异常：{type(exc).__name__}")
    finally:
        try:
            finalize_batch(store, task_id)
        except Exception:  # noqa: BLE001 - finalize records its own FAILED status
            pass


# ---------------------------------------------------------- status and delivery
def _batch_row(store: Any, task_id: str) -> dict[str, Any]:
    if not isinstance(task_id, str) or not re.fullmatch(r"B[0-9a-f]{32}", task_id):
        raise V2Error(404, "NOT_FOUND", "task not found")
    with store.connection() as db:
        row = db.execute("SELECT * FROM batches WHERE task_id=?", (task_id,)).fetchone()
    if row is None:
        raise V2Error(404, "NOT_FOUND", "task not found")
    return dict(row)


def _batch_items(store: Any, task_id: str) -> list[dict[str, Any]]:
    with store.connection() as db:
        rows = db.execute(
            "SELECT defect_id,position,status,error_code,error_message,artifact,artifact_sha256,run_token,attempted "
            "FROM batch_items WHERE task_id=? ORDER BY position", (task_id,)).fetchall()
    return [dict(row) for row in rows]


def _progress(items: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"SUCCESS": 0, "FAILED": 0, "SKIPPED": 0, "CANCELED": 0, "PENDING": 0, "RUNNING": 0}
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    succeeded, failed = counts["SUCCESS"], counts["FAILED"]
    skipped, canceled = counts["SKIPPED"], counts["CANCELED"]
    return {"total": len(items), "processed": succeeded + failed + skipped + canceled,
            "succeeded": succeeded, "failed": failed, "skipped": skipped, "canceled": canceled}


def _results(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    results = []
    for item in items:
        if item["status"] == "SUCCESS":
            results.append({"defectId": item["defect_id"], "status": "SUCCESS",
                            "artifact": {"path": item["artifact"], "sha256": item["artifact_sha256"]}})
        else:
            results.append({"defectId": item["defect_id"], "status": item["status"],
                            "error": {"code": item["error_code"] or item["status"],
                                      "message": item["error_message"]}})
    return results


def _status_snapshot(store: Any, task_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    row = _batch_row(store, task_id)
    items = _batch_items(store, task_id)
    active = [item for item in items if item["status"] in {"PENDING", "RUNNING"}]
    if row["status"] in {"PENDING", "RUNNING", "FINALIZING"} and not active:
        finalize_batch(store, task_id)
        row = _batch_row(store, task_id)
        items = _batch_items(store, task_id)
        active = [item for item in items if item["status"] in {"PENDING", "RUNNING"}]
    progress = _progress(items)
    if row["status"] in {"PENDING", "RUNNING", "FINALIZING"}:
        running = any(item["status"] == "RUNNING" for item in items)
        status = "RUNNING" if (running or progress["processed"] or row["status"] != "PENDING") else "PENDING"
        message = ""
    else:
        status, message = row["status"], row["message"]
    package = store.root / "batches" / task_id / "package.zip"
    expires_at = _package_expires_at(row)
    expired = expires_at is not None and datetime.now(timezone.utc) >= expires_at
    data: dict[str, Any] = {
        "projectId": row["external_id"],
        "sourceArchiveId": row["archive_id"],
        "verificationPackageId": row["package_id"],
        "dynamicVerifyJobId": row["dynamic_job_id"],
        "cancellationRequested": bool(row["cancel_requested"]),
        "packageAvailable": status in {"SUCCESS", "PARTIAL_SUCCESS"} and package.is_file() and not expired,
        "packageExpiresAt": expires_at.isoformat() if expires_at is not None else None,
        "progress": progress,
    }
    if status in {"SUCCESS", "PARTIAL_SUCCESS", "FAILED", "CANCELED"}:
        data["results"] = _results(items)
    return row, {"taskId": task_id, "status": status, "message": message, "data": data}


def batch_status(store: Any, task_id: str, *, allow_expired: bool = False) -> dict[str, Any]:
    row, snapshot = _status_snapshot(store, task_id)
    expires = _batch_expires_at(row)
    if not allow_expired and expires is not None and datetime.now(timezone.utc) >= expires:
        raise V2Error(410, "BATCH_EXPIRED", "批次已超过保留期")
    return snapshot


def batch_package(store: Any, task_id: str) -> Path:
    status = batch_status(store, task_id, allow_expired=True)
    if status["status"] not in {"SUCCESS", "PARTIAL_SUCCESS"}:
        raise V2Error(409, "PACKAGE_NOT_AVAILABLE", "任务尚未成功完成，交付包不可下载")
    expires_raw = status["data"].get("packageExpiresAt")
    if isinstance(expires_raw, str):
        try:
            expires_at = datetime.fromisoformat(expires_raw)
        except ValueError:
            expires_at = None
        if expires_at is not None and expires_at <= datetime.now(timezone.utc):
            raise V2Error(410, "PACKAGE_EXPIRED", "交付包已超过保留期")
    path: Path = store.root / "batches" / task_id / "package.zip"
    if not path.is_file():
        raise V2Error(500, "INTERNAL", "package missing")
    return path


def cancel_batch(store: Any, task_id: str) -> tuple[int, dict[str, Any]]:
    info = _batch_row(store, task_id)
    expires = _batch_expires_at(info)
    if expires is not None and datetime.now(timezone.utc) >= expires:
        raise V2Error(410, "BATCH_EXPIRED", "批次已超过保留期")
    with store.connection(write=True) as db:
        row = db.execute("SELECT status,cancel_requested FROM batches WHERE task_id=?", (task_id,)).fetchone()
        status, requested = row[0], bool(row[1])
        if status in {"SUCCESS", "PARTIAL_SUCCESS", "FAILED", "CANCELED"}:
            if status == "CANCELED":
                return 200, {"taskId": task_id, "status": "CANCELED", "cancellationRequested": True}
            raise V2Error(409, "INVALID_STATE", "任务已结束，不能取消")
        if not requested:
            db.execute("UPDATE batches SET cancel_requested=1 WHERE task_id=?", (task_id,))
            db.execute("UPDATE batch_items SET status='CANCELED',error_code='CANCELED',error_message='批次已取消' "
                       "WHERE task_id=? AND status='PENDING'", (task_id,))
    with store.connection() as db:
        active = db.execute("SELECT COUNT(*) FROM batch_items WHERE task_id=? AND status='RUNNING'",
                            (task_id,)).fetchone()[0]
    if active == 0:
        finalize_batch(store, task_id)
    row = _batch_row(store, task_id)
    if row["status"] == "CANCELED":
        return 200, {"taskId": task_id, "status": "CANCELED", "cancellationRequested": True}
    current = row["status"]
    return 202, {"taskId": task_id,
                 "status": current if current in {"PENDING", "RUNNING"} else "RUNNING",
                 "cancellationRequested": True}


def finalize_batch(store: Any, task_id: str) -> bool:
    """Publish the delivery package once; atomically decides terminal status incl. cancel race."""
    with store.connection(write=True) as db:
        row = db.execute("SELECT status FROM batches WHERE task_id=?", (task_id,)).fetchone()
        if row is None or row[0] not in {"PENDING", "RUNNING"}:
            return False
        pending = db.execute("SELECT COUNT(*) FROM batch_items WHERE task_id=? AND status IN ('PENDING','RUNNING')",
                             (task_id,)).fetchone()[0]
        if pending:
            return False
        db.execute("UPDATE batches SET status='FINALIZING' WHERE task_id=? AND status IN ('PENDING','RUNNING')",
                   (task_id,))
    try:
        row = _batch_row(store, task_id)
        items = _batch_items(store, task_id)
        progress = _progress(items)
        results = _results(items)
        succeeded = progress["succeeded"]
        if row["cancel_requested"]:
            status, message = "CANCELED", ""
        elif succeeded == 0:
            status = "FAILED"
            message = "无成功条目（failed %d，skipped %d，canceled %d）" % (
                progress["failed"], progress["skipped"], progress["canceled"])
        else:
            folder = store.root / "batches" / task_id
            folder.mkdir(parents=True, exist_ok=True)
            manifest = {"format": DELIVERY_FORMAT, "schemaVersion": "1.0", "taskId": task_id,
                        "projectId": row["external_id"], "sourceArchiveId": row["archive_id"],
                        "verificationPackageId": row["package_id"], "dynamicVerifyJobId": row["dynamic_job_id"],
                        "results": results}
            temporary = folder / ".package.tmp"
            with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
                for item in items:
                    if item["status"] != "SUCCESS":
                        continue
                    source = folder / "items" / item["artifact"].split("/")[-1]
                    archive.write(source, item["artifact"])
            temporary.replace(folder / "package.zip")
            status = "SUCCESS" if succeeded == progress["total"] else "PARTIAL_SUCCESS"
            message = "" if status == "SUCCESS" else "%d 条已生成，%d 条失败，%d 条跳过，%d 条取消" % (
                succeeded, progress["failed"], progress["skipped"], progress["canceled"])
        # A cancel accepted while the package was being built must win: decide the final
        # status under the same write transaction that reads cancel_requested.
        with store.connection(write=True) as db:
            latest = db.execute("SELECT cancel_requested FROM batches WHERE task_id=? AND status='FINALIZING'",
                                (task_id,)).fetchone()
            final_status = "CANCELED" if latest is not None and latest[0] else status
            db.execute("UPDATE batches SET status=?,message=?,finished_at=? "
                       "WHERE task_id=? AND status='FINALIZING'",
                       (final_status, "" if final_status == "CANCELED" else message,
                        datetime.now(timezone.utc).isoformat(), task_id))
        if final_status == "CANCELED":
            try:
                (store.root / "batches" / task_id / "package.zip").unlink(missing_ok=True)
            except OSError:
                pass
        return True
    except Exception:  # noqa: BLE001 - publish failures stay readable through batch status
        try:
            (store.root / "batches" / task_id / ".package.tmp").unlink(missing_ok=True)
        except OSError:
            pass
        with store.connection(write=True) as db:
            db.execute("UPDATE batches SET status='FAILED',message=?,finished_at=? "
                       "WHERE task_id=? AND status='FINALIZING'",
                       ("DELIVERY_FAILED: 无法生成批次交付包",
                        datetime.now(timezone.utc).isoformat(), task_id))
        return False


def cleanup_expired_batches(store: Any, now: datetime | None = None) -> int:
    """Remove terminal batches past retention + cleanup grace; later lookups return 404."""
    moment = now or datetime.now(timezone.utc)
    cutoff = moment - timedelta(hours=_retention_hours() + _cleanup_grace_hours())
    with store.connection() as db:
        rows = db.execute(
            "SELECT task_id, finished_at FROM batches "
            "WHERE status IN ('SUCCESS','PARTIAL_SUCCESS','FAILED','CANCELED')"
        ).fetchall()
    removed = 0
    for task_id, finished_raw in rows:
        finished = _finished_at({"finished_at": finished_raw})
        if finished is None or finished > cutoff:
            continue
        with store.connection(write=True) as db:
            db.execute("DELETE FROM batch_items WHERE task_id=?", (task_id,))
            db.execute("DELETE FROM batches WHERE task_id=?", (task_id,))
        folder = store.root / "batches" / task_id
        if folder.exists():
            shutil.rmtree(folder, ignore_errors=True)
        removed += 1
    return removed


def recover_batches(store: Any) -> None:
    """Startup recovery: interrupted items fail, FINALIZING drafts re-finalize, done batches publish."""
    with store.connection(write=True) as db:
        db.execute("UPDATE batch_items SET status='FAILED',error_code='EXECUTION_INTERRUPTED',"
                   "error_message='服务重启，任务执行中断' WHERE status='RUNNING'")
        db.execute("UPDATE batches SET status='RUNNING' WHERE status='FINALIZING'")
        rows = db.execute("SELECT task_id FROM batches WHERE status IN ('PENDING','RUNNING')").fetchall()
    for (task_id,) in rows:
        finalize_batch(store, task_id)
    cleanup_expired_batches(store)
