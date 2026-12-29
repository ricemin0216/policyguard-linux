"""Local /api/v1/code/* workflow: scan → patches/revisions → report/package downloads.

Ported from PolicyGuard 0.5.7 ``app/api/routes_code.py`` to the vendored engine's
``code_workflow`` (persisted under the engine data dir: ``scans/``, ``projects/``).
"""

from __future__ import annotations

import json
import logging
import re
from collections.abc import Callable
from pathlib import Path
from tempfile import TemporaryDirectory

from policyguard_engine.core.code_workflow import (
    MAX_UPLOAD,
    create_revision,
    parse_description,
    parse_vulnerability_json,
    protection_history,
    read_scan,
    revision_archive,
    revisions,
    save_scan,
    vulnerability_json_scan,
)
from policyguard_engine.core.target_binding import bind_vulnerability, resolve_target
from policyguard_engine.core.upload_contract import unpack_batch, validate_description
from policyguard_engine.core.visual_report import visual_report_html
from policyguard_engine.models.vuln import VulnRecord

from .scan_rules import agent_rule_path
from .type_aliases import JsonDict

logger = logging.getLogger(__name__)


class WorkflowError(Exception):
    def __init__(self, status: int, message: str, code: str | None = None):
        super().__init__(message)
        self.status = status
        self.message = message
        self.code = code


def _attach_pdf_links(created: JsonDict) -> None:
    project_id = created.get("project_id")
    revision = created.get("revision")
    if not isinstance(project_id, str) or not isinstance(revision, str):
        return
    base = f"/api/v1/code/projects/{project_id}/revisions/{revision}"
    created["visual_report_pdf_url"] = base + "/visual-report.pdf"
    for item in created.get("policies", []):
        if isinstance(item, dict) and isinstance(item.get("finding_id"), str):
            item["visual_report_pdf_url"] = f"{base}/findings/{item['finding_id']}/visual-report.pdf"


def _write_revision_pdfs(project_id: str, revision: str) -> None:
    from .report_pdf import visual_report_pdf

    archive = revision_archive(project_id, revision)
    marker = archive.with_suffix(".json")
    if not marker.is_file():
        return
    data: JsonDict = json.loads(marker.read_text(encoding="utf-8"))
    assets = archive.with_suffix("")
    assets.mkdir(parents=True, exist_ok=True)
    archive.with_suffix(".pdf").write_bytes(visual_report_pdf(data))
    for entry in data.get("policies", []):
        if not isinstance(entry, dict):
            continue
        finding_id = entry.get("finding_id")
        if isinstance(finding_id, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", finding_id):
            (assets / (finding_id + ".pdf")).write_bytes(visual_report_pdf(data, entry))


def _persist_revision_pdfs(project_id: str, revision: str) -> None:
    try:
        _write_revision_pdfs(project_id, revision)
    except Exception as exc:
        # HTML reports and revision metadata are already committed; native PDF is additive.
        logger.warning("visual report PDF generation failed for %s/%s: %s", project_id, revision, exc)


def _finalize_revision(created: JsonDict) -> JsonDict:
    _attach_pdf_links(created)
    project_id = created.get("project_id")
    revision = created.get("revision")
    if isinstance(project_id, str) and isinstance(revision, str):
        _persist_revision_pdfs(project_id, revision)
    return created


def _enrich_policies(overrides: dict[str, JsonDict], ttl: int) -> Callable[[JsonDict, list[JsonDict]], list[JsonDict]]:
    """Attach agent strategy analysis/thinking to each generated revision item."""
    def finalize(scan: JsonDict, policies: list[JsonDict]) -> list[JsonDict]:
        from .analysis import enrich_finding_item

        for item in policies:
            finding = item.get("finding")
            finding_id = item.get("finding_id")
            if isinstance(finding, dict) and isinstance(finding_id, str):
                enrich_finding_item(scan, finding, item, overrides.get(finding_id, {}), ttl)
        return policies

    return finalize


def scan_code(*, files: list[tuple[str, bytes]], description: tuple[str, bytes] | None = None,
              project_name: str = "", target_base_url: str = "", auto_generate: bool = True,
              budget: JsonDict | None = None) -> JsonDict:
    """Port of ``POST /api/v1/code/scan`` (source/ZIP files + vuln JSON, optional description)."""
    from policyguard_engine.scanning import ScannerError, scan_directory

    if not files:
        raise WorkflowError(422, "请选择源码、ZIP 或漏洞 JSON 文件")
    sources: list[tuple[str, bytes]] = []
    records = []
    total = 0
    try:
        for filename, content in files:
            total += len(content)
            if total > MAX_UPLOAD:
                raise WorkflowError(422, "本批上传文件总大小超过允许上限")
            name = filename or "source.zip"
            if name.lower().endswith(".json"):
                records.append((name, parse_vulnerability_json(content, name)))
            else:
                sources.append((name, content))
        description_parsed = None
        if sources:
            if description is None or not description[0]:
                raise WorkflowError(422, "上传源码或 ZIP 时必须提供代码说明文件，包含路径、漏洞类型和行号")
            description_parsed = parse_description(description[1], description[0])
            with TemporaryDirectory(prefix="policy-guard-source-") as temporary:
                folder = Path(temporary)
                count = unpack_batch(sources, folder)
                description_parsed["locations"] = validate_description(description_parsed, folder)
                try:
                    with agent_rule_path() as rules:
                        result = scan_directory(folder, description_parsed, rule_path=rules, budget=budget)
                except ScannerError as exc:
                    raise WorkflowError(503, exc.message, code=exc.code) from exc
            result["uploaded_source_files"] = count
            target, target_status = resolve_target(target_base_url)
        else:
            if description is not None:
                raise WorkflowError(422, "漏洞 JSON 输入使用其自身描述，无需代码说明文件")
            result = {"engine": "confirmed-vulnerability-json", "findings": [], "warnings": []}
            target = ""
            target_status = "placeholder"
        for filename, vuln in records:
            member = vulnerability_json_scan(vuln, filename)
            if target_base_url:
                origin, _ = resolve_target(target_base_url)
                vuln = bind_vulnerability(vuln, origin)
                member = vulnerability_json_scan(vuln, filename)
            for finding in member["findings"]:
                finding["vuln"] = member["vuln"]
            result["findings"].extend(member["findings"])
            result["warnings"].extend(member["warnings"])
            if not target:
                target, target_status = resolve_target(member["target_base_url"])
            _, member_status = resolve_target(member["target_base_url"])
            for finding in member["findings"]:
                finding["target_status"] = member_status
        if records and not sources:
            result["input_type"] = "vulnerability_json"
            result["vuln"] = records[0][1].model_dump(mode="json")
            project_name = project_name or records[0][1].vuln_id
        elif records:
            result["input_type"] = "mixed"
        result["target_status"] = target_status
        result["description_document"] = description_parsed
        result["uploaded_files"] = [name for name, _ in files]
        if not project_name or len(project_name) > 100:
            raise WorkflowError(422, "项目名称须为 1 到 100 个字符")
        saved: JsonDict = save_scan(project_name, target, result)
        if saved["findings"] and auto_generate:
            try:
                saved["generation"] = _finalize_revision(create_revision(
                    saved, [finding["finding_id"] for finding in saved["findings"]], {}, 72, None,
                    _enrich_policies({}, 72),
                ))
            except OSError:
                saved["generation_error"] = {
                    "code": "STORAGE_ERROR",
                    "message": "扫描结果已保存，但报告写入失败，请检查磁盘空间后重新生成",
                }
        return saved
    except WorkflowError:
        raise
    except ValueError as exc:
        raise WorkflowError(422, str(exc)) from exc
    except FileNotFoundError as exc:
        raise WorkflowError(404, str(exc)) from exc
    except OSError as exc:
        raise WorkflowError(503, "无法保存生成结果，请检查磁盘空间和数据目录权限后重试") from exc


def generate_patch(payload: JsonDict) -> JsonDict:
    """Port of ``POST /api/v1/code/patches`` (selected findings → new revision)."""
    if not isinstance(payload, dict):
        raise WorkflowError(422, "请求体必须是 JSON 对象")
    scan_id = payload.get("scan_id")
    selected = payload.get("selected_finding_ids")
    if not isinstance(scan_id, str) or not scan_id:
        raise WorkflowError(422, "scan_id 必填")
    if not isinstance(selected, list) or not selected or not all(isinstance(item, str) for item in selected):
        raise WorkflowError(422, "selected_finding_ids 必须是非空字符串数组")
    raw_overrides = payload.get("route_overrides") or {}
    if not isinstance(raw_overrides, dict):
        raise WorkflowError(422, "route_overrides 必须是对象")
    overrides: dict[str, JsonDict] = {}
    for key, value in raw_overrides.items():
        if not isinstance(value, dict):
            raise WorkflowError(422, f"route_overrides[{key!r}] 必须是对象")
        path = value.get("path", "")
        method = value.get("method", "*")
        if not isinstance(path, str) or len(path) > 400 or not isinstance(method, str):
            raise WorkflowError(422, f"route_overrides[{key!r}] 的 path/method 无效")
        overrides[key] = {"path": path, "method": method or "*"}
    ttl = payload.get("ttl_hours", 72)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or not 1 <= ttl <= 168:
        raise WorkflowError(422, "ttl_hours 须为 1-168 的整数")
    existing_revision = payload.get("existing_revision")
    if existing_revision is not None and not isinstance(existing_revision, str):
        raise WorkflowError(422, "existing_revision 必须是字符串或 null")
    target_base_url = payload.get("target_base_url")
    if target_base_url is not None and not isinstance(target_base_url, str):
        raise WorkflowError(422, "target_base_url 必须是字符串或 null")
    try:
        scan = read_scan(scan_id)
    except FileNotFoundError as exc:
        raise WorkflowError(404, "扫描记录不存在") from exc
    except ValueError as exc:
        raise WorkflowError(422, str(exc)) from exc
    try:
        if target_base_url is not None:
            scan["target_base_url"], scan["target_status"] = resolve_target(target_base_url)
            for finding in scan["findings"]:
                if finding.get("vuln"):
                    finding["vuln"] = bind_vulnerability(
                        VulnRecord.model_validate(finding["vuln"]), scan["target_base_url"]
                    ).model_dump(mode="json")
                    finding["target_status"] = scan["target_status"]
        created: JsonDict = _finalize_revision(create_revision(scan, selected, overrides, ttl, existing_revision,
                                                               _enrich_policies(overrides, ttl)))
        return created
    except FileExistsError as exc:
        raise WorkflowError(409, str(exc)) from exc
    except ValueError as exc:
        raise WorkflowError(422, str(exc)) from exc
    except OSError as exc:
        raise WorkflowError(503, "无法保存生成结果，请检查磁盘空间和数据目录权限后重试") from exc


def list_revisions(project_id: str) -> JsonDict:
    """Port of ``GET /api/v1/code/projects/{project_id}/revisions``."""
    try:
        return {"revisions": revisions(project_id), "records": protection_history(project_id)}
    except ValueError as exc:
        raise WorkflowError(422, str(exc)) from exc


def revision_download(project_id: str, revision: str) -> Path:
    """Port of ``GET /api/v1/code/projects/{project_id}/revisions/{revision}/download``."""
    try:
        path: Path = revision_archive(project_id, revision)
    except ValueError as exc:
        raise WorkflowError(422, str(exc)) from exc
    marker = path.with_suffix(".json")
    if not marker.is_file() or not json.loads(marker.read_text(encoding="utf-8")).get("download_url"):
        raise WorkflowError(404, "本次未生成可下载的合并配置包")
    if not path.is_file():
        raise WorkflowError(404, "策略包不存在")
    return path


def _asset(project_id: str, revision: str, finding_id: str | None, suffix: str) -> Path:
    try:
        archive: Path = revision_archive(project_id, revision)
    except ValueError as exc:
        raise WorkflowError(422, str(exc)) from exc
    if not archive.with_suffix(".json").is_file():
        raise WorkflowError(404, "版本尚未完成")
    path: Path
    if finding_id is None:
        path = archive.with_suffix(suffix)
    else:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", finding_id):
            raise WorkflowError(422, "无效缺陷标识")
        path = archive.with_suffix("") / (finding_id + suffix)
    if not path.is_file():
        raise WorkflowError(404, "未生成该产物或记录不存在")
    return path


def revision_report(project_id: str, revision: str) -> Path:
    """Port of ``GET /api/v1/code/projects/{project_id}/revisions/{revision}/report``."""
    return _asset(project_id, revision, None, ".md")


def finding_artifact(project_id: str, revision: str, finding_id: str, artifact: str) -> Path:
    """Port of ``GET .../revisions/{revision}/findings/{finding_id}/{report|download}``."""
    if artifact not in {"report", "download"}:
        raise WorkflowError(404, "产物不存在")
    return _asset(project_id, revision, finding_id, ".md" if artifact == "report" else ".zip")


def _visual_report_html(project_id: str, revision: str, finding_id: str | None) -> str:
    try:
        archive: Path = revision_archive(project_id, revision)
    except ValueError as exc:
        raise WorkflowError(422, str(exc)) from exc
    marker = archive.with_suffix(".json")
    if not marker.is_file():
        raise WorkflowError(404, "版本尚未完成")
    path: Path
    if finding_id is None:
        path = archive.with_suffix(".html")
    else:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", finding_id):
            raise WorkflowError(422, "无效缺陷标识")
        path = archive.with_suffix("") / (finding_id + ".html")
    if path.is_file():
        return path.read_text(encoding="utf-8")
    # Revisions written before the visual report existed: render on demand from persisted JSON.
    data: JsonDict = json.loads(marker.read_text(encoding="utf-8"))
    item: JsonDict | None = None
    if finding_id is not None:
        item = next((entry for entry in data.get("policies", []) if entry.get("finding_id") == finding_id), None)
        if item is None:
            raise WorkflowError(404, "未生成该产物或记录不存在")
    return visual_report_html(data, item)


def revision_visual_report(project_id: str, revision: str) -> str:
    """Port of ``GET .../revisions/{revision}/visual-report`` (HTML with legacy fallback)."""
    return _visual_report_html(project_id, revision, None)


def finding_visual_report(project_id: str, revision: str, finding_id: str) -> str:
    """Port of ``GET .../revisions/{revision}/findings/{finding_id}/visual-report``."""
    return _visual_report_html(project_id, revision, finding_id)


def _visual_report_pdf(project_id: str, revision: str, finding_id: str | None) -> bytes:
    from .report_pdf import visual_report_pdf

    try:
        archive: Path = revision_archive(project_id, revision)
    except ValueError as exc:
        raise WorkflowError(422, str(exc)) from exc
    marker = archive.with_suffix(".json")
    if not marker.is_file():
        raise WorkflowError(404, "版本尚未完成")
    path: Path
    if finding_id is None:
        path = archive.with_suffix(".pdf")
    else:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", finding_id):
            raise WorkflowError(422, "无效缺陷标识")
        path = archive.with_suffix("") / (finding_id + ".pdf")
    if path.is_file():
        return path.read_bytes()
    # Revisions written before native PDF existed: render on demand from persisted JSON.
    data: JsonDict = json.loads(marker.read_text(encoding="utf-8"))
    item: JsonDict | None = None
    if finding_id is not None:
        item = next((entry for entry in data.get("policies", []) if entry.get("finding_id") == finding_id), None)
        if item is None:
            raise WorkflowError(404, "未生成该产物或记录不存在")
    content = visual_report_pdf(data, item)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    except OSError:
        pass
    return content


def revision_visual_report_pdf(project_id: str, revision: str) -> bytes:
    """Port of ``GET .../revisions/{revision}/visual-report.pdf`` (native PDF, legacy fallback)."""
    return _visual_report_pdf(project_id, revision, None)


def finding_visual_report_pdf(project_id: str, revision: str, finding_id: str) -> bytes:
    """Port of ``GET .../revisions/{revision}/findings/{finding_id}/visual-report.pdf``."""
    return _visual_report_pdf(project_id, revision, finding_id)


__all__ = [
    "WorkflowError",
    "finding_artifact",
    "finding_visual_report",
    "finding_visual_report_pdf",
    "generate_patch",
    "list_revisions",
    "revision_download",
    "revision_report",
    "revision_visual_report",
    "revision_visual_report_pdf",
    "scan_code",
]
