"""Offline source scanning and draft virtual-patch versioning endpoints."""

from tempfile import TemporaryDirectory
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from app.core.patch_reports import REPORT_FILENAME
from app.core.visual_report import VISUAL_REPORT_FILENAME, visual_report_html

from app.core.code_workflow import (MAX_DESCRIPTION, MAX_FILE, MAX_UPLOAD, create_revision,
                                    parse_description, parse_vulnerability_json, protection_history, read_scan,
                                    revision_archive, revisions, save_scan, vulnerability_json_scan)

router = APIRouter(prefix="/api/v1/code", tags=["code-scanning"])


@router.post("/scan")
async def scan_code(request: Request) -> dict:
    from starlette.datastructures import UploadFile as FormUpload
    from app.core.upload_contract import unpack_batch, validate_description
    from app.core.target_binding import resolve_target, bind_vulnerability

    # No file-count cap; the byte budget applies to the complete batch.
    async with request.form(max_files=float("inf")) as form:
        files = form.getlist("files") + form.getlist("file")
        if not files or any(not isinstance(f, FormUpload) for f in files):
            raise HTTPException(422, "请选择源码、ZIP 或漏洞 JSON 文件")
        documents = form.getlist("description_file")
        if len(documents) > 1:
            raise HTTPException(422, "每批代码只关联一份说明文件")
        description_file = documents[0] if documents else None
        name = str(form.get("project_name", "")).strip()
        target_text = str(form.get("target_base_url", "")).strip()
        sources: list[tuple[str, Path]] = []
        records = []
        total = 0
        try:
            with TemporaryDirectory(prefix="policy-guard-upload-") as upload_tmp:
                upload_dir = Path(upload_tmp)
                for index, file in enumerate(files):
                    filename = file.filename or "source.zip"
                    if filename.lower().endswith(".json"):
                        content = await file.read(min(MAX_FILE, MAX_UPLOAD - total) + 1)
                        total += len(content)
                        if total > MAX_UPLOAD:
                            raise ValueError("本批上传文件总大小超过允许上限")
                        records.append((filename, parse_vulnerability_json(content, filename)))
                        continue
                    destination = upload_dir / f"upload-{index}.bin"
                    with destination.open("wb") as stream:
                        while True:
                            chunk = await file.read(1024 * 1024)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > MAX_UPLOAD:
                                raise ValueError("本批上传文件总大小超过允许上限")
                            stream.write(chunk)
                    sources.append((filename, destination))
                description = None
                if sources:
                    if not isinstance(description_file, FormUpload) or not description_file.filename:
                        raise ValueError("上传源码或 ZIP 时必须提供代码说明文件，包含路径、漏洞类型和行号")
                    description = parse_description(await description_file.read(MAX_DESCRIPTION + 1), description_file.filename)
                    from app.scanning import ScannerError, scan_directory
                    with TemporaryDirectory(prefix="policy-guard-source-") as temporary:
                        folder = Path(temporary)

                        def _unpack_and_validate() -> int:
                            unpacked = unpack_batch(sources, folder)
                            description["locations"] = validate_description(description, folder)
                            return unpacked

                        count = await run_in_threadpool(_unpack_and_validate)
                        try:
                            result = await run_in_threadpool(scan_directory, folder, description)
                        except ScannerError as exc:
                            raise HTTPException(503, {"code": exc.code, "message": str(exc)}) from exc
                        from app.core.source_context import attach_contexts
                        await run_in_threadpool(attach_contexts, folder, result.get("findings", []))
                    result["uploaded_source_files"] = count
                    target, target_status = resolve_target(target_text)
                else:
                    if description_file is not None:
                        raise ValueError("漏洞 JSON 输入使用其自身描述，无需代码说明文件")
                    result = {"engine": "confirmed-vulnerability-json", "findings": [], "warnings": []}
                    target = ""
                    target_status = "placeholder"
            for filename, vuln in records:
                member = vulnerability_json_scan(vuln, filename)
                if target_text:
                    origin, _ = resolve_target(target_text)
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
                name = name or records[0][1].vuln_id
            elif records:
                result["input_type"] = "mixed"
            result["target_status"] = target_status
            result["description_document"] = description
            result["uploaded_files"] = [f.filename for f in files]
            if not name or len(name) > 100:
                raise ValueError("项目名称须为 1 到 100 个字符")
            saved = save_scan(name, target, result)
            if saved["findings"] and str(form.get("auto_generate", "true")).lower() != "false":
                try:
                    saved["generation"] = await run_in_threadpool(
                        create_revision, saved, [f["finding_id"] for f in saved["findings"]], {}, 72, None)
                except OSError:
                    saved["generation_error"] = {"code": "STORAGE_ERROR", "message": "扫描结果已保存，但报告写入失败，请检查磁盘空间后重新生成"}
            return saved
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc


class RouteOverride(BaseModel):
    path: str = Field(default="", max_length=400)
    method: str = "*"


class PatchRequest(BaseModel):
    scan_id: str
    selected_finding_ids: list[str] = Field(min_length=1)
    route_overrides: dict[str, RouteOverride] = Field(default_factory=dict)
    ttl_hours: int = Field(default=72, ge=1, le=168)
    existing_revision: str | None = None
    target_base_url: str | None = None


@router.post("/patches")
def generate_patch(req: PatchRequest) -> dict:
    try:
        scan = read_scan(req.scan_id)
        if req.target_base_url is not None:
            from app.core.target_binding import resolve_target, bind_vulnerability
            from app.models.vuln import VulnRecord
            scan["target_base_url"], scan["target_status"] = resolve_target(req.target_base_url)
            for finding in scan["findings"]:
                if finding.get("vuln"):
                    finding["vuln"] = bind_vulnerability(VulnRecord.model_validate(finding["vuln"]), scan["target_base_url"]).model_dump(mode="json")
                    finding["target_status"] = scan["target_status"]
        return create_revision(scan, req.selected_finding_ids,
                               {k: v.model_dump() for k, v in req.route_overrides.items()},
                               req.ttl_hours, req.existing_revision)
    except FileNotFoundError as exc:
        raise HTTPException(404, "扫描记录不存在") from exc
    except FileExistsError as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    except OSError as exc:
        raise HTTPException(503, "无法保存生成结果，请检查磁盘空间和数据目录权限后重试") from exc


@router.get("/projects/{project_id}/revisions")
def list_revisions(project_id: str) -> dict:
    try:
        return {"revisions": revisions(project_id), "records": protection_history(project_id)}
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@router.get("/projects/{project_id}/revisions/{revision}/download")
def download_revision(project_id: str, revision: str) -> FileResponse:
    try:
        path = revision_archive(project_id, revision)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    import json
    marker = path.with_suffix(".json")
    if not marker.is_file() or not json.loads(marker.read_text(encoding="utf-8")).get("download_url"):
        raise HTTPException(404, "本次未生成可下载的合并配置包")
    if not path.is_file():
        raise HTTPException(404, "策略包不存在")
    return FileResponse(path, media_type="application/zip", filename=f"policy-guard-{revision}.zip")


def _asset(project_id: str, revision: str, finding_id: str | None, suffix: str) -> Path:
    from pathlib import Path
    import re
    archive = revision_archive(project_id, revision)
    if not archive.with_suffix(".json").is_file():
        raise HTTPException(404, "版本尚未完成")
    if finding_id is None:
        path = archive.with_suffix(suffix)
    else:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", finding_id):
            raise HTTPException(422, "无效缺陷标识")
        path = archive.with_suffix("") / (finding_id + suffix)
    if not path.is_file():
        raise HTTPException(404, "未生成该产物或记录不存在")
    return path


@router.get("/projects/{project_id}/revisions/{revision}/report")
def download_report(project_id: str, revision: str):
    try:
        path = _asset(project_id, revision, None, ".md")
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return FileResponse(path, media_type="text/markdown; charset=utf-8", filename=REPORT_FILENAME)


def _visual_report_html(project_id: str, revision: str, finding_id: str | None) -> str:
    import json
    import re
    try:
        archive = revision_archive(project_id, revision)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    marker = archive.with_suffix(".json")
    if not marker.is_file():
        raise HTTPException(404, "版本尚未完成")
    path: Path
    if finding_id is None:
        path = archive.with_suffix(".html")
    else:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", finding_id):
            raise HTTPException(422, "无效缺陷标识")
        path = archive.with_suffix("") / (finding_id + ".html")
    if path.is_file():
        return path.read_text(encoding="utf-8")
    # Revisions written before the visual report existed: render on demand from persisted JSON.
    data = json.loads(marker.read_text(encoding="utf-8"))
    item = None
    if finding_id is not None:
        item = next((entry for entry in data.get("policies", []) if entry.get("finding_id") == finding_id), None)
        if item is None:
            raise HTTPException(404, "未生成该产物或记录不存在")
    return visual_report_html(data, item)


def _visual_headers() -> dict[str, str]:
    from urllib.parse import quote
    return {"Content-Disposition":
            "inline; filename=\"visual-report.html\"; filename*=UTF-8''" + quote(VISUAL_REPORT_FILENAME)}


@router.get("/projects/{project_id}/revisions/{revision}/visual-report")
def download_visual_report(project_id: str, revision: str) -> HTMLResponse:
    return HTMLResponse(_visual_report_html(project_id, revision, None), headers=_visual_headers())


@router.get("/projects/{project_id}/revisions/{revision}/findings/{finding_id}/{artifact}")
def download_finding(project_id: str, revision: str, finding_id: str, artifact: str):
    if artifact == "visual-report":
        return HTMLResponse(_visual_report_html(project_id, revision, finding_id), headers=_visual_headers())
    if artifact not in {"report", "download"}:
        raise HTTPException(404, "产物不存在")
    try:
        path = _asset(project_id, revision, finding_id, ".md" if artifact == "report" else ".zip")
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return FileResponse(path, filename=REPORT_FILENAME if artifact == "report" else path.name)
