"""Safe extraction and inspection of PolicyGuard task packages."""

from __future__ import annotations

import json
import logging
import shutil
import zipfile
from pathlib import Path, PurePosixPath

from policyguard_engine.core.visual_report import VISUAL_REPORT_FILENAME

from .type_aliases import JsonDict

MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 5000
REPORT_EXCERPT_CHARS = 4000

logger = logging.getLogger(__name__)


class PackageError(ValueError):
    pass


def _safe_member(name: str) -> str:
    pure = PurePosixPath(name.replace("\\", "/"))
    if pure.is_absolute() or any(part == ".." for part in pure.parts):
        raise PackageError(f"unsafe path in package: {name!r}")
    parts = [part for part in pure.parts if part not in ("", ".")]
    if not parts:
        raise PackageError(f"empty path in package: {name!r}")
    return "/".join(parts)


def safe_extract(zip_path: str | Path, dest_dir: str | Path) -> Path:
    """Extract a PolicyGuard package without path traversal or zip bombs."""
    source = Path(zip_path)
    dest = Path(dest_dir)
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)
    total = 0
    with zipfile.ZipFile(source) as archive:
        members = archive.infolist()
        if len(members) > MAX_MEMBERS:
            raise PackageError(f"package has too many members: {len(members)}")
        for info in members:
            if info.is_dir():
                continue
            relative = _safe_member(info.filename)
            total += info.file_size
            if total > MAX_TOTAL_BYTES:
                raise PackageError("package expands beyond the byte budget")
            target = dest.joinpath(*relative.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)
    return dest


def _read_text(path: Path, limit: int | None = None) -> str:
    raw = path.read_bytes()
    if limit is not None:
        raw = raw[: limit * 4]
    for encoding in ("utf-8-sig", "utf-8", "gb18030"):
        try:
            text = raw.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw.decode("utf-8", errors="replace")
    return text if limit is None else text[:limit]


def _find_one(root: Path, names: tuple[str, ...], pattern: str | None = None,
              listing: list[Path] | None = None) -> Path | None:
    for name in names:
        candidate = root / name
        if candidate.is_file():
            return candidate
    if pattern:
        matches = sorted(root.rglob(pattern)) if listing is None else [path for path in listing if path.match(pattern)]
        if matches:
            return matches[0]
    return None


def _detect_products(root: Path, manifest: object, listing: list[Path] | None = None) -> list[str]:
    products: set[str] = set()
    if isinstance(manifest, dict):
        raw = manifest.get("products") or manifest.get("产品")
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, dict):
                    name = item.get("name") or item.get("产品")
                    if name:
                        products.add(str(name))
                elif item:
                    products.add(str(item))
    files = [path for path in root.rglob("*") if path.is_file()] if listing is None else listing
    for path in files:
        parts = {part.lower() for part in path.relative_to(root).parts[:-1]}
        name = path.name.lower()
        if "waf" in parts or "modsecurity" in name:
            products.add("modsecurity")
        if "gateway" in parts or "apisix" in name:
            products.add("apisix")
        if "rasp" in parts or "openrasp" in name:
            products.add("openrasp")
    return sorted(products)


def inspect_package(package_dir: str | Path) -> JsonDict:
    from .report_pdf import VISUAL_REPORT_PDF_FILENAME

    root = Path(package_dir)
    if not root.is_dir():
        raise PackageError(f"package directory not found: {root}")
    entries = sorted(root.rglob("*"))
    files_listing = [path for path in entries if path.is_file()]
    files = []
    total_size = 0
    for path in files_listing:
        size = path.stat().st_size
        total_size += size
        files.append({"path": path.relative_to(root).as_posix(), "size": size})
    manifest_path = _find_one(root, ("配置包清单.json", "清单.json", "manifest.json"), "*清单*.json", entries)
    manifest = None
    if manifest_path:
        try:
            manifest = json.loads(_read_text(manifest_path))
        except (ValueError, OSError):
            manifest = None
    report_path = _find_one(root, ("防护报告.md",), "*.md", entries)
    visual_report_path = _find_one(root, (VISUAL_REPORT_FILENAME, "visual-report.html"), "*.html", entries)
    visual_report_pdf_path = _find_one(root, (VISUAL_REPORT_PDF_FILENAME, "visual-report.pdf"), "*.pdf", entries)
    instructions_path = _find_one(
        root, ("临时防护配置使用说明.txt", "使用说明.txt", "README.txt"), "*使用说明*.txt", entries
    )
    templates = sorted(str(p.relative_to(root).as_posix()) for p in entries if p.match("*.template.txt"))
    report_text = _read_text(report_path, REPORT_EXCERPT_CHARS) if report_path else ""
    return {
        "packageDir": str(root),
        "files": files[:200],
        "fileCount": len(files),
        "totalBytes": total_size,
        "manifest": manifest,
        "reportPath": str(report_path) if report_path else None,
        "reportExcerpt": report_text,
        "visualReportPath": str(visual_report_path) if visual_report_path else None,
        "visualReportPdfPath": str(visual_report_pdf_path) if visual_report_pdf_path else None,
        "instructionsPath": str(instructions_path) if instructions_path else None,
        "templateFiles": templates,
        "products": _detect_products(root, manifest, files_listing),
        "deployableHint": not templates,
    }


def _report_data_from(manifest: JsonDict, policies: list[object]) -> JsonDict | None:
    entries = [item for item in policies if isinstance(item, dict)]
    if not entries:
        return None
    data: JsonDict = {key: value for key, value in manifest.items() if key not in {"漏洞信息", "验证说明"}}
    raw_warnings = manifest.get("验证说明")
    data["warnings"] = [str(note) for note in raw_warnings] if isinstance(raw_warnings, list) else []
    data["policies"] = entries
    data["findings_count"] = len(entries)
    return data


def package_visual_report_data(package_dir: str | Path) -> JsonDict | None:
    """Rebuild the visual-report input from an extracted package (manifest + policies)."""
    root = Path(package_dir)
    manifest_path = _find_one(root, ("配置包清单.json", "清单.json", "manifest.json"), "*清单*.json")
    policies_path = _find_one(root, ("防护策略.json",))
    if manifest_path is None or policies_path is None:
        return None
    try:
        manifest = json.loads(_read_text(manifest_path))
        policies = json.loads(_read_text(policies_path))
    except (ValueError, OSError):
        return None
    if not isinstance(manifest, dict) or not isinstance(policies, list):
        return None
    return _report_data_from(manifest, policies)


def write_package_pdf(package_dir: str | Path) -> Path | None:
    """Write ``防护报告.pdf`` (native Agent PDF) into an extracted package directory."""
    data = package_visual_report_data(package_dir)
    if data is None:
        return None
    from .report_pdf import VISUAL_REPORT_PDF_FILENAME, visual_report_pdf

    target = Path(package_dir) / VISUAL_REPORT_PDF_FILENAME
    target.write_bytes(visual_report_pdf(data))
    return target


def augment_package_zip(zip_path: str | Path) -> bool:
    """Add ``防护报告.pdf`` to a package ZIP that has manifest+policies but no native PDF."""
    from .report_pdf import VISUAL_REPORT_PDF_FILENAME, visual_report_pdf

    source = Path(zip_path)
    if not source.is_file():
        return False
    try:
        with zipfile.ZipFile(source) as archive:
            names = archive.namelist()
            if VISUAL_REPORT_PDF_FILENAME in names:
                return False
            manifest_name = next(
                (name for name in names if PurePosixPath(name).name in ("配置包清单.json", "清单.json", "manifest.json")),
                None,
            )
            policies_name = next(
                (name for name in names if PurePosixPath(name).name == "防护策略.json"), None
            )
            if manifest_name is None or policies_name is None:
                return False
            manifest = json.loads(archive.read(manifest_name).decode("utf-8-sig"))
            policies = json.loads(archive.read(policies_name).decode("utf-8-sig"))
            entries = [(info, archive.read(info)) for info in archive.infolist()]
    except (OSError, ValueError, KeyError, zipfile.BadZipFile):
        return False
    if not isinstance(manifest, dict) or not isinstance(policies, list):
        return False
    data = _report_data_from(manifest, policies)
    if data is None:
        return False
    try:
        content = visual_report_pdf(data)
    except Exception as exc:
        logger.warning("package PDF render failed for %s: %s", source, exc)
        return False
    temporary = source.with_suffix(source.suffix + ".pdf.tmp")
    try:
        with zipfile.ZipFile(temporary, "w", zipfile.ZIP_DEFLATED) as archive:
            for info, payload in entries:
                archive.writestr(info, payload)
            archive.writestr(VISUAL_REPORT_PDF_FILENAME, content)
        temporary.replace(source)
    except OSError as exc:
        temporary.unlink(missing_ok=True)
        logger.warning("package PDF append failed for %s: %s", source, exc)
        return False
    return True


def summary_text(info: JsonDict) -> str:
    lines = [
        f"包目录: {info['packageDir']}",
        f"文件数: {info['fileCount']}，总大小: {info['totalBytes']} 字节",
        f"产品: {', '.join(info['products']) or '未识别'}",
        f"待绑定模板: {len(info['templateFiles'])} 个",
    ]
    if info.get("visualReportPath"):
        lines.append(f"可视化报告: {info['visualReportPath']}（PPT 风格 HTML）")
    if info.get("visualReportPdfPath"):
        lines.append(f"PDF 报告: {info['visualReportPdfPath']}（Agent 原生 PDF，可在 harness 内直接打开/下载）")
    if info.get("reportExcerpt"):
        lines.append("报告摘要:")
        lines.append(info["reportExcerpt"][:1200])
    return "\n".join(lines)
