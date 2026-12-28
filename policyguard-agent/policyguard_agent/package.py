"""Safe extraction and inspection of PolicyGuard task packages."""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path, PurePosixPath

from policyguard_engine.core.visual_report import VISUAL_REPORT_FILENAME

from .type_aliases import JsonDict

MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_MEMBERS = 5000
REPORT_EXCERPT_CHARS = 4000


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


def _find_one(root: Path, names: tuple[str, ...], pattern: str | None = None) -> Path | None:
    for name in names:
        candidate = root / name
        if candidate.is_file():
            return candidate
    if pattern:
        matches = sorted(root.rglob(pattern))
        if matches:
            return matches[0]
    return None


def _detect_products(root: Path, manifest: object) -> list[str]:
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
    for path in root.rglob("*"):
        if not path.is_file():
            continue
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
    root = Path(package_dir)
    if not root.is_dir():
        raise PackageError(f"package directory not found: {root}")
    files = []
    total_size = 0
    for path in sorted(root.rglob("*")):
        if path.is_file():
            size = path.stat().st_size
            total_size += size
            files.append({"path": path.relative_to(root).as_posix(), "size": size})
    manifest_path = _find_one(root, ("配置包清单.json", "清单.json", "manifest.json"), "*清单*.json")
    manifest = None
    if manifest_path:
        try:
            manifest = json.loads(_read_text(manifest_path))
        except (ValueError, OSError):
            manifest = None
    report_path = _find_one(root, ("防护报告.md",), "*.md")
    visual_report_path = _find_one(root, (VISUAL_REPORT_FILENAME, "visual-report.html"), "*.html")
    instructions_path = _find_one(
        root, ("临时防护配置使用说明.txt", "使用说明.txt", "README.txt"), "*使用说明*.txt"
    )
    templates = sorted(str(p.relative_to(root).as_posix()) for p in root.rglob("*.template.txt"))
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
        "instructionsPath": str(instructions_path) if instructions_path else None,
        "templateFiles": templates,
        "products": _detect_products(root, manifest),
        "deployableHint": not templates,
    }


def summary_text(info: JsonDict) -> str:
    lines = [
        f"包目录: {info['packageDir']}",
        f"文件数: {info['fileCount']}，总大小: {info['totalBytes']} 字节",
        f"产品: {', '.join(info['products']) or '未识别'}",
        f"待绑定模板: {len(info['templateFiles'])} 个",
    ]
    if info.get("visualReportPath"):
        lines.append(f"可视化报告: {info['visualReportPath']}（PPT 风格 HTML，可打印/导出 PDF）")
    if info.get("reportExcerpt"):
        lines.append("报告摘要:")
        lines.append(info["reportExcerpt"][:1200])
    return "\n".join(lines)
