"""Package a native PyInstaller onedir build without changing the other OS build."""

import argparse
import os
import platform
import stat
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
SOURCE_ITEMS = ("app", "rules", "samples", "tests", "eval", "packaging", ".github", "reports", "docs",
                "Dockerfile", "docker-compose.yml", ".dockerignore", "pyproject.toml", "README.md", "验收说明.md", "验收口径与边界.md", ".qoder/skills/expand-samples",
                "lab/policy-inputs", "deploy")


def platform_tag() -> str:
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Windows":
        return "win64" if machine in {"amd64", "x86_64"} else f"windows-{machine}"
    if system == "Darwin":
        return f"macos-{machine}"
    return f"{system.lower()}-{machine}"


def package(onedir: Path, tag: str) -> Path:
    executable = onedir / ("policy-guard.exe" if tag.startswith("win") else "policy-guard")
    if not executable.is_file():
        raise FileNotFoundError(f"构建产物不存在: {executable}")
    archive = ROOT / "dist" / f"policy-guard-{VERSION}-{tag}.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(onedir.rglob("*")):
            if path.is_symlink():
                # Preserve native macOS onedir links when present.
                info = zipfile.ZipInfo(f"policy-guard/{path.relative_to(onedir)}")
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, os.readlink(path))
            elif path.is_file():
                zf.write(path, f"policy-guard/{path.relative_to(onedir)}")
        zf.write(ROOT / "packaging" / "使用说明.txt", "policy-guard/使用说明.txt")
    return archive


def package_source() -> Path:
    archive = ROOT / "dist" / f"policy-guard-{VERSION}-source.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in SOURCE_ITEMS:
            root_item = ROOT / item
            if not root_item.exists():
                continue
            files = sorted(root_item.rglob("*")) if root_item.is_dir() else [root_item]
            for path in files:
                if path.is_file() and "__pycache__" not in path.parts and ".pytest_cache" not in path.parts:
                    zf.write(path, f"policy-guard-{VERSION}-source/{path.relative_to(ROOT)}")
    return archive


def package_onefile(executable: Path, tag: str) -> tuple[Path, Path]:
    """Publish the raw executable and an optional zip with operating notes."""
    import shutil
    suffix = ".exe" if tag.startswith("win") else ""
    standalone = ROOT / "dist" / f"policy-guard-{VERSION}-{tag}{suffix}"
    shutil.copy2(executable, standalone)
    archive = ROOT / "dist" / f"policy-guard-{VERSION}-{tag}-onefile.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(standalone, f"policy-guard{suffix}")
        zf.write(ROOT / "packaging" / "使用说明.txt", "使用说明.txt")
    return standalone, archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default=platform_tag())
    parser.add_argument("--source", action="store_true", help="生成不含构建缓存的源码交接包")
    args = parser.parse_args()
    print(package_source() if args.source else package(ROOT / "dist" / args.tag / "policy-guard", args.tag))
