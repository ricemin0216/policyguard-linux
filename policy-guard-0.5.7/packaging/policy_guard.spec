# -*- mode: python ; coding: utf-8 -*-
# 构建: pyinstaller packaging/policy_guard.spec --noconfirm
from pathlib import Path
import os

from PyInstaller.utils.hooks import collect_all, collect_data_files

PROJECT_ROOT = Path(SPECPATH).resolve().parent

datas = [(str(PROJECT_ROOT / "samples"), "samples")]
for resource in ("app/static", "rules"):
    resource_path = PROJECT_ROOT / resource
    if resource_path.exists():
        datas.append((str(resource_path), resource))
datas += collect_data_files("docx")
hiddenimports = []
binaries = []
scanner_core = os.environ.get("POLICY_GUARD_SEMGREP_CORE")
if scanner_core:
    core_path = Path(scanner_core)
    binaries.append((scanner_core, "scanner"))
    libraries = core_path.parent / "libs"
    if libraries.is_dir():
        for library in libraries.rglob("*"):
            if library.is_file():
                binaries.append((str(library), str(Path("scanner/libs") / library.parent.relative_to(libraries))))
    for library in core_path.parent.glob("*.dll"):
        binaries.append((str(library), "scanner"))
    import certifi
    datas.append((certifi.where(), "scanner"))
scanner_notices = PROJECT_ROOT / "packaging" / "third-party"
if scanner_notices.exists():
    datas.append((str(scanner_notices), "third-party"))

for pkg in ("uvicorn", "anyio"):
    d, b, h = collect_all(pkg)
    datas += d
    hiddenimports += h

a = Analysis(
    [str(PROJECT_ROOT / "app" / "launcher.py")],
    pathex=[str(PROJECT_ROOT)],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    runtime_hooks=[],
    excludes=["tests", "eval", "PIL"],
    noarchive=False,
)

pyz = PYZ(a.pure)

if os.environ.get("POLICY_GUARD_ONEFILE") == "1":
    exe = EXE(
        pyz, a.scripts, a.binaries, a.datas, [],
        name="policy-guard", console=True, icon=None, strip=False, upx=False,
    )
else:
    exe = EXE(
        pyz, a.scripts, [], exclude_binaries=True,
        name="policy-guard", console=True, icon=None,
    )
    coll = COLLECT(
        exe, a.binaries, a.datas,
        strip=False, upx=False, name="policy-guard",
    )
