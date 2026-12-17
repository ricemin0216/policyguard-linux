"""Build the current operating system's standalone distribution."""

import subprocess
import sys
import os
import argparse
from pathlib import Path

from make_zip import ROOT, package, package_onefile, package_source, platform_tag


def find_scanner_core(explicit: Path | None = None) -> Path | None:
    if explicit:
        return explicit.resolve() if explicit.is_file() else None
    configured = os.environ.get("POLICY_GUARD_SEMGREP_CORE")
    if configured and Path(configured).is_file():
        return Path(configured).resolve()
    names = ("semgrep-core.exe", "semgrep-core")
    bases = [ROOT / "build" / "scanner-runtime" / "semgrep" / "bin",
             ROOT / ".venv-scanner" / "Lib" / "site-packages" / "semgrep" / "bin"]
    bases.extend(ROOT.glob(".venv-scanner/lib/python*/site-packages/semgrep/bin"))
    for base in bases:
        for name in names:
            candidate = base / name
            if candidate.is_file():
                return candidate.resolve()
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="在当前系统原生构建 Policy Guard")
    parser.add_argument("--onefile", action="store_true", help="生成单个可执行文件（Windows 为 .exe）")
    parser.add_argument("--scanner-core", type=Path, help="要随包内置的本机 semgrep-core 可执行文件")
    args = parser.parse_args()
    tag = platform_tag()
    layout = "onefile" if args.onefile else "onedir"
    dist = ROOT / "dist" / tag / "onefile" if args.onefile else ROOT / "dist" / tag
    work = ROOT / "build" / tag / layout
    env = os.environ.copy()
    env["PYINSTALLER_CONFIG_DIR"] = str(ROOT / "build" / "pyinstaller-cache" / tag)
    env["POLICY_GUARD_ONEFILE"] = "1" if args.onefile else "0"
    scanner_core = find_scanner_core(args.scanner_core)
    if args.scanner_core and scanner_core is None:
        parser.error(f"扫描器不存在: {args.scanner_core}")
    if (ROOT / "rules" / "scanning.yml").exists() and scanner_core is None:
        parser.error("缺少本机 Semgrep CE 扫描引擎；请先安装到 .venv-scanner，或用 --scanner-core 指定路径")
    if scanner_core:
        env["POLICY_GUARD_SEMGREP_CORE"] = str(scanner_core)
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", str(ROOT / "packaging" / "policy_guard.spec"),
         "--noconfirm", "--clean", "--distpath", str(dist), "--workpath", str(work)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    if args.onefile:
        executable = dist / ("policy-guard.exe" if tag.startswith("win") else "policy-guard")
        standalone, archive = package_onefile(executable, tag)
        print(f"单文件程序: {standalone}")
        print(f"交付包: {archive}")
    else:
        print(f"交付包: {package(dist / 'policy-guard', tag)}")
    print(f"源码包: {package_source()}")


if __name__ == "__main__":
    main()
