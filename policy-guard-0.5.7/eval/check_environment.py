"""Report local test/build dependencies separately from native product runtimes."""

import argparse
import importlib.metadata
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path


def inspect_environment() -> dict:
    packages = {}
    for name in ("fastapi", "uvicorn", "pydantic", "httpx", "pytest", "python-docx", "python-multipart", "pyinstaller"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    tools = {name: shutil.which(name) for name in ("node", "docker", "apisix", "modsecurity")}
    developer_tools = None
    if sys.platform == "darwin":
        result = subprocess.run(["/usr/bin/xcode-select", "-p"], text=True, capture_output=True)
        developer_tools = result.stdout.strip() if result.returncode == 0 else None
    from app.scanning import discover_core
    from app.core.paths import project_root
    scanner_core = discover_core()
    rules = project_root() / "rules" / "scanning.yml"
    return {
        "platform": platform.platform(), "python": sys.version, "executable": sys.executable,
        "python_packages": packages, "commands_on_path": tools,
        "macos_command_line_tools": developer_tools,
        "python_test_environment_ready": all(packages.values()),
        "scanner_core": str(scanner_core) if scanner_core else None,
        "local_scanning_ready": scanner_core is not None and rules.is_file(),
        "native_product_validation": "requires the target ModSecurity/APISIX service and a Java/PHP application with compatible OpenRASP agent",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    result = inspect_environment()
    content = json.dumps(result, ensure_ascii=False, indent=2)
    print(content)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(content, encoding="utf-8")
    raise SystemExit(0 if result["python_test_environment_ready"] else 1)
