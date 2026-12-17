"""Local static source scan: wraps the vendored engine scanner (findings stay candidates)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from policyguard_engine.core import code_workflow
from policyguard_engine.scanning import scan_directory


def scan_source(source: str | Path, description: str | Path | None = None,
                output: str | Path | None = None) -> dict:
    """Scan a source ZIP or directory with bundled rules; returns findings + warnings."""
    src = Path(source)
    if not src.exists():
        raise FileNotFoundError(f"source not found: {src}")
    description_obj = None
    if description:
        desc = Path(description)
        if not desc.is_file():
            raise FileNotFoundError(f"description not found: {desc}")
        description_obj = code_workflow.parse_description(desc.read_bytes(), desc.name)
    if src.is_dir():
        result = scan_directory(src, description=description_obj)
    else:
        if src.suffix.lower() != ".zip":
            raise ValueError("source must be a ZIP archive or a directory")
        with tempfile.TemporaryDirectory(prefix="pg-scan-") as tmp:
            code_workflow.unpack_sources(src.read_bytes(), src.name, Path(tmp))
            result = scan_directory(Path(tmp), description=description_obj)
    result["source"] = str(src)
    if output:
        target = Path(output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result
