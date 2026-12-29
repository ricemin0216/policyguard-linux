"""Local static source scan: wraps the vendored engine scanner (findings stay candidates)."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from policyguard_engine.core import code_workflow
from policyguard_engine.scanning import scan_directory

from .scan_rules import agent_rule_path
from .type_aliases import JsonDict


def findings_to_defects(result: JsonDict) -> list[JsonDict]:
    """Convert scan findings into the defect list accepted by ``pg-agent run``."""
    defects: list[JsonDict] = []
    for index, finding in enumerate(result.get("findings", []), 1):
        defect = {
            "defectId": f"SCAN-{index:03d}",
            "filePath": finding["file"],
            "lineNum": int(finding["line"]),
            "ruleName": finding["vuln_type"],
        }
        if finding.get("cwe"):
            defect["cweId"] = finding["cwe"]
        defects.append(defect)
    return defects


def scan_source(source: str | Path, description: str | Path | None = None,
                output: str | Path | None = None, defects_out: str | Path | None = None,
                budget: JsonDict | None = None) -> JsonDict:
    """Scan a source ZIP or directory with bundled rules; returns findings + warnings.

    ``defects_out`` writes a defect list (``findings_to_defects``) usable as
    ``pg-agent run --defects`` input.
    """
    src = Path(source)
    if not src.exists():
        raise FileNotFoundError(f"source not found: {src}")
    description_obj = None
    if description:
        desc = Path(description)
        if not desc.is_file():
            raise FileNotFoundError(f"description not found: {desc}")
        description_obj = code_workflow.parse_description(desc.read_bytes(), desc.name)
    result: JsonDict
    with agent_rule_path() as rules:
        if src.is_dir():
            result = scan_directory(src, description=description_obj, rule_path=rules, budget=budget)
        else:
            if src.suffix.lower() != ".zip":
                raise ValueError("source must be a ZIP archive or a directory")
            with tempfile.TemporaryDirectory(prefix="pg-scan-") as tmp:
                code_workflow.unpack_sources(src.read_bytes(), src.name, Path(tmp))
                result = scan_directory(Path(tmp), description=description_obj, rule_path=rules, budget=budget)
    result["source"] = str(src)
    if output:
        target = Path(output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    if defects_out:
        target = Path(defects_out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(findings_to_defects(result), ensure_ascii=False, indent=2), encoding="utf-8"
        )
    return result
