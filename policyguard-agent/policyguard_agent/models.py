"""Defect input validation, task outcomes and run summaries."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from .type_aliases import JsonDict

_FIELD_ALIASES = {
    "defectId": ("defectId", "defect_id", "id"),
    "filePath": ("filePath", "file_path", "file", "path"),
    "lineNum": ("lineNum", "line_num", "line", "lineNumber"),
    "ruleName": ("ruleName", "rule_name", "rule", "type", "vuln_type"),
    "cweId": ("cweId", "cwe_id", "cwe"),
    "severity": ("severity", "levelName", "level_name"),
}

_ABS_WINDOWS = re.compile(r"^[A-Za-z]:")


def normalize_source_path(raw: object) -> str:
    """Normalize to a POSIX path relative to the ZIP root; reject escapes."""
    if not isinstance(raw, str):
        raise ValueError("filePath must be a string")
    path = raw.replace("\\", "/").strip()
    if not path:
        raise ValueError("filePath must not be blank")
    if "\x00" in path:
        raise ValueError("filePath contains a NUL byte")
    while path.startswith("./"):
        path = path[2:]
    if path.startswith("/") or _ABS_WINDOWS.match(path):
        raise ValueError("filePath must be relative to the ZIP root")
    parts = [part for part in path.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ValueError("filePath must not contain '..'")
    if not parts:
        raise ValueError("filePath must not be blank")
    return "/".join(parts)


@dataclass(frozen=True)
class Defect:
    defect_id: str
    file_path: str
    line_num: int
    rule_name: str
    cwe_id: str | None = None
    severity: str | None = None

    @classmethod
    def from_mapping(cls, raw: JsonDict) -> "Defect":
        if not isinstance(raw, dict):
            raise ValueError("defect entry must be an object")
        values: dict[str, object] = {}
        for target, aliases in _FIELD_ALIASES.items():
            for alias in aliases:
                if alias in raw and raw[alias] is not None:
                    values[target] = raw[alias]
                    break
        missing = [name for name in ("defectId", "filePath", "lineNum", "ruleName") if name not in values]
        if missing:
            raise ValueError("missing required field(s): " + ", ".join(missing))
        defect_id = str(values["defectId"]).strip()
        rule_name = str(values["ruleName"]).strip()
        if not defect_id:
            raise ValueError("defectId must not be blank")
        if not rule_name:
            raise ValueError("ruleName must not be blank")
        line = values["lineNum"]
        if isinstance(line, bool) or not isinstance(line, int):
            if isinstance(line, str) and line.strip().isdigit():
                line = int(line.strip())
            else:
                raise ValueError(f"lineNum must be a positive integer, got {line!r}")
        if line < 1:
            raise ValueError("lineNum must be >= 1")
        cwe = values.get("cweId")
        cwe_id = str(cwe).strip() if cwe is not None else None
        if cwe_id == "":
            cwe_id = None
        severity = values.get("severity")
        severity_text = str(severity).strip() if severity is not None else None
        return cls(
            defect_id=defect_id,
            file_path=normalize_source_path(values["filePath"]),
            line_num=line,
            rule_name=rule_name,
            cwe_id=cwe_id,
            severity=severity_text,
        )

    def to_payload(self) -> JsonDict:
        payload: JsonDict = {
            "defectId": self.defect_id,
            "filePath": self.file_path,
            "lineNum": self.line_num,
            "ruleName": self.rule_name,
        }
        if self.cwe_id:
            payload["cweId"] = self.cwe_id
        if self.severity:
            payload["levelName"] = self.severity
        return payload

    def canonical(self) -> str:
        return "\x1f".join(
            [self.defect_id, self.file_path, str(self.line_num), self.rule_name, self.cwe_id or ""]
        )


def _entries_from_json(data: object) -> list[JsonDict]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("defects", "items", "data"):
            value = data.get(key)
            if isinstance(value, list):
                return value
        return [data]
    raise ValueError("defect JSON must be an object or a list of objects")


def load_defects(path: str | Path) -> list[Defect]:
    """Load defects from JSON, JSONL, or a directory of JSON files."""
    root = Path(path)
    if not root.exists():
        raise FileNotFoundError(f"defect source not found: {root}")
    raws: list[JsonDict] = []
    files: Iterable[Path]
    if root.is_dir():
        files = sorted(p for p in root.iterdir() if p.suffix.lower() in (".json", ".jsonl", ".ndjson"))
    else:
        files = [root]
    for file in files:
        text = file.read_text(encoding="utf-8-sig")
        if file.suffix.lower() in (".jsonl", ".ndjson"):
            for line_no, line in enumerate(text.splitlines(), 1):
                if line.strip():
                    try:
                        raws.append(json.loads(line))
                    except json.JSONDecodeError as exc:
                        raise ValueError(f"{file.name}:{line_no}: invalid JSON ({exc})") from exc
        else:
            data = json.loads(text)
            raws.extend(_entries_from_json(data))
    defects: list[Defect] = []
    seen: dict[str, Defect] = {}
    for index, raw in enumerate(raws, 1):
        try:
            defect = Defect.from_mapping(raw)
        except ValueError as exc:
            raise ValueError(f"defect #{index}: {exc}") from exc
        if defect.defect_id in seen:
            if seen[defect.defect_id] == defect:
                continue
            raise ValueError(f"duplicate defectId with different content: {defect.defect_id}")
        seen[defect.defect_id] = defect
        defects.append(defect)
    if not defects:
        raise ValueError(f"no defects found in {root}")
    return defects


@dataclass
class TaskOutcome:
    defect: Defect
    task_id: str | None = None
    status: str = "PENDING"  # SUCCESS | TEMPLATE | FAILED | CANCELED | TIMEOUT | ERROR | AWAITING_APPROVAL
    generation_status: str | None = None
    deployable: bool | None = None
    missing_fields: list[str] = field(default_factory=list)
    validation: JsonDict = field(default_factory=dict)
    products: list[JsonDict] = field(default_factory=list)
    package_dir: str | None = None
    report_path: str | None = None
    visual_report_path: str | None = None
    visual_report_pdf_path: str | None = None
    attempts: int = 0
    error_message: str = ""
    error_kind: str = ""
    suggestion: str = ""
    reused: bool = False
    approval_required: bool = False

    def to_dict(self) -> JsonDict:
        result: JsonDict = {
            "defectId": self.defect.defect_id,
            "filePath": self.defect.file_path,
            "lineNum": self.defect.line_num,
            "ruleName": self.defect.rule_name,
            "cweId": self.defect.cwe_id,
            "taskId": self.task_id,
            "status": self.status,
            "generationStatus": self.generation_status,
            "deployable": self.deployable,
            "missingFields": self.missing_fields,
            "validation": self.validation,
            "products": self.products,
            "packageDir": self.package_dir,
            "reportPath": self.report_path,
            "visualReportPath": self.visual_report_path,
            "visualReportPdfPath": self.visual_report_pdf_path,
            "attempts": self.attempts,
            "error": self.error_message,
            "errorKind": self.error_kind,
            "suggestion": self.suggestion,
            "reused": self.reused,
            "approvalRequired": self.approval_required,
        }
        return result

    @classmethod
    def from_dict(cls, defect: "Defect", data: JsonDict) -> "TaskOutcome":
        return cls(
            defect=defect,
            task_id=data.get("taskId"),
            status=data.get("status", "ERROR"),
            generation_status=data.get("generationStatus"),
            deployable=data.get("deployable"),
            missing_fields=list(data.get("missingFields") or []),
            validation=dict(data.get("validation") or {}),
            products=list(data.get("products") or []),
            package_dir=data.get("packageDir"),
            report_path=data.get("reportPath"),
            visual_report_path=data.get("visualReportPath"),
            visual_report_pdf_path=data.get("visualReportPdfPath"),
            attempts=int(data.get("attempts") or 0),
            error_message=data.get("error") or "",
            error_kind=data.get("errorKind") or "",
            suggestion=data.get("suggestion") or "",
            reused=True,
            approval_required=bool(data.get("approvalRequired")),
        )


@dataclass
class RunSummary:
    run_id: str
    project_id: str
    source_zip: str
    source_sha256: str
    base_url: str
    run_dir: str
    started_at: str
    finished_at: str = ""
    upload: JsonDict = field(default_factory=dict)
    outcomes: list[TaskOutcome] = field(default_factory=list)
    counts: JsonDict = field(default_factory=dict)
    config: JsonDict = field(default_factory=dict)

    def finalize(self) -> None:
        counts: JsonDict = {}
        for outcome in self.outcomes:
            counts[outcome.status] = counts.get(outcome.status, 0) + 1
        counts["total"] = len(self.outcomes)
        counts["reused"] = sum(1 for item in self.outcomes if item.reused)
        self.counts = counts

    def to_dict(self) -> JsonDict:
        result: JsonDict = {
            "runId": self.run_id,
            "projectId": self.project_id,
            "sourceZip": self.source_zip,
            "sourceSha256": self.source_sha256,
            "baseUrl": self.base_url,
            "runDir": self.run_dir,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
            "upload": self.upload,
            "counts": self.counts,
            "config": self.config,
            "outcomes": [outcome.to_dict() for outcome in self.outcomes],
        }
        return result
