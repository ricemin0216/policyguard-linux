"""Policy generation, validation, rendering and docx export shared by local API, MCP and CLI."""

from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path

from policyguard_engine.core.generator import generate_policy
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.exporters.docx import build_docx_report
from policyguard_engine.models.policy import Policy, PolicyRule
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.renderers import SUPPORTED_RENDERERS, render_policy

from .type_aliases import JsonDict

DOCX_MEDIA_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
EXPORT_TARGETS = ("all", "abstract", "modsecurity", "openrasp", "apisix")
_UNSAFE_FILENAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def safe_export_filename(filename: str) -> str:
    cleaned = _UNSAFE_FILENAME.sub("_", filename).strip(" .")
    return cleaned or "policy-report.docx"


def _parse_vuln(payload: JsonDict) -> VulnRecord:
    raw_vuln = payload.get("vuln")
    if not isinstance(raw_vuln, dict):
        raise ValueError("缺少 vuln 对象（VulnRecord JSON）")
    return VulnRecord.model_validate(raw_vuln)


def _parse_targets(payload: JsonDict) -> list[str]:
    raw = payload.get("targets")
    if raw is None:
        return ["abstract"]
    if not isinstance(raw, list) or not raw:
        raise ValueError("targets 必须是非空数组")
    targets: list[str] = []
    for item in raw:
        if not isinstance(item, str) or item not in EXPORT_TARGETS:
            raise ValueError(f"不支持的渲染目标: {item!r}，可选: {', '.join(EXPORT_TARGETS)}")
        targets.append(item)
    if "all" in targets:
        return list(SUPPORTED_RENDERERS)
    return list(dict.fromkeys(targets))


def _parse_existing_rules(payload: JsonDict) -> list[PolicyRule]:
    raw = payload.get("existing_rules")
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("existing_rules 必须是数组")
    rules: list[PolicyRule] = []
    for item in raw:
        if isinstance(item, PolicyRule):
            rules.append(item)
        elif isinstance(item, dict):
            rules.append(PolicyRule.model_validate(item))
        else:
            raise ValueError("existing_rules 的元素必须是规则对象")
    return rules


def _apply_ttl(policy: Policy, ttl_hours: int | None) -> None:
    if ttl_hours is None:
        return
    if isinstance(ttl_hours, bool) or not isinstance(ttl_hours, int):
        raise ValueError("ttl_hours 必须为 >= 1 的整数")
    if ttl_hours < 1:
        raise ValueError("ttl_hours 必须 >= 1")
    policy.ttl_hours = ttl_hours
    for rule in policy.rules:
        rule.ttl_hours = ttl_hours


def generate_policy_document(payload: JsonDict, *, ttl_hours: int | None = None) -> JsonDict:
    """Port of ``POST /api/v1/policies/generate`` (GenerateRequest → GenerateResponse).

    ``ttl_hours`` is an MCP/CLI extension applied before validation and rendering;
    the HTTP request contract stays identical to 0.5.7.
    """
    vuln = _parse_vuln(payload)
    targets = _parse_targets(payload)
    existing = _parse_existing_rules(payload)
    policy = generate_policy(vuln)
    _apply_ttl(policy, ttl_hours)
    validation = validate_policy(policy, vuln, existing)
    rendered: dict[str, object] = {
        target: render_policy(policy, target) for target in targets
    }
    return {
        "policy": policy.model_dump(mode="json"),
        "validation": validation.model_dump(mode="json"),
        "rendered": rendered,
    }


def validate_policy_document(payload: JsonDict) -> JsonDict:
    """Port of ``POST /api/v1/policies/validate`` (ValidateRequest → ValidationReport)."""
    raw_policy = payload.get("policy")
    if not isinstance(raw_policy, dict):
        raise ValueError("缺少 policy 对象（Policy JSON）")
    policy = Policy.model_validate(raw_policy)
    raw_vuln = payload.get("vuln")
    vuln: VulnRecord | None = None
    if raw_vuln is not None:
        if not isinstance(raw_vuln, dict):
            raise ValueError("vuln 必须是 JSON 对象")
        vuln = VulnRecord.model_validate(raw_vuln)
    existing = _parse_existing_rules(payload)
    return validate_policy(policy, vuln, existing).model_dump(mode="json")


def render_policy_document(payload: JsonDict) -> JsonDict:
    """Render one policy target for MCP ``pg_render_policy`` and CLI ``render``."""
    raw_policy = payload.get("policy")
    if not isinstance(raw_policy, dict):
        raise ValueError("缺少 policy 对象（Policy JSON）")
    target = payload.get("target")
    if not isinstance(target, str) or target not in SUPPORTED_RENDERERS:
        raise ValueError(f"target 必须是 {', '.join(SUPPORTED_RENDERERS)} 之一")
    policy = Policy.model_validate(raw_policy)
    return {"target": target, "rendered": render_policy(policy, target)}


def build_policy_docx(payload: JsonDict) -> tuple[bytes, str, JsonDict]:
    """Validate a `/api/v1/policies/export` request body and build the docx bytes."""
    vuln = _parse_vuln(payload)
    targets = _parse_targets(payload)
    existing = _parse_existing_rules(payload)
    policy = generate_policy(vuln)
    validation = validate_policy(policy, vuln, existing)
    rendered: dict[str, object] = {
        target: render_policy(policy, target) for target in targets
    }
    content = build_docx_report(vuln, policy, validation, rendered)
    filename = f"POL-{vuln.vuln_id}-防护策略与校验报告.docx"
    meta: JsonDict = {
        "policyId": policy.policy_id,
        "vulnId": vuln.vuln_id,
        "vulnType": vuln.vuln_type,
        "filename": filename,
        "mediaType": DOCX_MEDIA_TYPE,
        "targets": [target for target in SUPPORTED_RENDERERS if target in rendered],
        "ruleCount": len(policy.rules),
        "integrityPassed": validation.integrity_passed,
        "conflictFree": validation.conflict_free,
        "integrityIssueCount": len(validation.integrity_issues),
        "conflictIssueCount": len(validation.conflict_issues),
        "sizeBytes": len(content),
        "sha256": hashlib.sha256(content).hexdigest(),
    }
    return content, filename, meta


def export_policy(payload: JsonDict, *, out_path: str | Path | None = None,
                  base_dir: str | Path | None = None,
                  include_base64: bool = False) -> JsonDict:
    """Build the docx report and write it to ``out_path`` (or ``base_dir/exports``)."""
    content, filename, meta = build_policy_docx(payload)
    if out_path is not None:
        target = Path(out_path).expanduser()
        if target.is_dir():
            target = target / safe_export_filename(filename)
    else:
        root = Path(base_dir).expanduser() if base_dir is not None else Path.cwd()
        target = root / "exports" / safe_export_filename(filename)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)
    result: JsonDict = {**meta, "outputPath": str(target)}
    if include_base64:
        result["docxBase64"] = base64.b64encode(content).decode("ascii")
    return result
