"""Generate one finding independently; preserve actionable failures in a batch."""

from urllib.parse import urlparse, urlunparse

from policyguard_engine.type_aliases import JsonDict
from policyguard_engine.core.generator import generate_policy
from policyguard_engine.core.registry import VULN_STRATEGY_MAP
from policyguard_engine.core.target_binding import resolve_target
from policyguard_engine.core.http_scope import scoped_conditions, separate_covered_alternatives
from policyguard_engine.core.finding_labels import finding_information
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.renderers import SUPPORTED_RENDERERS, render_policy


class GenerationFailure(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def generate_finding(scan: JsonDict, finding: JsonDict, override: JsonDict, ttl: int) -> JsonDict:
    from policyguard_engine.core.code_workflow import make_draft_policy, route_pattern

    confirmed = bool(finding.get("vuln")) or scan.get("input_type") == "vulnerability_json"
    item: JsonDict = {"finding_id": finding["finding_id"], "finding": finding,
            "vulnerability_status": "confirmed" if confirmed else "candidate",
            "generation_status": "failed", "download_url": None, "deployable": False,
            "validation_scope": ("structure_and_conflicts_only_dynamic_validation_required"
                                 if confirmed else "structure_and_conflicts_only_no_poc"),
            "policy": {}, "validation": {}, "rendered": {}}
    labels = finding_information(item)
    item.update(vulnerability_label=labels['漏洞类型'], severity_label=labels['漏洞严重等级'])
    try:
        if finding["vuln_type"] not in VULN_STRATEGY_MAP or finding["vuln_type"] == "default":
            raise GenerationFailure("UNSUPPORTED_VULNERABILITY", "该漏洞类型暂无可用的策略生成映射")
        path = override.get("path") or finding.get("route")
        method = (override.get("method") or finding.get("method") or "*").upper()
        _, scope = resolve_target(scan.get("target_base_url", ""))
        scope = str(finding.get("target_status") or scan.get("target_status") or scope)
        missing = ["target_base_url"] if scope == "placeholder" else []
        if not path:
            missing.append("target_path")
            path = "/__pending_route__/" + finding["finding_id"]
        if method not in {"*", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            raise GenerationFailure("INVALID_METHOD", "请求方法无效，请核对接口说明")
        try:
            route_pattern(path)
        except ValueError as exc:
            raise GenerationFailure("INVALID_ROUTE", str(exc)) from exc
        if confirmed:
            vuln = VulnRecord.model_validate(finding.get("vuln") or scan["vuln"])
            vuln.poc.uri = urlunparse(urlparse(vuln.poc.uri)._replace(path=path))
            vuln.poc.method = method
            policy = generate_policy(vuln)
            policy.target_path_pattern = route_pattern(path)
            policy.target_method = None if method == "*" else method
            policy.ttl_hours = ttl
            for rule in policy.rules:
                rule.ttl_hours = ttl
        else:
            policy = make_draft_policy(scan, finding, path, method, ttl)
        for rule in policy.rules:
            rule.conditions = scoped_conditions(rule.conditions, policy.target_path_pattern, policy.target_method)
        item['alternative_rules'] = separate_covered_alternatives(policy)
        validation = validate_policy(policy, vuln if confirmed else None)
        item.update(policy=policy.model_dump(mode="json"), validation=validation.model_dump(mode="json"),
                    missing_fields=missing)
        if not validation.integrity_passed or not validation.conflict_free:
            raise GenerationFailure("VALIDATION_FAILED", "策略完整性或冲突校验未通过，详见报告")
        rendered = {name: render_policy(policy, name) for name in SUPPORTED_RENDERERS}
        item["rendered"] = rendered
        available = {
            "modsecurity": any(line.startswith("SecRule ") for line in rendered["modsecurity"].splitlines()),
            "apisix": bool(rendered["apisix"].get("plugins")),
            "openrasp": bool(rendered["openrasp"].get("plugin_source")),
        }
        item["product_results"] = {
            name: {"status": "generated" if exists else "unsupported",
                   "message": ("已生成模板" if missing else "已生成配置") if exists
                   else "该产品未生成有效配置，请参考渲染说明或选用其他支持的产品"}
            for name, exists in available.items()
        }
        if not any(available.values()):
            raise GenerationFailure("NO_EFFECTIVE_CONFIGURATION", "各目标产品均未产生有效防护配置")
        item.update(generation_status="template" if missing else "success", deployable=not missing)
    except GenerationFailure as exc:
        item["error"] = {"code": exc.code, "message": str(exc)}
    except Exception as exc:
        # One renderer failing must not discard sibling results or expose internals.
        import logging
        logging.getLogger(__name__).exception("Finding generation failed: %s", finding["finding_id"])
        item["error"] = {"code": "GENERATION_ERROR", "message": "策略生成异常，请根据服务日志排查后重试"}
    return item
