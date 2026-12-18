"""固化样本集评估：策略生成率 + 校验准确率（从 PolicyGuard 0.5.7 vendor 并类型化）。"""

from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from policyguard_engine import __version__
from policyguard_engine.core.generator import generate_policy
from policyguard_engine.core.registry import STRATEGY_TYPES
from policyguard_engine.core.validator import validate_policy
from policyguard_engine.models.policy import Policy, PolicyRule
from policyguard_engine.models.vuln import VulnRecord
from policyguard_engine.paths import engine_root
from policyguard_engine.type_aliases import JsonDict

DEFAULT_SAMPLES_DIR = engine_root() / "assets" / "samples"


def _samples_root(samples: str | Path | None = None) -> Path:
    if samples is not None:
        return Path(samples).expanduser().resolve()
    override = os.environ.get("POLICY_GUARD_EVAL_SAMPLES") or os.environ.get("PG_AGENT_EVAL_SAMPLES")
    if override:
        return Path(override).expanduser().resolve()
    return DEFAULT_SAMPLES_DIR


def _load_json(path: Path) -> JsonDict:
    value: JsonDict = json.loads(path.read_text(encoding="utf-8"))
    return value


def evaluate_generation(samples: str | Path | None = None) -> JsonDict:
    """对固化漏洞样本集计算自动生成率"""
    root = _samples_root(samples)
    total = success = 0
    details: list[JsonDict] = []
    type_usage: Counter[str] = Counter()
    by_vuln_type: dict[str, JsonDict] = {}
    expectation_cases = 0
    semantic_cases = semantic_success = 0
    for path in sorted((root / "vulns").glob("*.json")):
        data = _load_json(path)
        vuln = VulnRecord(**data)
        policy = generate_policy(vuln)
        report = validate_policy(policy, vuln)
        scoped = (policy.target_host == vuln.target.host
                  and policy.target_path == (urlparse(vuln.poc.uri).path or "/"))
        required_types = set(data.get("expected_required_strategy_types", []))
        actual_types = {r.type for r in policy.rules}
        expected_types_met = required_types <= actual_types
        expectation_cases += int(bool(required_types))
        expectations: JsonDict = {"required_types": expected_types_met}
        if "expected_forbidden_strategy_types" in data:
            expectations["forbidden_types"] = not (set(data["expected_forbidden_strategy_types"]) & actual_types)
        if "expected_target_host" in data:
            expectations["target_host"] = policy.target_host == data["expected_target_host"]
        if "expected_target_path" in data:
            expectations["target_path"] = policy.target_path == data["expected_target_path"]
        payload_fields = sorted({c.field for r in policy.rules if r.type == "param_validate" for c in r.conditions})
        if "expected_payload_condition_fields" in data:
            expectations["payload_condition_fields"] = payload_fields == sorted(set(data["expected_payload_condition_fields"]))
        if "expected_ip_cidr" in data:
            ip_values = {c.value for r in policy.rules if r.type == "block_ip" for c in r.conditions if c.op == "cidr"}
            expectations["ip_cidr"] = ip_values == {data["expected_ip_cidr"]}
        has_semantic_labels = any(key.startswith("expected_") for key in data)
        semantic_cases += int(has_semantic_labels)
        semantic_success += int(has_semantic_labels and all(expectations.values()))
        ok = bool(policy.rules) and scoped and all(expectations.values()) and report.integrity_passed and report.conflict_free
        total += 1
        success += int(ok)
        for rule_type in {r.type for r in policy.rules}:
            type_usage[rule_type] += 1
        stat: JsonDict = by_vuln_type.setdefault(vuln.vuln_type, {"total": 0, "success": 0})
        stat["total"] = int(stat["total"]) + 1
        stat["success"] = int(stat["success"]) + int(ok)
        details.append(
            {
                "sample": path.stem,
                "vuln_id": vuln.vuln_id,
                "vuln_type": vuln.vuln_type,
                "ok": ok,
                "rule_count": len(policy.rules),
                "rule_types": [r.type for r in policy.rules],
                "integrity_issues": [i.code for i in report.integrity_issues],
                "conflict_issues": [i.code for i in report.conflict_issues],
                "target_scoped": scoped,
                "expected_required_strategy_types": sorted(required_types),
                "expected_types_met": expected_types_met,
                "semantic_expectations": expectations,
                "actual_payload_condition_fields": payload_fields,
            }
        )
    rate = round(success / total, 4) if total else 0.0
    return {
        "total": total,
        "success": success,
        "rate": rate,
        "distinct_strategy_types": len(type_usage),
        "strategy_type_usage": dict(type_usage),
        "by_vuln_type": by_vuln_type,
        "strategy_expectation_cases": expectation_cases,
        "semantic_expectation_cases": semantic_cases,
        "semantic_expectation_success": semantic_success,
        "details": details,
    }


def evaluate_checks(samples: str | Path | None = None) -> JsonDict:
    """对固化策略样本集计算完整性与冲突检查准确率（与金标准比对）"""
    root = _samples_root(samples)
    total = correct = 0
    details: list[JsonDict] = []
    exact_integrity_cases = 0
    integrity_correct = conflict_correct = 0
    integrity_tp = integrity_fp = integrity_fn = 0
    conflict_tp = conflict_fp = conflict_fn = 0
    for path in sorted((root / "policy_cases").glob("*.json")):
        data = _load_json(path)
        policy = Policy(**data["policy"])
        vuln = VulnRecord(**data["vuln"]) if data.get("vuln") else None
        existing = [PolicyRule(**r) for r in data.get("existing_rules", [])]
        report = validate_policy(policy, vuln, existing)

        exp_integrity = sorted(set(data.get("expected_integrity_codes", [])))
        got_integrity = sorted({i.code for i in report.integrity_issues})
        exp_conflict = sorted((e["a"], e["b"], e["code"]) for e in data.get("expected_conflicts", []))
        got_conflict = sorted((c.rule_a, c.rule_b, c.code) for c in report.conflict_issues)
        integrity_ok = exp_integrity == got_integrity
        expected_issues: list[tuple[str, str, str]] | None = None
        actual_issues: list[tuple[str, str, str]] | None = None
        if "expected_integrity_issues" in data:
            exact_integrity_cases += 1
            expected_issues = sorted((i["rule_id"], i["code"], i["severity"])
                                     for i in data["expected_integrity_issues"])
            actual_issues = sorted((i.rule_id, i.code, i.severity) for i in report.integrity_issues)
            integrity_ok = integrity_ok and expected_issues == actual_issues
            expected_counter, actual_counter = Counter(expected_issues), Counter(actual_issues)
            integrity_tp += sum((expected_counter & actual_counter).values())
            integrity_fp += sum((actual_counter - expected_counter).values())
            integrity_fn += sum((expected_counter - actual_counter).values())
        conflict_ok = exp_conflict == got_conflict
        conflict_expected_counter = Counter(exp_conflict)
        conflict_actual_counter = Counter(got_conflict)
        conflict_tp += sum((conflict_expected_counter & conflict_actual_counter).values())
        conflict_fp += sum((conflict_actual_counter - conflict_expected_counter).values())
        conflict_fn += sum((conflict_expected_counter - conflict_actual_counter).values())
        integrity_correct += int(integrity_ok)
        conflict_correct += int(conflict_ok)
        ok = integrity_ok and conflict_ok

        total += 1
        correct += int(ok)
        details.append(
            {
                "case": path.stem,
                "ok": ok,
                "expected_integrity": exp_integrity,
                "got_integrity": got_integrity,
                "expected_conflicts": exp_conflict,
                "got_conflicts": got_conflict,
                "expected_integrity_issues": expected_issues,
                "got_integrity_issues": actual_issues,
                "integrity_ok": integrity_ok,
                "conflict_ok": conflict_ok,
            }
        )
    accuracy = round(correct / total, 4) if total else 0.0
    return {"total": total, "correct": correct, "accuracy": accuracy,
            "exact_integrity_cases": exact_integrity_cases,
            "legacy_code_set_cases": total - exact_integrity_cases,
            "integrity_correct": integrity_correct, "conflict_correct": conflict_correct,
            "integrity_case_accuracy": round(integrity_correct / total, 4) if total else 0.0,
            "conflict_case_accuracy": round(conflict_correct / total, 4) if total else 0.0,
            "integrity_issue_counts": {"tp": integrity_tp, "fp": integrity_fp, "fn": integrity_fn},
            "conflict_issue_counts": {"tp": conflict_tp, "fp": conflict_fp, "fn": conflict_fn},
            "details": details}


def run_evaluation(samples: str | Path | None = None) -> JsonDict:
    root = _samples_root(samples)
    if not (root / "vulns").is_dir() or not (root / "policy_cases").is_dir():
        raise FileNotFoundError(f"evaluation samples not found: {root}")
    generation = evaluate_generation(root)
    checks = evaluate_checks(root)
    return {
        "version": __version__,
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "metric_scope": {
            "generation": "非空策略、Host/路径与PoC一致、完整性通过、无冲突；有标注时核对策略类别/禁止类别/载荷字段/IPv6范围",
            "checks": "逐样本比对完整性问题码和冲突三元组；有精确标注时核对规则ID、严重度及重复次数",
            "excludes": "产品原生配置加载、真实漏洞重放拦截效果和合法流量误拦率",
        },
        "generation_rate": generation["rate"],
        "generation": generation,
        "check_accuracy": checks["accuracy"],
        "checks": checks,
        "strategy_type_coverage": (
            f"{generation['distinct_strategy_types']}/{len(STRATEGY_TYPES)}"
        ),
    }
