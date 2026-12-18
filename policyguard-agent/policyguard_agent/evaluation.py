"""Evaluation and strategy-type metadata helpers shared by CLI/MCP/local API."""

from __future__ import annotations

from policyguard_engine.core.evaluator import run_evaluation
from policyguard_engine.core.registry import STRATEGY_TYPES, VULN_STRATEGY_MAP

from .type_aliases import JsonDict


def strategy_types() -> JsonDict:
    result: JsonDict = {
        "count": len(STRATEGY_TYPES),
        "types": dict(STRATEGY_TYPES),
        "vuln_strategy_map": {key: list(value) for key, value in VULN_STRATEGY_MAP.items()},
    }
    return result


def evaluate_samples(summary_only: bool = False) -> JsonDict:
    result = run_evaluation()
    if summary_only:
        generation = result.get("generation")
        if isinstance(generation, dict):
            result["generation"] = {key: value for key, value in generation.items() if key != "details"}
        checks = result.get("checks")
        if isinstance(checks, dict):
            result["checks"] = {key: value for key, value in checks.items() if key != "details"}
    return result
