"""Bounded same-file helper summaries extracted by the native parser."""

from __future__ import annotations

import copy
from typing import Any

from policyguard_engine.type_aliases import JsonDict

MAX_PARAMETERS = 4
SUPPORTED_RULES = {
    "policy-guard.java.sql_injection": "java",
    "policy-guard.javascript.sql_injection": "javascript",
    "policy-guard.javascript.rce": "javascript",
    "policy-guard.javascript.xss": "javascript",
    "policy-guard.php.sql_injection": "php",
}


def _parameters(index: int, typed: bool) -> str:
    values = []
    for position in range(index + 1):
        name = "$PARAM" if position == index else f"$ARG{position}"
        values.append(f"$TYPE{position} {name}" if typed else name)
    return ", ".join(values) + ", ..."


def _function_pattern(style: str, index: int) -> str:
    parameters = _parameters(index, style == "java")
    prefix = "$RET " if style == "java" else ""
    return f"{prefix}$FUNC({parameters}) {{ ... }}" if style == "java" else f"function $FUNC({parameters}) {{ ... }}"


def _call_pattern(index: int) -> str:
    arguments = ", ".join([*(f"$ARG{position}" for position in range(index)), "$QUERY", "..."])
    return f"$FUNC({arguments})"


def build_rules(base_rules: list[JsonDict]) -> list[JsonDict]:
    generated: list[JsonDict] = []
    for base in base_rules:
        style = SUPPORTED_RULES.get(base["id"])
        if not style:
            continue
        for index in range(MAX_PARAMETERS):
            summary = copy.deepcopy(base)
            summary["id"] = f"policy-guard.internal.summary.{base['id']}.{index}"
            summary["pattern-sources"] = [{
                "patterns": [
                    {"pattern": "$PARAM"},
                    {"pattern-inside": _function_pattern(style, index)},
                ]
            }]
            summary["metadata"] = {**base["metadata"], "analysis_role": "helper_summary",
                                   "parameter_index": index}
            generated.append(summary)
            call = copy.deepcopy(base)
            call["id"] = f"policy-guard.internal.call.{base['id']}.{index}"
            call["pattern-sinks"] = [{
                "patterns": [{"pattern": _call_pattern(index)}, {"focus-metavariable": "$QUERY"}]
            }]
            call["metadata"] = {**base["metadata"], "analysis_role": "helper_call",
                                "parameter_index": index}
            generated.append(call)
    return generated


def capture_match(metadata: JsonDict, match: JsonDict, file: str, line: int, language: str) -> JsonDict | None:
    function = match.get("extra", {}).get("metavars", {}).get("$FUNC", {}).get("abstract_content")
    if not function:
        return None
    return {"role": metadata["analysis_role"], "vuln_type": metadata["vuln_type"],
            "parameter_index": metadata["parameter_index"], "function": function,
            "file": file, "line": line, "language": language}


def connect_findings(matches: list[JsonDict], sources: dict[str, str]) -> list[JsonDict]:
    summaries: dict[Any, list[JsonDict]] = {}
    for item in matches:
        if item["role"] != "helper_summary":
            continue
        key = (item["file"], item["function"], item["parameter_index"], item["vuln_type"])
        summaries.setdefault(key, []).append(item)
    findings: dict[Any, JsonDict] = {}
    for call in matches:
        if call["role"] != "helper_call":
            continue
        key = (call["file"], call["function"], call["parameter_index"], call["vuln_type"])
        for summary in summaries.get(key, []):
            location = (call["vuln_type"], summary["file"], summary["line"])
            source_lines = sources[summary["file"]].splitlines()
            findings.setdefault(location, {
                "rule_id": f"policy-guard.{call['language']}.function_summary.{call['vuln_type']}",
                "file": summary["file"], "line": summary["line"], "language": call["language"],
                "vuln_type": call["vuln_type"],
                "message": "请求数据经同文件函数摘要流入危险执行点；请核对调用链并采用安全 API 或编码。",
                "severity": "high", "confidence": "medium", "status": "candidate",
                "detection_source": "semgrep-function-summary",
                "cwe": {"sql_injection": "CWE-89", "rce": "CWE-78", "xss": "CWE-79"}.get(call["vuln_type"]),
                "excerpt": source_lines[summary["line"] - 1][:300],
                "summary_trace": [
                    f"{call['file']}:{call['line']} {call['function']}() 参数 {call['parameter_index'] + 1}",
                    f"{summary['file']}:{summary['line']} {call['vuln_type']} sink",
                ],
                "summary_call_file": call["file"], "summary_call_line": call["line"],
            })
    return list(findings.values())
