"""Evaluate fixed internal source labels against the actual local scanner.

This is a static-candidate regression corpus. It is not an exploit confirmation
benchmark or a substitute for product runtime validation.
"""

import argparse
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import __version__
from app.core.code_workflow import parse_description
from app.scanning import ScannerError, scan_directory


def _key(item: dict) -> tuple[str, str, int]:
    return item["vuln_type"], item["file"], int(item["line"])


def summarize(details: list[dict]) -> dict:
    counts = Counter()
    for item in details:
        counts["cases"] += 1
        counts["exact_case_matches"] += int(item["exact_match"])
        counts[item["case_classification"]] += 1
        for kind in ("finding_tp", "finding_fp", "finding_fn"):
            counts[kind] += len(item[kind])
    def ratio(numerator: int, denominator: int):
        return round(numerator / denominator, 6) if denominator else None
    return {
        "cases": counts["cases"],
        "expected_positive_cases": counts["case_tp"] + counts["case_fn"],
        "expected_negative_cases": counts["case_tn"] + counts["case_fp"],
        "case_tp": counts["case_tp"], "case_fp": counts["case_fp"],
        "case_fn": counts["case_fn"], "case_tn": counts["case_tn"],
        "binary_case_accuracy": ratio(counts["case_tp"] + counts["case_tn"], counts["cases"]),
        "exact_case_matches": counts["exact_case_matches"],
        "exact_case_agreement": ratio(counts["exact_case_matches"], counts["cases"]),
        "finding_tp": counts["finding_tp"], "finding_fp": counts["finding_fp"],
        "finding_fn": counts["finding_fn"],
        "finding_precision": ratio(counts["finding_tp"], counts["finding_tp"] + counts["finding_fp"]),
        "finding_recall": ratio(counts["finding_tp"], counts["finding_tp"] + counts["finding_fn"]),
        "negative_case_specificity": ratio(counts["case_tn"], counts["case_tn"] + counts["case_fp"]),
    }


def evaluate_scan_cases(dataset: Path, rules: Path | None = None) -> dict:
    manifest_path = dataset / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    rule_path = (rules or ROOT / "rules" / "scanning.yml").resolve()
    category_catalog = json.loads((ROOT / "samples" / "security-categories.json").read_text(encoding="utf-8"))
    category_ids = {category["id"] for category in category_catalog["categories"]}
    cases = manifest["cases"]
    identifiers = [case["case_id"] for case in cases]
    if len(identifiers) != len(set(identifiers)):
        raise ValueError("Duplicate case IDs in scanner manifest")
    for scope, field in (("supported_surface", "supported_surface_cases"), ("declared_gap", "declared_gap_cases")):
        if manifest[field] != sum(case["scope"] == scope for case in cases):
            raise ValueError(f"Stale scanner manifest count: {field}")
    for case in cases:
        if case["scope"] not in {"supported_surface", "declared_gap"}:
            raise ValueError("Unknown scanner evaluation stratum")
        if case.get("security_category") and case["security_category"] not in category_ids:
            raise ValueError(f"Unknown security category: {case['case_id']}")
        if bool(case["expected_findings"]) != case["expected_positive"]:
            raise ValueError(f"Inconsistent positive label: {case['case_id']}")
        directory = (dataset / case["case_id"]).resolve()
        for expected in case["expected_findings"]:
            path = (directory / expected["file"]).resolve()
            if not path.is_relative_to(directory) or not path.is_file():
                raise ValueError(f"Invalid labeled source: {case['case_id']}")
            if not 1 <= expected["line"] <= len(path.read_text(encoding="utf-8").splitlines()):
                raise ValueError(f"Invalid labeled line: {case['case_id']}")
    details = []
    errors = []
    description_details = []
    description_errors = []
    hashes = {}
    for path in sorted(dataset.rglob("*")):
        if path.is_file():
            hashes[path.relative_to(dataset).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()

    def render_keys(keys):
        return [{"vuln_type": key[0], "file": key[1], "line": key[2]} for key in sorted(keys)]

    def observe(case, actual):
        expected = {_key(item) for item in case["expected_findings"]}
        got = {_key(item) for item in actual["findings"]}
        classification = ("case_tp" if got else "case_fn") if expected else ("case_fp" if got else "case_tn")
        return {
            "case_id": case["case_id"], "language": case["language"],
            "focus_type": case["focus_type"], "scope": case["scope"],
            "security_category": case.get("security_category"),
            "evaluation_split": case.get("evaluation_split", "prior_regression"),
            "rationale": case["rationale"], "engine_version": actual["version"],
            "scan_status": actual["status"], "warnings": actual["warnings"],
            "expected": render_keys(expected), "got": render_keys(got),
            "finding_tp": render_keys(expected & got), "finding_fp": render_keys(got - expected),
            "finding_fn": render_keys(expected - got), "case_classification": classification,
            "exact_match": expected == got,
        }

    for case in cases:
        directory = (dataset / case["case_id"]).resolve()
        if not directory.is_relative_to(dataset.resolve()) or not directory.is_dir():
            raise ValueError(f"Invalid case directory: {case['case_id']}")
        try:
            actual = scan_directory(directory, rule_path=rule_path)
        except ScannerError as exc:
            errors.append({"case_id": case["case_id"], "code": exc.code, "message": str(exc)})
            continue
        source_detail = observe(case, actual)
        details.append(source_detail)
        if not case.get("description_file"):
            continue
        description_path = directory / case["description_file"]
        try:
            description = parse_description(description_path.read_bytes(), description_path.name)
            assisted = scan_directory(directory, description, rule_path=rule_path)
        except (OSError, ValueError, ScannerError) as exc:
            description_errors.append({"case_id": case["case_id"],
                                       "code": getattr(exc, "code", "invalid_description"), "message": str(exc)})
            continue
        assisted_detail = observe(case, assisted)
        source_keys = {_key(item) for item in source_detail["got"]}
        assisted_keys = {_key(item) for item in assisted_detail["got"]}
        description_details.append({
            **assisted_detail,
            "description_file": case["description_file"],
            "description_format": description["format"],
            "assistance": assisted["description_assistance"],
            "source_findings_retained": source_keys <= assisted_keys,
            "source_only_got": source_detail["got"],
        })
    supported = [item for item in details if item["scope"] == "supported_surface"]
    gaps = [item for item in details if item["scope"] == "declared_gap"]
    categorized = [item for item in details if item["security_category"]]
    described_ids = {item["case_id"] for item in description_details}
    description_source = [item for item in details if item["case_id"] in described_ids]
    description_metrics = {
        "declared_cases": sum(bool(case.get("description_file")) for case in cases),
        "evaluated_cases": len(description_details),
        "completed_without_errors": not description_errors and len(description_details) == sum(bool(case.get("description_file")) for case in cases),
        "errors": description_errors,
        "recognized_hints": sum(item["assistance"]["recognized"] for item in description_details),
        "matched_source_findings": sum(item["assistance"]["matched"] for item in description_details),
        "added_candidates": sum(item["assistance"]["added"] for item in description_details),
        "all_source_findings_retained": all(item["source_findings_retained"] for item in description_details),
        "source_only_on_same_cases": summarize(description_source),
        "description_assisted": summarize(description_details),
        "metric_scope": "Description-assisted metrics are reported only on described cases and never merged into source-only engine metrics.",
        "details": description_details,
    }
    return {
        "version": __version__, "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset_id": manifest["dataset_id"], "manifest_sha256": hashes["manifest.json"],
        "labeling": manifest["labeling"], "engine": "Semgrep CE core, actual local binary",
        "engine_versions": sorted({item["engine_version"] for item in details if item["engine_version"]}),
        "scanner_adapter_sha256": hashlib.sha256((ROOT / "app" / "scanning" / "scanner.py").read_bytes()).hexdigest(),
        "analyzer_sha256": {
            name: hashlib.sha256((ROOT / "app" / "scanning" / name).read_bytes()).hexdigest()
            for name in ("python_summary.py", "helper_summary.py", "category_analysis.py", "java_response.py")
        },
        "analysis_methods": ["Semgrep CE taint rules", "bounded Python AST summaries",
                             "bounded same-file Semgrep helper summaries", "bounded category semantics"],
        "rules_path": str(rule_path),
        "rules_sha256": hashlib.sha256(rule_path.read_bytes()).hexdigest(),
        "evaluation_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "declared_cases": len(cases), "evaluated_cases": len(details),
        "declared_supported_cases": sum(case["scope"] == "supported_surface" for case in cases),
        "declared_gap_cases": sum(case["scope"] == "declared_gap" for case in cases),
        "completion_rate": round(len(details) / len(cases), 6) if cases else None,
        "metrics_on_completed_cases_only": bool(errors),
        "engine_errors": errors, "completed_without_engine_errors": not errors,
        "supported_surface": summarize(supported),
        "all_cases": summarize(details),
        "by_language": {language: summarize([item for item in supported if item["language"] == language])
                        for language in sorted({item["language"] for item in supported})},
        "by_focus_type": {kind: summarize([item for item in supported if item["focus_type"] == kind])
                          for kind in sorted({item["focus_type"] for item in supported})},
        "security_category_names": {category["id"]: category["name_zh"] for category in category_catalog["categories"]},
        "by_security_category": {category: summarize([item for item in categorized if item["security_category"] == category])
                                 for category in sorted({item["security_category"] for item in categorized})},
        "by_evaluation_split": {split: summarize([item for item in details if item["evaluation_split"] == split])
                                for split in sorted({item["evaluation_split"] for item in details})},
        "holdout_evaluation": manifest.get("holdout_evaluation"),
        "security_category_expansion": manifest.get("security_category_expansion_2026_11_02"),
        "security_category_semantics_validation": manifest.get("security_category_semantics_validation_2026_11_02"),
        "declared_gaps": {"summary": summarize(gaps), "case_ids": [item["case_id"] for item in gaps]},
        "description_assistance_evaluation": description_metrics,
        "metric_definitions": {
            "finding_match": "Exact equality of vulnerability type, relative file, and pre-labeled marker line; duplicates deduplicated.",
            "binary_case": "A case is positive when it has at least one expected finding; any reported finding makes the observed case positive, independently of finding type/location correctness.",
            "exact_case": "All expected type/file/line triples and only those triples are reported.",
            "scope": "Report supported-surface cases separately from all cases and pre-declared capability gaps. Gaps remain in the all-cases denominator.",
            "security_category": "Expansion cases carrying security_category metadata, including supported-surface and declared-gap cases; not a claim of comprehensive category detection.",
            "threshold": "No contractual 90% scanner threshold is defined by the original strategy-generation requirements. Report actual regression metrics without claiming production accuracy.",
        },
        "limitations": [
            "Internally authored regression cases; not a third-party independent benchmark.",
            "Expected static candidates are not dynamically confirmed vulnerabilities.",
            "Safe controls may expose rule false positives; expected labels are not changed to match engine output.",
            "No measurement of production product load, exploit blocking, or legitimate-traffic impact.",
        ],
        "sample_hash_base": str(dataset), "sample_hashes": hashes, "details": details,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", type=Path, default=ROOT / "samples" / "scanning_cases")
    parser.add_argument("--rules", type=Path, help="评估指定规则快照；默认使用当前 rules/scanning.yml")
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "scanning-acceptance-0.3.0.json")
    args = parser.parse_args()
    result = evaluate_scan_cases(args.dataset.resolve(), args.rules)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({key: result[key] for key in ("declared_cases", "evaluated_cases", "supported_surface", "declared_gaps", "engine_errors")}, ensure_ascii=False, indent=2))
    print(json.dumps({"description_assistance": {key: value for key, value in result["description_assistance_evaluation"].items()
                                                if key not in {"details", "source_only_on_same_cases", "description_assisted"}}},
                     ensure_ascii=False, indent=2))
    success = result["completed_without_engine_errors"] and result["description_assistance_evaluation"]["completed_without_errors"]
    raise SystemExit(0 if success else 1)


if __name__ == "__main__":
    main()
