"""Semantic drift check between system PolicyGuard ``app/`` and vendored ``policyguard_engine/``.

The Agent keeps a vendored copy of the 0.5.7 engine so it can run offline. Most
shared modules differ only in package imports and strict typing annotations; a
few components intentionally diverge for local API/data-dir support, bundled
asset paths, or system-only Agent delegation. This module compares byte-level
assets and AST-normalized shared components, failing on unexpected drift while
listing known intentional differences with reasons.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

from .type_aliases import JsonDict

SUBDIRS = ("core", "models", "renderers", "scanning", "exporters")

INTENTIONAL_DRIFT: dict[str, str] = {
    "core/code_workflow.py:Assign:_DATA_DIR_OVERRIDE": "engine local API data-dir override",
    "core/code_workflow.py:FunctionDef:data_dir": "engine data-dir override / PG_AGENT_ENGINE_DATA precedence",
    "core/code_workflow.py:FunctionDef:set_data_dir": "engine local API data-dir setter",
    "core/code_workflow.py:FunctionDef:protection_history": "engine JsonDict / missing generated_at hardening",
    "core/code_workflow.py:FunctionDef:read_scan": "engine JsonDict typing",
    "core/defect_adapter.py:FunctionDef:adapt_defect": "system attaches source_context in adapter; engine attaches in local workflow",
    "core/evaluator.py:Assign:DEFAULT_SAMPLES_DIR": "engine bundled samples path",
    "core/evaluator.py:Assign:SAMPLES_DIR": "engine bundled samples path",
    "core/evaluator.py:FunctionDef:_load_json": "engine samples path resolution",
    "core/evaluator.py:FunctionDef:_samples_root": "engine samples root override (PG_AGENT_EVAL_SAMPLES)",
    "core/evaluator.py:FunctionDef:evaluate_checks": "engine samples root parameter",
    "core/evaluator.py:FunctionDef:evaluate_generation": "engine samples root parameter",
    "core/evaluator.py:FunctionDef:run_evaluation": "engine samples root parameter",
    "core/finding_generation.py:FunctionDef:_builtin_policy": "system builtin backend fallback",
    "core/finding_generation.py:FunctionDef:generate_finding": "system core-backend delegation via agent_core",
    "core/finding_labels.py:FunctionDef:finding_information": "engine mypy-safe str cast",
    "core/integration_projects.py:AsyncFunctionDef:upload_project": "system streams UploadFile via Starlette; engine handles bytes locally",
    "core/patch_reports.py:FunctionDef:strategy_analysis_lines": "engine mypy-safe str casts",
    "core/target_binding.py:FunctionDef:bind_vulnerability": "engine hostname fallback hardening",
    "core/target_binding.py:FunctionDef:resolve_target": "engine hostname fallback hardening",
    "renderers/__init__.py:FunctionDef:render_policy": "equivalent renderer dispatch structure",
    "renderers/modsecurity.py:FunctionDef:render": "engine mypy-safe variable fallback",
    "renderers/openrasp.py:FunctionDef:render": "engine mypy-safe target_host fallback",
    "scanning/category_analysis.py:Assign:_LANGUAGE_BY_SUFFIX": "engine shared language suffix map",
    "scanning/category_analysis.py:Assign:_PYTHON_ADMIN_CALLS": "engine Python hot-path constants",
    "scanning/category_analysis.py:Assign:_PYTHON_LOG_METHODS": "engine Python hot-path constants",
    "scanning/category_analysis.py:Assign:_PYTHON_MONEY_CALLS": "engine Python hot-path constants",
    "scanning/category_analysis.py:Assign:_PYTHON_REGEX_METHODS": "engine Python hot-path constants",
    "scanning/category_analysis.py:Assign:_PYTHON_SENSITIVE_LOG": "engine precompiled regex",
    "scanning/category_analysis.py:Assign:_SOURCE_NOISE": "engine single-pass brace masking regex",
    "scanning/category_analysis.py:FunctionDef:_blocks": "engine single-pass brace index",
    "scanning/category_analysis.py:FunctionDef:_c_findings": "engine additive category heuristics",
    "scanning/category_analysis.py:FunctionDef:_brace_pairs": "engine single-pass brace index",
    "scanning/category_analysis.py:FunctionDef:_java_findings": "engine integer-overflow literal operand filter / additive category heuristics",
    "scanning/category_analysis.py:FunctionDef:_javascript_findings": "engine additive category heuristics",
    "scanning/category_analysis.py:FunctionDef:_go_findings": "engine additive category heuristics",
    "scanning/category_analysis.py:FunctionDef:_php_findings": "engine additive category heuristics",
    "scanning/category_analysis.py:FunctionDef:_mask_source": "engine single-pass brace masking",
    "scanning/category_analysis.py:FunctionDef:_matching_brace": "system per-block rescan kept; engine replaces with indexed brace pairs",
    "scanning/category_analysis.py:FunctionDef:_python_findings": "engine Python hot-path optimization",
    "scanning/category_analysis.py:FunctionDef:_request_names": "engine typing/AnnAssign hardening",
    "scanning/category_analysis.py:FunctionDef:find_category_findings": "engine shared AST tree cache / language suffix map",
    "scanning/python_summary.py:FunctionDef:_evaluate": "engine AST None-key/typing hardening",
    "scanning/python_summary.py:FunctionDef:_function_info": "engine shared AST tree cache",
    "scanning/python_summary.py:FunctionDef:_statements": "engine AnnAssign missing-value guard",
    "scanning/python_summary.py:FunctionDef:find_summary_findings": "engine shared AST tree cache",
    "scanning/scanner.py:FunctionDef:_apply_description_hints": "engine tuple[str,int,str] coercion / cached source lines",
    "scanning/scanner.py:FunctionDef:_core_environment": "engine bundled cacert path",
    "scanning/scanner.py:FunctionDef:_python_route": "engine shared AST tree cache",
    "scanning/scanner.py:FunctionDef:_route_hint": "engine shared AST tree cache / cached source lines",
    "scanning/scanner.py:FunctionDef:discover_core": "engine bundled/PATH semgrep-core discovery",
    "scanning/scanner.py:FunctionDef:scan_directory": "engine bundled rules path / JsonDict typing / JSON rules + overlapped analysis / os.walk pruning / lines cache",
    "exporters/__init__.py:Assign:__all__": "engine package export",
}


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _strip_statement(stmt: ast.stmt) -> ast.stmt | None:
    if isinstance(stmt, (ast.Import, ast.ImportFrom)):
        return None
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
        return None
    if isinstance(stmt, ast.AnnAssign):
        if stmt.value is None:
            return None
        stmt = ast.Assign(targets=[stmt.target], value=stmt.value, lineno=stmt.lineno, col_offset=stmt.col_offset)
    for field, value in ast.iter_fields(stmt):
        if isinstance(value, list):
            items: list[object] = []
            for item in value:
                if isinstance(item, ast.stmt):
                    stripped = _strip_statement(item)
                    if stripped is not None:
                        items.append(stripped)
                else:
                    items.append(item)
            setattr(stmt, field, items)
    return stmt


def _components(path: Path) -> dict[str, str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    body: list[ast.stmt] = []
    for node in tree.body:
        stripped = _strip_statement(node)
        if stripped is not None:
            body.append(stripped)
    tree.body = body
    for walk_node in ast.walk(tree):
        if isinstance(walk_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            walk_node.returns = None
            for arg in [*walk_node.args.posonlyargs, *walk_node.args.args, *walk_node.args.kwonlyargs]:
                arg.annotation = None
            if walk_node.args.vararg is not None:
                walk_node.args.vararg.annotation = None
            if walk_node.args.kwarg is not None:
                walk_node.args.kwarg.annotation = None
        elif isinstance(walk_node, ast.AnnAssign):
            setattr(walk_node, "annotation", None)
    components: dict[str, str] = {}
    for index, node in enumerate(tree.body):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            key = f"{type(node).__name__}:{node.name}"
        elif isinstance(node, ast.Assign):
            names: list[str] = []
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names.append(target.id)
                elif isinstance(target, ast.Attribute):
                    names.append(target.attr)
            key = "Assign:" + ",".join(names) if names else f"Assign:stmt{index}"
        else:
            key = f"{type(node).__name__}:{index}"
        components[key] = ast.dump(node, include_attributes=False)
    return components


def _file_check(name: str, engine_file: Path, system_file: Path) -> JsonDict:
    engine_exists = engine_file.is_file()
    system_exists = system_file.is_file()
    engine_sha = _sha256(engine_file) if engine_exists else None
    system_sha = _sha256(system_file) if system_exists else None
    return {
        "name": name,
        "ok": engine_exists and system_exists and engine_sha == system_sha,
        "enginePath": str(engine_file),
        "systemPath": str(system_file),
        "engineSha256": engine_sha,
        "systemSha256": system_sha,
    }


def _samples_check(engine_samples: Path, system_samples: Path) -> JsonDict:
    engine_files = sorted(path for path in engine_samples.rglob("*") if path.is_file()) if engine_samples.is_dir() else []
    missing: list[str] = []
    changed: list[str] = []
    seen: set[str] = set()
    for engine_file in engine_files:
        relative = engine_file.relative_to(engine_samples).as_posix()
        seen.add(relative)
        system_file = system_samples / relative
        if not system_file.is_file():
            missing.append(relative)
        elif _sha256(engine_file) != _sha256(system_file):
            changed.append(relative)
    return {
        "name": "samples",
        "ok": bool(engine_files) and not missing and not changed,
        "total": len(engine_files),
        "missing": missing[:20],
        "changed": changed[:20],
        "missingCount": len(missing),
        "changedCount": len(changed),
    }


def _semantic_check(engine_root: Path, app_root: Path) -> JsonDict:
    unexpected: list[JsonDict] = []
    allowed: list[JsonDict] = []
    compared = 0
    for subdir in SUBDIRS:
        engine_dir = engine_root / subdir
        if not engine_dir.is_dir():
            continue
        for engine_file in sorted(engine_dir.rglob("*.py")):
            relative = engine_file.relative_to(engine_root).as_posix()
            app_file = app_root / relative
            if not app_file.is_file():
                continue
            compared += 1
            engine_components = _components(engine_file)
            app_components = _components(app_file)
            for key in sorted(set(engine_components) | set(app_components)):
                if engine_components.get(key) == app_components.get(key):
                    continue
                component_id = f"{relative}:{key}"
                reason = INTENTIONAL_DRIFT.get(component_id)
                entry: JsonDict = {"component": component_id}
                if reason is not None:
                    entry["reason"] = reason
                    allowed.append(entry)
                else:
                    unexpected.append(entry)
    return {
        "name": "semantics",
        "ok": not unexpected,
        "filesCompared": compared,
        "allowlistedCount": len(allowed),
        "unexpectedCount": len(unexpected),
        "unexpected": unexpected,
        "allowlisted": allowed,
    }


def check_drift(engine_root: Path | str | None = None, app_root: Path | str | None = None) -> JsonDict:
    """Compare vendored engine and system app trees; defaults resolve inside this repo."""
    package_root = Path(__file__).resolve().parents[1]
    repo_root = package_root.parent
    engine = Path(engine_root).resolve() if engine_root is not None else package_root / "policyguard_engine"
    app = Path(app_root).resolve() if app_root is not None else repo_root / "policy-guard-0.5.7" / "app"
    system_root = app.parent
    checks: list[JsonDict] = []
    if not engine.is_dir():
        checks.append({"name": "engineRoot", "ok": False, "message": f"engine root not found: {engine}"})
    if not app.is_dir():
        checks.append({"name": "appRoot", "ok": False, "message": f"system app root not found: {app}"})
    if checks:
        return {"ok": False, "engineRoot": str(engine), "systemRoot": str(system_root), "checks": checks}
    checks.append(_file_check("registry", engine / "core" / "registry.py", app / "core" / "registry.py"))
    checks.append(_file_check("rules", engine / "assets" / "rules" / "scanning.yml", system_root / "rules" / "scanning.yml"))
    checks.append(_samples_check(engine / "assets" / "samples", system_root / "samples"))
    checks.append(_semantic_check(engine, app))
    return {
        "ok": all(item.get("ok") is True for item in checks),
        "engineRoot": str(engine),
        "systemRoot": str(system_root),
        "checks": checks,
    }


def render_drift_text(report: JsonDict) -> str:
    labels = {
        "engineRoot": "引擎目录",
        "appRoot": "系统目录",
        "registry": "registry.py",
        "rules": "rules/scanning.yml",
        "samples": "固化样本",
        "semantics": "语义对比",
    }
    verdict = "通过" if report.get("ok") is True else "未通过"
    lines = [f"引擎/系统漂移检查：{verdict}"]
    raw_checks = report.get("checks")
    checks: list[JsonDict] = raw_checks if isinstance(raw_checks, list) else []
    for item in checks:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name"))
        label = labels.get(name, name)
        ok = item.get("ok") is True
        if name == "samples":
            lines.append(
                f"- {label}：{'一致' if ok else '不一致'}（共 {item.get('total')}，"
                f"缺失 {item.get('missingCount', 0)}，内容变化 {item.get('changedCount', 0)}）"
            )
        elif name == "semantics":
            lines.append(
                f"- {label}：{'通过' if ok else '失败'}（比较 {item.get('filesCompared')} 文件，"
                f"已登记差异 {item.get('allowlistedCount', 0)}，未登记漂移 {item.get('unexpectedCount', 0)}）"
            )
            raw_unexpected = item.get("unexpected")
            unexpected: list[JsonDict] = raw_unexpected if isinstance(raw_unexpected, list) else []
            for entry in unexpected:
                if isinstance(entry, dict):
                    lines.append(f"    - 未登记漂移：{entry.get('component')}")
        elif name in ("engineRoot", "appRoot"):
            lines.append(f"- {label}：{item.get('message')}")
        else:
            lines.append(f"- {label}：{'一致' if ok else '不一致'}")
    return "\n".join(lines)
