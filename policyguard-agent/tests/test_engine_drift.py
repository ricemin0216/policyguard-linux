"""Engine/system drift check and semantic component normalization."""

from __future__ import annotations

from pathlib import Path

from policyguard_agent.engine_drift import _components, check_drift, render_drift_text


def test_repo_engine_drift_check_passes():
    report = check_drift()
    assert report["ok"] is True
    checks = {item["name"]: item for item in report["checks"]}
    assert checks["registry"]["ok"] is True
    assert checks["rules"]["ok"] is True
    assert checks["samples"]["ok"] is True
    assert checks["samples"]["total"] == 244
    assert checks["semantics"]["ok"] is True
    assert checks["semantics"]["unexpectedCount"] == 0
    assert checks["semantics"]["filesCompared"] >= 30
    assert checks["semantics"]["allowlistedCount"] >= 30
    text = render_drift_text(report)
    assert "引擎/系统漂移检查：通过" in text
    assert "固化样本：一致（共 244" in text
    assert "未登记漂移 0" in text


def test_normalization_ignores_imports_annotations_and_docstrings(tmp_path):
    engine_file = tmp_path / "engine.py"
    app_file = tmp_path / "app.py"
    engine_file.write_text(
        '"""module docstring"""\n'
        "from __future__ import annotations\n"
        "import os\n\n"
        "def f(a: int, *, b: str = 'x') -> int:\n"
        '    """doc"""\n'
        "    c: int = a + 1\n"
        "    d: int\n"
        "    return c\n",
        encoding="utf-8",
    )
    app_file.write_text(
        "def f(a, *, b='x'):\n"
        "    c = a + 1\n"
        "    return c\n",
        encoding="utf-8",
    )
    assert _components(engine_file) == _components(app_file)


def test_detects_unexpected_semantic_and_asset_drift(tmp_path):
    engine_root = tmp_path / "engine"
    system_root = tmp_path / "system"
    app_root = system_root / "app"
    (engine_root / "core").mkdir(parents=True)
    (engine_root / "assets" / "rules").mkdir(parents=True)
    (engine_root / "assets" / "samples").mkdir(parents=True)
    (app_root / "core").mkdir(parents=True)
    (system_root / "rules").mkdir(parents=True)
    (system_root / "samples").mkdir(parents=True)

    (engine_root / "core" / "registry.py").write_text("X = 1\n", encoding="utf-8")
    (app_root / "core" / "registry.py").write_text("X = 2\n", encoding="utf-8")
    (engine_root / "assets" / "rules" / "scanning.yml").write_text("rules: []\n", encoding="utf-8")
    (system_root / "rules" / "scanning.yml").write_text("rules: []\n", encoding="utf-8")
    (engine_root / "assets" / "samples" / "v.json").write_text("{}\n", encoding="utf-8")
    (system_root / "samples" / "v.json").write_text('{"x": 1}\n', encoding="utf-8")
    (engine_root / "core" / "same.py").write_text("def f(a: int) -> int:\n    return a + 1\n", encoding="utf-8")
    (app_root / "core" / "same.py").write_text("def f(a: int) -> int:\n    return a + 1\n", encoding="utf-8")
    (engine_root / "core" / "drift.py").write_text("def g():\n    return 1\n", encoding="utf-8")
    (app_root / "core" / "drift.py").write_text("def g():\n    return 2\n", encoding="utf-8")

    report = check_drift(engine_root=engine_root, app_root=app_root)
    assert report["ok"] is False
    checks = {item["name"]: item for item in report["checks"]}
    assert checks["registry"]["ok"] is False
    assert checks["rules"]["ok"] is True
    assert checks["samples"]["ok"] is False
    assert checks["samples"]["changedCount"] == 1
    assert checks["semantics"]["ok"] is False
    unexpected = {item["component"] for item in checks["semantics"]["unexpected"]}
    assert "core/drift.py:FunctionDef:g" in unexpected
    assert "core/same.py:FunctionDef:f" not in unexpected
    text = render_drift_text(report)
    assert "引擎/系统漂移检查：未通过" in text
    assert "core/drift.py:FunctionDef:g" in text
