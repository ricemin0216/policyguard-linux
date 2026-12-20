"""Frontend display contract for ``strategy_analysis`` and agent/builtin markers."""

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "static"


def _read(name: str) -> str:
    return (STATIC / name).read_text(encoding="utf-8")


def test_index_has_engine_summary_container():
    html = _read("index.html")
    assert 'id="engine-summary" class="engine-summary" hidden' in html
    assert html.index('id="patch-summary"') < html.index('id="engine-summary"') < html.index('id="patch-warnings"')


def test_app_js_renders_strategy_analysis_and_engine_markers():
    js = _read("app.js")
    for token in (
        "strategy_analysis",
        "engineInfo",
        "applyEngineBadge",
        "analysisBlock",
        "syncFindingEngineBadges",
        "renderEngineSummary",
        "engine-summary",
        "finding-engine",
        "analysisSummaryText",
        "historyAnalysisCell",
        "### 策略分析",
    ):
        assert token in js, token
    for label in (
        "内置规则引擎",
        "智能体分析",
        "智能体 · LLM 提案",
        "智能体 · LLM 解释",
        "智能体 · 规则基线",
        "智能体 · 回退基线",
        "智能体回退 · 内置",
        "策略解释",
        "回退原因",
        "回退错误",
        "逐轮问题",
        "多轮结果",
        "LLM 多轮多数",
        "LLM 提案",
        "分析来源",
    ):
        assert label in js, label


def test_app_js_covers_backend_modes_and_fallbacks():
    js = _read("app.js")
    analysis_path = ROOT.parent / "policyguard-agent" / "policyguard_agent" / "analysis.py"
    modes = ("engine", "llm", "llm-explanation", "engine-fallback")
    reasons = ("llm-error", "invalid-proposals")
    for mode in modes:
        assert mode in js, mode
    for reason in reasons:
        assert reason in js, reason
    if analysis_path.is_file():
        source = analysis_path.read_text(encoding="utf-8")
        for mode in modes:
            assert f'"{mode}"' in source, mode
        for reason in reasons:
            assert f'"{reason}"' in source, reason


def test_css_styles_for_engine_markers_and_analysis_block():
    css = _read("app.css")
    for selector in (
        ".engine-summary",
        ".engine-summary-row",
        ".engine-badge",
        ".engine-badge.builtin",
        ".engine-badge.agent",
        ".engine-badge.fallback",
        ".finding-engine",
        ".strategy-analysis",
        ".strategy-analysis.fallback",
        ".strategy-analysis-head",
        ".analysis-grid",
        ".analysis-item",
        ".strategy-explanation",
        ".history-analysis",
        ".history-analysis .analysis-explanation",
    ):
        assert selector in css, selector
