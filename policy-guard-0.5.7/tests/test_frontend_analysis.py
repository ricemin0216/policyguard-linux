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


def test_index_contains_visual_report_section():
    html = _read("index.html")
    for token in (
        'id="visual-report-section"',
        'id="visual-report"',
        'id="visual-report-actions"',
        'id="visual-report-frame"',
        "可视化防护报告（PPT 风格 · 可打印为 PDF）",
        'class="visual-report-frame"',
        'title="可视化防护报告"',
    ):
        assert token in html, token
    assert html.index('id="policy-details"') < html.index('id="visual-report-section"') < html.index('id="markdown-report-section"')


def test_app_js_renders_thinking_trace_and_visual_report():
    js = _read("app.js")
    for token in (
        "thinkingSteps",
        "thinkingCounts",
        "thinkingTrace",
        "thinking-trace",
        "thinking-summary",
        "thinking-title",
        "thinking-counts",
        "thinking-steps",
        "thinking-step",
        "thinking-step-head",
        "thinking-actor",
        "thinking-step-title",
        "thinking-meta",
        "thinking-status",
        "thinking-detail",
        "thinking-excerpt-label",
        "thinking-output",
        "thinking-reasoning",
        "模型推理节选",
        "输出节选",
        "思考过程（Harness 编排 + 智能体推理）",
        "#### 思考过程（Harness 编排 + 智能体推理）",
        "analysis-thinking",
        "思考过程：",
        "renderVisualReport",
        "visualRequest",
        "visual-report-section",
        "visual-report-actions",
        "visual-report-frame",
        "srcdoc",
        'responseType: "text"',
        "visual_report_url",
        "下载可视化报告",
        "可视化防护报告",
        "打印 / 导出 PDF",
        "重新加载可视化报告",
        "window.print",
    ):
        assert token in js, token
    for label in ("Harness", "智能体", "完成", "警告", "失败", "提示"):
        assert label in js, label


def test_thinking_labels_stay_in_sync_with_report_and_analysis():
    js = _read("app.js")
    reports = (ROOT / "app" / "core" / "patch_reports.py").read_text(encoding="utf-8")
    assert 'THINKING_ACTOR_LABELS = {"harness": "Harness", "agent": "智能体"}' in reports
    assert 'THINKING_STATUS_LABELS = {"ok": "完成", "warn": "警告", "error": "失败", "info": "提示"}' in reports
    assert "Harness 编排 + 智能体推理" in reports
    assert 'const THINKING_ACTOR_LABELS = { harness: "Harness", agent: "智能体" };' in js
    assert 'const THINKING_STATUS_LABELS = { ok: "完成", warn: "警告", error: "失败", info: "提示" };' in js
    analysis_path = ROOT.parent / "policyguard-agent" / "policyguard_agent" / "analysis.py"
    if analysis_path.is_file():
        source = analysis_path.read_text(encoding="utf-8")
        for actor in ('"harness"', '"agent"'):
            assert actor in source, actor


def test_css_styles_for_thinking_trace_and_visual_report():
    css = _read("app.css")
    for selector in (
        ".history-analysis .analysis-thinking",
        ".thinking-trace",
        ".thinking-summary",
        ".thinking-title",
        ".thinking-counts",
        ".thinking-steps",
        ".thinking-step",
        ".thinking-step.agent",
        ".thinking-step.warn",
        ".thinking-step.error",
        ".thinking-step-head",
        ".thinking-actor",
        ".thinking-actor.agent",
        ".thinking-step-title",
        ".thinking-meta",
        ".thinking-status",
        ".thinking-status.info",
        ".thinking-status.warn",
        ".thinking-status.error",
        ".thinking-detail",
        ".thinking-excerpt-label",
        ".thinking-output",
        ".thinking-reasoning",
        ".thinking-reasoning pre",
        ".thinking-reasoning summary",
        ".visual-report",
        ".visual-report-actions",
        ".visual-report .visual-status",
        ".visual-report-frame",
    ):
        assert selector in css, selector
