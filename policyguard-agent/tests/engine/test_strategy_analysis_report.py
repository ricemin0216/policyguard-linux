"""strategy_analysis is written into protection reports and history records (vendored engine)."""

import json
import re
import zipfile
from datetime import datetime, timezone

from policyguard_engine.core import code_workflow
from policyguard_engine.core.patch_reports import markdown_report, write_archive, write_revision_files
from policyguard_engine.core.visual_report import VISUAL_REPORT_FILENAME, visual_report_html

ANALYSIS = {
    "engine": "agent",
    "engine_version": "0.5.7",
    "requested_mode": "auto",
    "mode": "llm",
    "policy_source": "llm-majority",
    "model": "demo-llm",
    "rounds": 2,
    "valid_rounds": 2,
    "agreement": 2,
    "stable": True,
    "explanation": "智能体分析：针对代码块 app.py:11（接口 GET /demo/run），降低利用风险。",
    "fallback_reason": None,
    "round_errors": None,
}


def _item(**extra):
    return {
        "finding_id": "f" * 20,
        "finding": {"file": "app.py", "line": 11, "vuln_type": "rce", "severity": "high"},
        "policy": {"policy_id": "CODE-demo", "vuln_type": "rce", "target_host": "demo.internal",
                   "target_path": "/demo/run", "target_method": "GET", "ttl_hours": 72},
        "generation_status": "success",
        "rendered": {"modsecurity": "", "apisix": {}, "openrasp": {}},
        **extra,
    }


def _result(item):
    return {"project_name": "demo", "revision": "r0001-abcdef12",
            "created_at": "2026-12-21T00:00:00+00:00", "policies": [item], "warnings": []}


def test_markdown_report_renders_strategy_analysis():
    report = markdown_report(_result(_item(strategy_analysis=ANALYSIS)))
    assert "### 策略分析" in report
    assert "- 分析来源：智能体 · LLM 提案（engine=agent）" in report
    assert "- 分析模式：LLM 策略提案（llm）" in report
    assert "- 策略来源：LLM 多轮多数（llm-majority）" in report
    assert "- 模型：demo-llm" in report
    assert "- 多轮结果：2 轮 / 有效 2 轮 / 一致 2 轮 / 稳定" in report
    assert "- 策略解释：智能体分析：针对代码块 app.py:11" in report
    assert report.index("### 策略分析") < report.index("### 完整性和冲突校验")


def test_markdown_report_renders_fallback_and_explanation_only_variants():
    fallback = {
        "engine": "agent", "used": False, "fallback": "builtin",
        "error": {"code": "AGENT_UNAVAILABLE", "message": "无法连接智能体核心算法服务"},
    }
    report = markdown_report(_result(_item(strategy_analysis=fallback)))
    assert "- 分析来源：智能体回退 · 内置（engine=agent）" in report
    assert "- 回退错误：AGENT_UNAVAILABLE — 无法连接智能体核心算法服务" in report

    explanation_only = {**ANALYSIS, "mode": "llm-explanation", "policy_source": "engine-baseline",
                        "valid_rounds": 0, "agreement": 0, "stable": False, "round_errors": ["llm-error"]}
    report2 = markdown_report(_result(_item(strategy_analysis=explanation_only)))
    assert "- 分析来源：智能体 · LLM 解释（engine=agent）" in report2
    assert "- 多轮结果：2 轮 / 有效 0 轮 / 一致 0 轮 / 未达严格过半" in report2
    assert "- 逐轮问题：llm-error" in report2

    engine_fallback = {**ANALYSIS, "mode": "engine-fallback", "policy_source": "engine-baseline",
                       "valid_rounds": 0, "agreement": 0, "stable": False,
                       "fallback_reason": "invalid-proposals", "round_errors": ["invalid-json", "invalid-policy"]}
    report3 = markdown_report(_result(_item(strategy_analysis=engine_fallback)))
    assert "- 分析来源：智能体 · 回退基线（engine=agent）" in report3
    assert "- 回退原因：LLM 提案未通过校验（invalid-proposals）" in report3
    assert "- 逐轮问题：invalid-json、invalid-policy" in report3


def test_markdown_report_renders_generic_draft_baseline_marker():
    generic = {**ANALYSIS, "generic_baseline": True}
    report = markdown_report(_result(_item(strategy_analysis=generic)))
    assert "- 基线类型：通用 draft（该漏洞类型无专门策略映射；规则为路由隔离 + RASP 检测点，并非类型专用防护）" in report


def test_builtin_report_without_strategy_analysis_is_unchanged():
    report = markdown_report(_result(_item()))
    assert "### 策略分析" not in report
    assert "- 分析来源：" not in report


def test_archive_report_and_policies_include_strategy_analysis(tmp_path):
    path = tmp_path / "result.zip"
    write_archive(path, _result(_item(strategy_analysis=ANALYSIS)))
    with zipfile.ZipFile(path) as archive:
        report = archive.read("防护报告.md").decode("utf-8")
        policies = json.loads(archive.read("防护策略.json"))
    assert "### 策略分析" in report
    assert "智能体 · LLM 提案" in report
    assert policies[0]["strategy_analysis"]["mode"] == "llm"
    assert policies[0]["strategy_analysis"]["explanation"].startswith("智能体分析")


def test_protection_history_includes_strategy_analysis(tmp_path):
    code_workflow.set_data_dir(tmp_path)
    try:
        project_id = "a" * 20
        folder = tmp_path / "projects" / project_id
        folder.mkdir(parents=True)
        now = datetime.now(timezone.utc).isoformat()
        base_policy = {"policy_id": "CODE-demo", "vuln_type": "rce", "generated_at": now, "ttl_hours": 72, "rules": []}
        revision = {
            "project_id": project_id, "revision": "r0001-abcdef12", "created_at": now,
            "combined_validation": {"integrity_passed": True, "conflict_free": True},
            "policies": [
                {"finding_id": "f" * 20, "policy": base_policy,
                 "validation": {"integrity_passed": True, "conflict_free": True},
                 "report_url": f"/api/v1/code/projects/{project_id}/revisions/r0001-abcdef12/report",
                 "visual_report_url": f"/api/v1/code/projects/{project_id}/revisions/r0001-abcdef12/visual-report",
                 "strategy_analysis": ANALYSIS},
                {"finding_id": "g" * 20, "policy": base_policy,
                 "validation": {"integrity_passed": True, "conflict_free": True}},
            ],
        }
        (folder / "r0001-abcdef12.json").write_text(json.dumps(revision, ensure_ascii=False), encoding="utf-8")
        records = code_workflow.protection_history(project_id)
        by_finding = {record["finding_id"]: record for record in records}
        assert by_finding["f" * 20]["strategy_analysis"] == ANALYSIS
        assert by_finding["f" * 20]["visual_report_url"].endswith("/visual-report")
        assert by_finding["g" * 20]["strategy_analysis"] is None
        assert by_finding["g" * 20]["visual_report_url"] is None
    finally:
        code_workflow.set_data_dir(None)


THINKING = [
    {"actor": "harness", "stage": "input", "title": "接收分析请求",
     "detail": "分析对象：代码发现 app.py:11（rce，接口 GET /demo/run）", "status": "info"},
    {"actor": "agent", "stage": "round", "title": "第 1 轮 · 模型 demo-llm", "detail": "有效提案：2 条规则",
     "status": "ok", "round": 1, "model": "demo-llm", "duration_ms": 321,
     "output": '{"explanation": "保持基线并补充备注"}', "reasoning": "先比对基线\n再收窄规则"},
    {"actor": "harness", "stage": "validate", "title": "第 1 轮 · 校验门",
     "detail": "对齐基线身份、接口范围与 TTL", "status": "ok", "round": 1},
    {"actor": "harness", "stage": "decide", "title": "多轮多数决策",
     "detail": "2 轮中 2 轮通过校验，2 轮提案一致", "status": "ok"},
]


def test_markdown_report_renders_thinking_steps():
    report = markdown_report(_result(_item(strategy_analysis={**ANALYSIS, "thinking": THINKING})))
    assert "#### 思考过程（Harness 编排 + 智能体推理）" in report
    assert "1. [Harness] 接收分析请求（提示） — 分析对象：代码发现 app.py:11（rce，接口 GET /demo/run）" in report
    assert "2. [智能体] 第 1 轮 · 模型 demo-llm（完成，321 ms） — 有效提案：2 条规则" in report
    assert "   - 输出节选：{\"explanation\": \"保持基线并补充备注\"}" in report
    assert "   - 推理节选：先比对基线 再收窄规则" in report
    assert "3. [Harness] 第 1 轮 · 校验门（完成） — 对齐基线身份、接口范围与 TTL" in report
    assert "4. [Harness] 多轮多数决策（完成） — 2 轮中 2 轮通过校验，2 轮提案一致" in report
    assert report.index("### 策略分析") < report.index("#### 思考过程") < report.index("### 完整性和冲突校验")
    assert "#### 思考过程" not in markdown_report(_result(_item(strategy_analysis=ANALYSIS)))


def test_markdown_report_clips_long_thinking_excerpts():
    long_output = "x" * 500
    long_detail = "详情" * 400
    thinking = [{"actor": "agent", "stage": "round", "title": "第 1 轮", "detail": long_detail,
                 "status": "ok", "output": long_output, "reasoning": "推理" * 900,
                 "duration_ms": True, "error": "invalid-policy"}]
    report = markdown_report(_result(_item(strategy_analysis={**ANALYSIS, "thinking": thinking})))
    assert ("输出节选：" + "x" * 319 + "…") in report
    assert "推理节选：" + "推理" * 159 + "推…" in report
    assert "（完成）" in report


def _visual_item():
    item = _item()
    item.update(
        vulnerability_status="confirmed",
        validation={"integrity_passed": True, "conflict_free": True, "integrity_issues": [], "conflict_issues": []},
        rendered={
            "modsecurity": 'SecRule REQUEST_URI "@rx ^/demo/run$" "id:1001,deny"',
            "apisix": {"uri": "/demo/run", "plugins": {"response-rewrite": {"status_code": 403}}},
            "openrasp": {"notes": ["限定 Host 与路径"], "plugin_filename": "demo.js",
                         "plugin_source": "RASP.check('command', function(){ return block; });"},
        },
        product_results={
            "waf": {"status": "generated", "message": "ok"},
            "api_gateway": {"status": "generated", "message": "ok"},
            "rasp": {"status": "generated", "message": "ok"},
        },
        strategy_analysis={**ANALYSIS, "thinking": THINKING},
    )
    item["finding"] = {
        "file": "app.py", "line": 11, "vuln_type": "rce", "severity": "high",
        "message": "用户输入直接进入命令执行", "rule_id": "rce-rule", "route": "/demo/run", "method": "GET",
        "source_context": {"file": "app.py", "line": 11, "start_line": 10, "end_line": 12,
                           "code": "  10: def run():\n  11:     os.system(cmd)\n  12:     return 'ok'"},
        "summary_trace": ["run (app.py:10)", "os.system (app.py:11)"],
        "related_locations": [{"role": "command_sink", "file": "app.py", "line": 11},
                              {"role": "entry", "file": "app.py", "line": 10}],
        "vuln": {"title": "命令注入", "description": "未过滤参数进入 os.system",
                 "poc": {"method": "GET", "uri": "/demo/run?c=id", "query": "c=id"}},
    }
    item["policy"] = {
        "policy_id": "CODE-demo", "vuln_type": "rce", "target_host": "demo.internal",
        "target_path": "/demo/run", "target_method": "GET", "ttl_hours": 72,
        "rules": [
            {"rule_id": "R-001", "type": "block_uri", "action": "deny", "stage": "request",
             "priority": 10, "products": ["waf", "api_gateway"], "note": "隔离受影响接口",
             "conditions": [{"field": "uri", "op": "regex", "value": "^/demo/run$"}]},
            {"rule_id": "R-002", "type": "rasp_hook", "action": "deny", "stage": "runtime",
             "priority": 20, "products": ["rasp"],
             "conditions": [{"field": "hook", "op": "in", "value": "command"}]},
        ],
    }
    return item


def test_visual_report_renders_ppt_slide_sections():
    html = visual_report_html(_result(_visual_item()))
    assert html.startswith("<!doctype html>")
    assert "临时防护策略生成工具 · 防护分析报告" in html
    assert "发现 1/1" in html
    assert "app.py:11" in html and "远程代码执行" in html and "高危" in html
    assert "源码节选" in html and 'class="code-line hit"' in html and 'class="code-line sink"' in html
    assert "命中行" in html and "用户输入直接进入命令执行" in html
    assert "综合分析结果" in html and "LLM 策略提案" in html and "LLM 多轮多数" in html
    assert "思考过程" in html and "Harness 编排 3 步 · 智能体推理 1 步" in html
    assert "第 1 轮 · 模型 demo-llm" in html and "321 ms" in html
    assert "模型推理节选" in html and "先比对基线" in html
    assert "问题传播路径与 PoC" in html and "run (app.py:10)" in html and "GET /demo/run?c=id" in html
    assert "WAF · ModSecurity" in html and "SecRule REQUEST_URI" in html
    assert "API 网关 · APISIX" in html and "response-rewrite" in html
    assert "RASP · OpenRASP" in html and "demo.js" in html and "RASP.check" in html
    assert "防护策略（Policy IR）" in html and "R-001" in html and "URI 阻断" in html and "拦截 deny" in html
    assert '<th class="col-priority">优先级</th>' in html and '<td class="col-priority">' in html
    assert "规则引擎基线（0.5.7）" in html and "智能体分析（Harness + LLM）" in html
    assert "策略来源 LLM 多轮多数" in html
    assert "@page{size:A4 landscape" in html and "page-break-after:always" in html
    assert "window.print()" in html and "打印 / 导出 PDF" in html


def test_visual_report_escapes_untrusted_values():
    item = _visual_item()
    item["finding"]["message"] = "<script>alert(1)</script>"
    item["strategy_analysis"]["explanation"] = "<img src=x onerror=alert(1)>"
    item["policy"]["rules"][0]["note"] = "<b>粗体</b>"
    html = visual_report_html(_result(item))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<img src=x" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    assert "<b>粗体</b>" not in html
    assert "&lt;b&gt;粗体&lt;/b&gt;" in html


def test_visual_report_single_item_failed_and_builtin_variants():
    good = _visual_item()
    other = _item(finding_id="g" * 20, finding={"file": "b.py", "line": 3, "vuln_type": "xss", "severity": "low"})
    result = _result(good)
    result["policies"] = [good, other]
    full = visual_report_html(result)
    assert "发现 1/2" in full and "发现 2/2" in full
    single = visual_report_html(result, good)
    assert "发现 1/1" in single
    assert "发现 2/2" not in single and "b.py" not in single

    failed = _item(finding_id="h" * 20, generation_status="failed",
                   error={"code": "GENERATION_FAILED", "message": "策略生成失败"},
                   strategy_analysis={**ANALYSIS, "thinking": THINKING})
    failed_html = visual_report_html(_result(failed))
    assert "生成失败" in failed_html
    assert "GENERATION_FAILED：策略生成失败" in failed_html
    assert "问题传播路径与 PoC" not in failed_html
    assert "防护策略（Policy IR）" not in failed_html
    assert "思考过程" in failed_html

    builtin = _item(validation={"integrity_passed": True, "conflict_free": True})
    builtin_html = visual_report_html(_result(builtin))
    assert "本次使用内置规则引擎（未启用智能体核心算法）" in builtin_html
    assert "本次未启用智能体核心算法（内置规则引擎直接生成策略）" in builtin_html
    assert "思考过程" not in builtin_html

    generic = _visual_item()
    generic["strategy_analysis"] = {**generic["strategy_analysis"], "generic_baseline": True}
    generic_html = visual_report_html(_result(generic))
    assert "通用 draft（无专门映射）" in generic_html
    assert "该漏洞类型无专门策略映射：基线为通用 draft 隔离策略" in generic_html



def test_visual_report_reference_chrome_and_evidence_manifest():
    html = visual_report_html(_result(_visual_item()))
    assert 'http-equiv="Content-Security-Policy"' in html and "default-src 'none'" in html
    assert '<script type="application/json" id="report-data">' in html
    match = re.search(r'<script type="application/json" id="report-data">(.*?)</script>', html, re.S)
    assert match is not None
    data = json.loads(match.group(1))
    assert data["schema"] == "policyguard-report-v1" and data["findingsCount"] == 1
    assert data["verdict"]["label"] == "已生成配置"
    by_id = {entry["id"]: entry for entry in data["evidence"]}
    assert set(by_id) >= {"ev-1-source", "ev-1-waf", "ev-1-apisix", "ev-1-rasp", "ev-1-policy"}
    assert by_id["ev-1-waf"]["state"] == "packaged" and len(by_id["ev-1-waf"]["sha256"]) == 64
    assert by_id["ev-1-source"]["state"] == "frozen"
    assert 'class="report-nav no-print"' in html and 'aria-label="报告目录"' in html
    assert 'href="#overview"' in html and 'href="#finding-1"' in html and 'href="#evidence-manifest"' in html
    assert '<article class="slide" id="finding-1">' in html
    assert '<span class="chapter-no">01</span>' in html and '<span class="chapter-no">02</span>' in html
    assert '<span class="chapter-no">03</span>' in html
    assert 'href="#ev-1-waf"' in html and 'id="ev-1-waf"' in html
    assert 'id="ev-1-source"' in html and 'id="ev-1-policy"' in html
    assert 'data-lang="modsecurity"' in html and 'data-lang="json"' in html and 'data-lang="js"' in html
    assert 'class="copy-btn no-print"' in html and 'class="expand-btn no-print"' in html
    assert 'id="config-dialog"' in html and "showModal" in html
    assert "判定 · 已生成配置" in html and "结构完整性与冲突校验" in html
    assert "证据与清单" in html and "完整 SHA-256" in html

    truncated = _visual_item()
    truncated["finding"]["source_context"]["code"] += "\n  …: 省略"
    page = re.search(r'<script type="application/json" id="report-data">(.*?)</script>',
                     visual_report_html(_result(truncated)), re.S)
    assert page is not None
    states = {entry["id"]: entry["state"] for entry in json.loads(page.group(1))["evidence"]}
    assert states["ev-1-source"] == "truncated"

def test_archive_includes_visual_report_html(tmp_path):
    path = tmp_path / "result.zip"
    write_archive(path, _result(_visual_item()))
    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        html = archive.read(VISUAL_REPORT_FILENAME).decode("utf-8")
    assert VISUAL_REPORT_FILENAME == "防护报告.html"
    assert "防护报告.html" in names
    assert "发现 1/1" in html and "思考过程" in html


def test_write_revision_files_emits_visual_report_assets(tmp_path):
    project_id = "a" * 20
    folder = tmp_path / "projects" / project_id
    folder.mkdir(parents=True)
    item = _visual_item()
    result = {
        "project_id": project_id, "revision": "r0001-abcdef12", "created_at": "2026-12-21T00:00:00+00:00",
        "project_name": "demo", "policies": [item], "warnings": [],
        "download_url": f"/api/v1/code/projects/{project_id}/revisions/r0001-abcdef12/download",
        "combined_validation": {"integrity_passed": True, "conflict_free": True},
    }
    write_revision_files(folder, result)
    base = f"/api/v1/code/projects/{project_id}/revisions/r0001-abcdef12"
    assert result["visual_report_url"] == base + "/visual-report"
    assert result["report_url"] == base + "/report"
    assert item["visual_report_url"] == base + f"/findings/{item['finding_id']}/visual-report"
    revision_html = folder / "r0001-abcdef12.html"
    finding_html = folder / "r0001-abcdef12" / f"{item['finding_id']}.html"
    assert revision_html.is_file() and finding_html.is_file()
    assert "发现 1/1" in finding_html.read_text(encoding="utf-8")
    assert "思考过程" in revision_html.read_text(encoding="utf-8")
    assert (folder / "r0001-abcdef12.md").is_file()
    assert (folder / "r0001-abcdef12.json").is_file()
