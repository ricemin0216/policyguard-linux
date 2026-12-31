# 防护报告 HTML 参照动态验证报告改版（2026-12-31，第 7 条要求，v0.58.0）

## 结论摘要

- 共享模块 `visual_report.py`（系统 `app/core/` 与引擎 `policyguard_engine/core/` 字节一致）
  生成的 `防护报告.html` 参照动态验证报告（`report-data` JSON + 内联 CSS/JS 的自包含单文件）
  完成改版：保留原 PPT 式逐发现分页内容与 `@page A4 landscape` 打印样式，新增
  **CSP、内嵌 report-data JSON、吸顶目录导航、判定概览与编号章节、证据引用锚点与
  SHA-256 证据清单、渲染配置块复制/放大对话框、客户端语法高亮**。
- 浏览器内实测（Qoder 内置浏览器加载生成报告）：`report-data` 可解析（schema
  `policyguard-report-v1`）、5 条证据、10 个引用锚点全部命中目标、配置块高亮 14 个 token、
  吸顶导航 sticky、放大对话框可打开（标题/内容正确）并关闭、控制台 0 error/warning。
- 新增回归测试（系统 `tests/test_strategy_analysis_report.py` 与引擎同名文件各 1 项），
  断言 CSP、report-data 结构/证据状态、吸顶目录、章节编号、引用/锚点、data-lang、
  复制/放大按钮、dialog 及判定文案；原 13 项报告/归档/端点测试全部保持通过。

## 参照的动态验证报告特征 → 本报告落地

| 动态验证 HTML 特征 | 本报告实现 |
| --- | --- |
| 单文件自包含 + CSP `default-src 'none'` | `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:">`，无外部资源 |
| 内嵌 `<script type="application/json" id="report-data">` | `policyguard-report-v1`：项目/修订/生成时间/判定（state/label/summary）/发现摘要（文件、行号、类型、等级、状态、引擎、策略 ID、规则数）/证据清单/warnings；JSON 内 `<>&` 转义为 `\u003c/\u003e/\u0026` |
| 顶部判定徽标 + 结论摘要 + 验证层级/入口 | 「报告概要」章节：`判定 · 已生成配置 / 待绑定模板 / 部分待绑定 / 存在失败项 / 全部生成失败` 徽标 + 一句话结论 + 发现数/漏洞类型/组合校验/证据条目/验证层级（结构完整性与冲突校验，不含动态复验）/目标入口 |
| 编号章节 | 章节编号徽标：`01` 报告概要、`02..N` 逐发现、`NN` 证据与清单 |
| 吸顶导航 / 目录（TOC） | `<nav class="report-nav no-print" aria-label="报告目录">`：概要与各发现锚点、证据清单链接；IntersectionObserver 高亮当前分区并设置 `aria-current` |
| 正文 citation 锚点链到证据 | 源码节选、WAF/APISIX/OpenRASP 渲染、防护策略 IR 块带 `id="ev-N-…"`，标题旁 `证据` 引用链接直达；清单行提供反向跳转 |
| manifest 列 sha256（frozen/packaged/truncated） | 「证据与清单」表：类别/名称/状态标签（`冻结`=原文未截断、`截断`=节选含省略号仅对节选计算、`打包`=随交付包生成的配置原文，附 title 提示）/字节数/完整 SHA-256（短码+完整值） |
| hljs 高亮、复制按钮 | 配置块 `data-lang="modsecurity|json|js"`，内联 JS 客户端 token 化着色（`tok-k/s/c/n/v`），不破坏服务端原文与测试断言；`复制` 按钮使用 `navigator.clipboard` 并回退 `execCommand`，反馈 `已复制/复制失败` |
| tooltip / dialog / details / 打印样式 | 状态/完整哈希 `title` 提示；`放大` 按钮打开 `<dialog id="config-dialog">`（showModal，点背景/关闭按钮退出）；思考过程推理沿用 `<details>`；打印保留 `@page{size:A4 landscape`、`page-break-after:always`、`window.print()`，`no-print` 隐藏导航/按钮/对话框 |

## 修改文件

- `policy-guard-0.5.7/app/core/visual_report.py` 与 `policyguard-agent/policyguard_engine/core/visual_report.py`：
  新增 `_sha256_text`/`_canonical_json`/`_evidence_items`/`_overall_verdict`/`_overview_section`/
  `_manifest_section`/`_nav`/`_report_data`/`_excerpt_block`/`_DIALOG_HTML`/`_JS`；`_slide`/
  `_source_card`/`_product_card`/`_products_row`/`_rules_card` 增加发现序号与证据锚点；`_CSS`
  追加导航/概览/引用/复制对话框/高亮/清单样式；`visual_report_html` 输出 CSP、导航、概览、
  证据清单、对话框、report-data 与内联脚本。未改变既有内容的文案与类名（原测试断言全部保留）。
- 测试：系统与引擎 `tests/test_strategy_analysis_report.py` 各 +1 项
  `test_visual_report_reference_chrome_and_evidence_manifest`（另验证源码节选含省略号时为
  `truncated` 状态）。

## 验证

- 定向：系统 `tests/test_strategy_analysis_report.py` 14 passed；Agent
  `tests/engine/test_strategy_analysis_report.py` + `tests/test_analysis_report.py` 25 passed。
- 浏览器内检查（file:// 加载生成报告）：见结论摘要；`node --check` 校验内联 JS 语法通过。
- 报告 PDF（`report_pdf.py`，reportlab 独立绘制）：v0.65.0 已补齐「01 报告概要」判定概览、发现页编号章节与「证据与清单」章节（与 HTML 对应），版式仍为独立 reportlab。

## 局限

- 截图未获取（内置浏览器无用户可见视口时 `NATIVE_BROWSER_VIEWPORT_UNAVAILABLE`），交互与
  DOM/样式经 evaluateScript 验证。
- 语法高亮为轻量客户端 token 着色（非完整 hljs 语法树），不引入外部依赖；证据清单的
  SHA-256 是报告生成时对当前报告内对应内容（源码节选/渲染配置/策略 IR）计算，并非独立
  归档文件的哈希。
