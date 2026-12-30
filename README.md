# PolicyGuard 0.5.7 + policyguard-agent（Linux 化 · 本地引擎 · 离线部署）

[![CI](https://github.com/ricemin0216/policyguard-linux/actions/workflows/ci.yml/badge.svg)](https://github.com/ricemin0216/policyguard-linux/actions/workflows/ci.yml)

PolicyGuard 0.5.7（临时防护策略生成工具）及其 Agent 的 Linux 化交付仓库：Agent 内置 0.5.7 引擎，
可完全脱离原系统在本机 / 离线机器上运行（CLI、本地 HTTP API、MCP stdio），并提供 Linux / Windows / macOS 离线包。
当前 Agent 版本 **v0.50.0**（三平台离线包见 GitHub Releases）。

## 目录

| 路径 | 内容 |
| --- | --- |
| `policy-guard-0.5.7/` | 系统源码（0.5.7，约 5,900 行）+ `deploy/linux/`（systemd 单元 + 启停脚本）；Docker 部署见其 README |
| `policyguard-agent/` | Agent：`policyguard_engine/`（vendored 0.5.7 引擎）、`policyguard_agent/`（本地引擎/本地 API/CLI/MCP）、`deploy/{linux,prod,windows}/`、`scripts/build_offline_bundle.{sh,ps1}` |
| `LINUX化说明.md` | 交付包解析、Windows 专有实现盘点与 Linux 化改动、验证记录 |
| `agent脱离原系统迁移方法.md` | 把系统能力迁移进 Agent 的设计与落地记录 |

## 离线包（推荐）

GitHub Releases 与 Actions artifacts 提供三平台自包含离线包（内置引擎 + 离线 wheels + semgrep-core）：

- 下载 Release 附件（https://github.com/ricemin0216/policyguard-linux/releases ）或 `gh run download -R ricemin0216/policyguard-linux -n policyguard-agent-offline-linux-X64`（Windows 为 `-windows-X64`，macOS 为 `-macos-ARM64`）
- 推 `v*` tag 会自动触发 [Release 工作流](.github/workflows/release.yml)：三平台构建离线包 → 离线安装/死代理 `run/scan` 验证 → 上传资产并发布 Release
- 解压后安装运行：
  - Linux / macOS：`sh install.sh`，`./run.sh health --engine local`，
    `./run.sh run --engine local --project-id demo --source examples/demo_project/source.zip --defects examples/demo_project/defects_real.json --out runs`
  - Windows：`powershell -ExecutionPolicy Bypass -File .\install.ps1`，`.\run.cmd health --engine local`（`run` 参数同上）

## 本地引擎快速开始（源码）

```sh
cd policyguard-agent
python3 -m venv .venv && .venv/bin/python -m pip install -e '.[dev]'
.venv/bin/pg-agent health --engine local
.venv/bin/pg-agent run --engine local --project-id demo \
  --source examples/demo_project/source.zip --defects examples/demo_project/defects_real.json --out runs --workers 2
.venv/bin/pg-agent scan --source examples/demo_project/source.zip --defects-out defects.json   # 本地静态扫描，需 semgrep-core
.venv/bin/pg-agent run --engine local --project-id scanned --source examples/demo_project/source.zip --defects defects.json --out runs
.venv/bin/pg-agent serve --port 27100                              # 本地 HTTP API（127.0.0.1）
.venv/bin/pg-agent mcp                                           # MCP stdio（21 个工具，默认 local）
.venv/bin/pg-agent evaluate --summary-only                        # 内置固化样本评估（131/131 生成、113/113 校验、8/8 类型）
.venv/bin/pg-agent strategy-types                                 # 内置策略类型与漏洞映射
.venv/bin/pg-agent verify-llm --rounds 1 --json                   # LLM 配置自检（内置 XSS + 无映射用例，需先配置 PG_AGENT_LLM_* / agent.env）
.venv/bin/pg-agent generate --vuln policyguard_engine/assets/samples/vulns/sql_injection_query.json --policy-out policy.json   # 策略生成+校验+渲染（默认全部四类）
.venv/bin/pg-agent validate --policy policy.json --json           # 策略完整性/冲突校验（未通过退出码 1）
.venv/bin/pg-agent render --policy policy.json --target modsecurity   # 渲染单一产品配置（abstract/modsecurity/openrasp/apisix）
.venv/bin/pg-agent export-docx --vuln policyguard_engine/assets/samples/vulns/sql_injection_query.json --out report.docx --targets all   # 策略与校验 Word 报告导出
.venv/bin/pg-agent analyze --vuln policyguard_engine/assets/samples/vulns/sql_injection_query.json --out analysis.json   # 策略分析：思考过程 + 可视化 HTML + 原生 PDF 报告（--no-visual-report/--no-pdf-report 可关闭）
```

- 日志与错误：`PG_AGENT_LOG_LEVEL`（默认 WARNING）/`PG_AGENT_LOG_FILE`/`PG_AGENT_LOG_FORMAT=text|json`（`Bearer`/token 自动脱敏）；CLI 错误统一 `错误：...` 输出到 stderr，退出码 0 成功 / 1 错误 / 2 run 含失败项 / 130 中断，`PG_AGENT_DEBUG=1` 保留完整堆栈
- MCP 工具权限与限速：`PG_AGENT_TOOL_SCOPES`（`read/scan/task/llm` 或 profile `readonly|standard|full`）、`PG_AGENT_TOOL_ALLOW` / `PG_AGENT_TOOL_DENY`、`PG_AGENT_TOOL_RATE_LIMIT`（默认 120 次/60s，0 关闭）/`PG_AGENT_TOOL_RATE_WINDOW`/`PG_AGENT_TOOL_RATE_LIMITS`（如 `pg_run=4,pg_scan_source=6`）；CLI：`pg-agent mcp --scopes readonly --rate-limit 60 --tool-rate-limits pg_run=4`；拒绝/限速返回 `PermissionDenied`/`RateLimited`

- 引擎数据目录：`--engine-data` / `PG_AGENT_ENGINE_DATA`（默认 `pg_agent_engine/`，含 `bindings.json`）
- 默认引擎：**v0.50.0 起 `pg-agent` 所有命令与 MCP 工具默认 `--engine local`**（进程内 vendored 0.5.7 引擎，不需要也不调用原 PolicyGuard 服务/网关/Token）；显式 `--engine remote` 或 `PG_AGENT_ENGINE=remote` 才走远程五接口模式
- 详见 [policyguard-agent/docs/本地引擎与离线部署.md](policyguard-agent/docs/本地引擎与离线部署.md)、[policyguard-agent/README.md](policyguard-agent/README.md)

## 部署方式

- 单机离线 / 本地引擎：`pg-agent run --engine local` / `pg-agent serve`（无需服务、网关、Token）
- 系统保留前后端 + 核心算法委托 Agent：启动 `pg-agent serve --port 27100`，登录管理后台 →「核心算法设置」即可切换智能体核心算法、填写 Agent 地址/Token、测试连接并保存（立即生效、无需重启；配置写入 `<data_dir>/settings/core_algorithm.json` 并逐字段覆盖环境变量），也兼容环境变量 `POLICY_GUARD_CORE_BACKEND=agent` + `POLICY_GUARD_AGENT_URL=http://127.0.0.1:27100`（可选 `POLICY_GUARD_AGENT_TOKEN`/`POLICY_GUARD_AGENT_FALLBACK=builtin|none`）；Windows `deploy/windows/start.ps1` 会同时启动 `agent-api.pid`（127.0.0.1:27100），从而把策略生成核心交给 Agent；校验/渲染/打包/报告/审批与全部页面路由仍在系统，前端结果页展示“智能体/内置/回退”标记与 `strategy_analysis`（模式/来源/模型/轮次一致/解释/回退原因），`防护报告.md`（单条/批次/修订/ZIP/集成任务）与历史记录（`protection_history` 字段 + 历史表“分析来源”列）同步写入并展示分析记录（无字段内置结果不变），网页端同时展示思考过程轨迹与“可视化防护报告（PPT 风格·可打印为 PDF）”区块（iframe 预览、下载 HTML、打印/导出 PDF）；见 [policyguard-agent/docs/系统智能体核心算法对接.md](policyguard-agent/docs/系统智能体核心算法对接.md)
- 系统 + 参考网关（Linux 无 Docker）：[policyguard-agent/deploy/linux/README.md](policyguard-agent/deploy/linux/README.md)（init/start/status/stop + systemd）
- 系统单跑（Linux 无 Docker）：[policy-guard-0.5.7/deploy/linux/README.md](policy-guard-0.5.7/deploy/linux/README.md)
- 生产加固：[policyguard-agent/deploy/prod/README.md](policyguard-agent/deploy/prod/README.md)（nginx TLS + Token + IP 白名单）；Windows：[deploy/windows/README.md](policyguard-agent/deploy/windows/README.md)

## CI 与验证

[.github/workflows/ci.yml](.github/workflows/ci.yml) 在 Linux / Windows / macOS 真实 runner 上执行：

- Agent mypy strict 类型检查（`policyguard_agent/` 42 + vendored `policyguard_engine/` 43 = 85 个源文件 0 错误）
- 引擎/系统漂移检查（`policyguard-agent` 下 `python scripts/check_engine_drift.py`：`registry.py`、`rules/scanning.yml` 与 244 个固化样本哈希一致；40 个共享模块 AST 语义对比，53 项已登记差异、0 项未登记漂移）
- Agent 全量 pytest（512 项，含默认引擎 local 3 项（v0.50.0：`AgentConfig`/`from_env` 默认值与 `PG_AGENT_ENGINE` 覆盖、默认 CLI `health`/`run` 走 `local://engine`、`build_client` 默认 `LocalEngineClient`）、107 项从系统迁移的引擎测试、扩样与 Go 回归测试（20 个 2026-12-18 新增扫描案例 + 12 个 Go 案例 / 12 条合成确认记录 / 12 个精确策略案例）、真实源码泛化测试（C++/Rust/C# 扩展与规则、Go/PHP/JS 类别语义、测试文件排除与 include_tests 切换）、扫描预算与 partial 诊断测试、评估接口与策略类型测试（7 项）、策略 Word 导出测试（6 项）、策略生成/校验端点测试（4 项）、策略 CLI 与 MCP/CLI 共享实现测试（4 项）、策略分析核心与系统核心算法委托测试（14 项：引擎基线/LLM 多轮多数/校验门/回退/本地 API/限速桶）、报告/历史写入测试（系统与引擎各 5 项：防护报告“策略分析”段、ZIP 与 protection_history）、源码片段上下文测试（系统 5 项 + Agent 2 项：±3 行/≤1200 字、开关/路径安全、提示词含源码与调用链）、静态 vs 智能体对比脚本测试（`tests/test_compare.py` 9 项：假 LLM 双跑与 Markdown、静态基线确定性、zip 源码片段/项目 payload、参数校验、清单加载/选择、未映射发现过滤、多样本聚合与多子图 Markdown、真实双样本清单/SHA-256 校验、无映射发现通用 draft 基线对比；默认双样本为 Apache Arrow OSS-Fuzz-28750 多语言复杂样本与 Apache Tomcat CVE-2018-8037 高并发样本，取自 `vuln_sources_300` 修复前 parent 快照）、无映射 finding 通用 draft 基线测试（Agent 6 项 + 系统 4 项：LLM 激活时构造 `block_uri`+`rasp_hook` 通用 draft 基线并校验/回退/提示词说明，无 LLM/engine 模式/已确认保持 `UNSUPPORTED_VULNERABILITY`；系统 agent 后端放行、builtin 不变；报告/前端展示 `generic_baseline`；`--include-unmapped`）、扫描并发调度与 Python 语义分析优化（`tests/test_scan_scheduler.py` 5 项：默认 2 并发/自动 jobs、env 覆盖、显式 jobs 优先、并发上限/统计、排队超时；`category_analysis._python_findings` 热路径优化后 Arrow/Tomcat 21/12 逐条一致；8 并发实测 Arrow 39.35s/640MB、Tomcat 123.41s 全 8 成功）、DSH 调度层与 Agent 调度增强（`tests/test_dsh.py` 7 项 + `test_analysis.py` LLM profiles 2 项 + `test_local_api.py` request-id/instance-id 2 项：SQLite 任务队列/最少负载路由/重试与幂等/终态不重试/超时取消/并发上限/HTTP API 与 MCP 代理；`pg-agent dsh`、`pg-agent dsh-mcp`）、`pg_analyze_policy` MCP 工具（`tests/test_tools.py` +2：finding/vulnerability 引擎分析、UNSUPPORTED 错误码、LLM profile 路由与解释；MCP/DSH 工具列表 21 项）、环境配置文件自动加载（`tests/test_env_file.py` 6 项：`PG_AGENT_ENV_FILE`/默认 `~/.config/policyguard/agent.env` 解析加载、不覆盖已有进程 env、权限警告、非法行报错、CLI 自动加载、XDG 默认路径；`examples/agent.env.example`）、策略类型白名单与未知 `rule.type` 拦截（提示词限定 `rule.type` 仅限 8 类内置 `STRATEGY_TYPES`，Agent 与系统 `validator/integrity.py` 对未知类型报 `SYNTAX_ERROR` 并使该轮 `invalid-policy` 回退基线；Agent `tests/test_analysis.py` 1 项 + `tests/engine/test_acceptance.py` 1 项、系统 `tests/test_acceptance.py` 1 项；真实 `deepseek-flash` 复验通过）、LLM 配置自检命令 `pg-agent verify-llm`（`tests/test_verify_llm.py` 6 项：假 OpenAI 兼容端点验证提示词类型白名单与 `Authorization` 透传、未知 `rule.type` 被校验门拒绝后仅解释回退基线、HTTP 500 回退 `engine-fallback` 判失败、返回策略含未知类型判失败、配置/rounds/case 校验、CLI 文本/JSON/`--out` 与退出码；真实 `deepseek-flash` 1 轮 2/2 通过）、harness/MCP 路径沙箱（`tests/test_path_guard.py` 5 项：`PG_AGENT_ALLOWED_ROOTS`/`--allowed-roots` 解析与 `..`/前缀绕过拒绝、工具显式路径与默认输出/读路径越界返回 `PathNotAllowed`/`PATH_NOT_ALLOWED`、未配置时保持原行为、env/CLI 接线；`pg_monitor`/`doctor`/`/healthz` 暴露 `pathSandbox`）、MCP HTTP 接入（`tests/test_mcp_http.py` 5 项：`POST /mcp` 与 `/api/v1/mcp` 的 initialize/tools/list/tools/call/notification 202/批量/错误码/GET 405、`Accept: text/event-stream` 时 JSON 或 SSE 响应协商与 `Cache-Control: no-cache`、Bearer 鉴权与 `tools` 路由桶限速、继承路径沙箱 `PATH_NOT_ALLOWED`）、引擎/系统漂移检查（`policyguard_agent/engine_drift.py` + `scripts/check_engine_drift.py`：`registry.py`/`rules/scanning.yml`/244 个固化样本 SHA-256 一致，39 个共享模块 AST 语义对比（归一化导入/注解/文档字符串），37 项已登记差异、未登记漂移 0；CI Linux job 新增执行步骤；系统 validator 同步空值与 CIDR 缺失值防护，系统 `tests/test_acceptance.py` +2；`tests/test_engine_drift.py` 3 项：真实仓库通过、归一化忽略导入/注解/文档字符串、合成未登记语义与资产漂移可检出）、真实 LLM 对比演示固化（`compare_static_vs_agent.py` 启动自动加载 `agent.env`；多轮选用提案时解释改为取所选提案对应轮次的解释（新增 `test_analysis.py` 1 项），修复解释-only 多数轮与最终提案不一致；`test_compare.py` +1 验证脚本加载 `PG_AGENT_ENV_FILE`；真实 `deepseek-flash` rounds=3 双样本 30 次调用演示报告 `docs/agent_compare_demo_2026-12-22.{md,json}` 与 [对比演示操作清单](policyguard-agent/docs/对比演示操作清单.md)）、真实本地模型多轮稳定性复验（MLX Qwen2.5-3B/7B/0.5B-4bit：3B 在 sql_injection 3/3、5/5 一致通过校验、其余 5/6 回退基线；7B 覆盖率 3/6 且有效用例 3/3 一致、但跨 3 次调用指纹不同；0.5B 全部回退；`scripts/verify_analysis_stability.py` + `docs/agent_local_llm_stability_2026-12-21.{md,json}`）、17 项运维命令测试（`doctor`/`runs`/`report`/`prune`）、本地引擎/本地 API/本地扫描/本地 code workflow/serve 鉴权限速 TLS/日志与错误处理/MCP 编排/策略/监控/报告/权限限速工具测试、Agent 侧思考过程与可视化结果（`tests/test_analysis_report.py` 11 项 + `tests/test_analysis_api.py` +2、`tests/test_tools.py` +1、`tests/test_path_guard.py` 扩展、`tests/test_local_code_workflow.py` +2、`tests/test_local_engine.py` +1、`tests/test_package.py` +1、`tests/test_cli.py` +1、`tests/conftest.py` autouse 环境隔离）、Agent 原生 PDF 报告（v0.46.0：`tests/test_report_pdf.py` 4 项 + `tests/test_analysis_report.py` +2、`tests/test_package.py` +2、`tests/test_analysis_api.py` +1、`tests/test_local_code_workflow.py` +1、`tests/test_tools.py` +1 及 CLI/本地引擎/路径沙箱扩展；CLI `--pdf-report-out`/`--no-pdf-report`、HTTP `POST /api/v1/analyze/policy/visual-report.pdf` 默认 inline/`?download=1` 附件、MCP `pdf_report_out`、交付包自动补齐 `防护报告.pdf`）、Agent 扩展规则与扫描优化（`tests/test_scan_rules.py` 12 项 + `tests/engine/test_scanner_optimizations.py` 11 项：`policyguard_agent/assets/rules/extension.yml` 28 条污点规则覆盖 Python/Java/JavaScript·TypeScript/PHP/Go，新增 10 类可检测漏洞，`PG_AGENT_EXTENSION_RULES=0` 可关闭；10 条扩展规则补充已审核净化函数、`java.file_upload` 仅匹配 `javax.servlet.http.Part.write`，`scan_rules.py` 为 11 条基础规则在内存中叠加净化函数（不改动基础规则资产）；规则 JSON 优先加载、Python AST 共享缓存、摘要/类别分析与 semgrep-core 并发、单遍掩码花括号配对、`os.walk` 剪枝、源码行缓存、Java 整数溢出忽略字面量操作数）、无映射漏洞类型补全与可检测范围扩大（v0.48.0：`tests/engine/test_category_expansion.py` 7 项 + `tests/test_unmapped_expansion.py` 3 项：10 类原无映射漏洞 integer_overflow/use_after_free/session_fixation/sensitive_data_exposure/weak_randomness/postmessage_origin/insecure_tls/business_logic/race_condition/redos 补全 `VULN_STRATEGY_MAP`（19→29 类）与 `RASP_HOOK_MAP`、攻击特征、`CWE_TYPES`（+15）、描述别名与中文名，`buffer_overflow`（CWE-125/787/457/119）仍保持无映射；Python/JS/Java/Go/PHP 类别语义新增弱随机数、TOCTOU 竞态、敏感字段日志泄露、ReDoS 检测且安全对照 0 误报；`extension.yml` 追加 6 条 CSRF/点击劫持配置规则，扩展共 34 条=28 污点+6 配置，29 类映射漏洞全部具备检测覆盖；`test_scan_rules.py` 扩展为 34 条规则与 8 处配置命中）、弱认证/弱密码学/资源耗尽映射与六语言类别语义（v0.49.0：`tests/engine/test_auth_crypto_resource.py` 7 项 + `tests/test_unmapped_expansion.py` 4 项：`weak_authentication`/`weak_crypto`/`resource_exhaustion` 补全 `VULN_STRATEGY_MAP`（29→32 类）与 `RASP_HOOK_MAP`，`CWE_TYPES` 35→143（CWE-287/306/307 等→weak_authentication，CWE-327/326/325 等→weak_crypto，CWE-400/770/835 等→resource_exhaustion，另扩充 sensitive_data_exposure/unauthorized_access/path_traversal 等；CWE-125/787/457/119/444/843 等仍无映射），Python/JS/Java/Go/PHP/C 六语言类别语义新增硬编码口令比较、MD5/SHA1/DES/RC4 弱算法、无限循环与请求控制循环次数检测且安全对照 0 误报；漏洞数据集 2250 条 CWE 映射覆盖率 991→1971（44.0%→87.6%）））
- 系统 0.5.7 测试（本机 Windows 213 passed/46 skipped/1 warning，共 259 项，含 `tests/test_core_settings.py` 5 项：管理后台核心算法设置默认值/管理员权限/URL 与 Token 校验及持久化/无重启运行时切换/环境变量来源与优先级/测试连接成功·401·不可达/前端面板契约、`tests/test_agent_core_backend.py` 11 项系统→Agent 委托/对齐/回退/严格模式/无映射通用 draft 放行与失败、`tests/test_frontend_analysis.py` 4 项前端智能体标记/`strategy_analysis` 展示契约、`tests/test_strategy_analysis_report.py` 6 项服务端报告/历史记录写入 `strategy_analysis` 与 `tests/test_source_context.py` 5 项源码片段上下文、`tests/test_acceptance.py` 3 项未知策略类型/空值覆盖/CIDR 缺失值防护）与 `deploy/linux` 自检 + 网关端到端（Token 401/404 → TLS 网关 → 真实 0.5.7 服务 → Agent CLI）
- MCP stdio 本地模式冒烟
- 离线包构建 → 仅本地 wheel 离线安装 → 死代理环境 `health/doctor/run/runs/evaluate/strategy-types/export-docx/generate/validate/render/analyze --pdf-report-out`（校验 `%PDF-` 与交付包 `防护报告.pdf`）→ `scan` → 上传三平台离线包 artifact

推 `v*` tag 会触发 [.github/workflows/release.yml](.github/workflows/release.yml)：三平台构建离线包 → 离线安装 / 死代理 `run/scan/analyze --pdf-report-out` 验证 → 上传到对应 GitHub Release 并发布。

## 边界

- 只生成临时防护配置建议（ModSecurity / OpenRASP / APISIX），**不自动部署**；`AWAITING_APPROVAL` 需人工审批、加载与业务回归。
- 未配置目标地址/路由的缺陷输出 `TEMPLATE`（待绑定模板），不伪造地址；静态扫描结果为候选发现，不代表漏洞已确认或代码安全。
- 本地引擎为 0.5.7 vendor 副本（`ENGINE_VERSION = "0.5.7"`）；`pg-agent serve` 默认只监听回环、未启用鉴权，支持 `--api-token` Bearer 鉴权、`--tls-cert/--tls-key` HTTPS、`--http-rate-limit/--http-route-limits` 路由桶限速、`--scan-max-concurrency/--scan-queue-timeout` 扫描并发调度与 `--allowed-roots`/`PG_AGENT_ALLOWED_ROOTS` harness/MCP 工具路径沙箱；多 worker 调度层 `pg-agent dsh`（SQLite 任务队列/最少负载路由/重试幂等/取消）+ `pg-agent dsh-mcp` MCP 代理，详见 `policyguard-agent/docs/DSH调度层.md`。
- 扫描支持 10 类语言（Python/Java/JavaScript/TypeScript/PHP/C/C++/Go/Rust/C#）；默认排除测试目录/测试文件（`--include-tests`/`include_tests` 可包含），`vuln_sources_300` 覆盖 300/300 样本；基础 40 条本地 Semgrep 规则（`rules/scanning.yml`，与系统 0.5.7 字节一致；含 C++ 3、Rust 4、C# 5 条）；Agent 扫描默认合并扩展规则 `policyguard_agent/assets/rules/extension.yml`（28 条污点规则 + 6 条配置/搜索规则（CSRF 防护关闭、点击劫持防护关闭），覆盖 Python/Java/JavaScript·TypeScript/PHP/Go；`PG_AGENT_EXTENSION_RULES=0` 或 `POLICY_GUARD_EXTENSION_RULES=0` 可仅用基础规则集），新增可检测 10 类漏洞（ssti/xxe/deserialization/open_redirect/xpath_injection/ldap_injection/file_upload/nosql_injection/prototype_pollution/crlf_injection），且 10 类原无映射漏洞（integer_overflow/use_after_free/session_fixation/sensitive_data_exposure/weak_randomness/postmessage_origin/insecure_tls/business_logic/race_condition/redos）以及 weak_authentication/weak_crypto/resource_exhaustion 已补全策略映射，32 类策略映射漏洞全部具备检测覆盖（扩展规则 + 基础规则 + 类别语义）；扫描热路径已优化（规则 JSON 优先加载、Python AST 单次解析共享缓存、摘要/类别分析与 semgrep-core 并发、单遍掩码花括号配对、`os.walk` 剪枝与源码行缓存）；扩展规则中 10 条补充已审核净化函数且 Agent 层为 11 条基础规则叠加净化函数（如 `HTMLFilter.filter`、`DOMPurify.sanitize`、`os.path.basename`，基础规则文件保持字节一致），310 例固化扫描评估 TP 188/FP 0/FN 0。
- 0.5.7 除登录/管理后台/静态 UI 外的 `/api/v1` 路由已全部迁移到本地 HTTP：五个对接接口、`/api/v1/code/*` 批量上传与修订工作流、`/api/v1/run`、`/api/v1/scan`、`/api/v1/evaluate`、`/api/v1/strategy-types`、`/api/v1/policies/generate|validate|export`（Word 经 `python-docx`）与 `POST /api/v1/analyze/policy`（系统核心算法委托）；另提供 MCP HTTP 端点 `POST /mcp`（别名 `/api/v1/mcp`，无状态 JSON-RPC 2.0，21 工具与 stdio 同契约）；同时提供 CLI `evaluate`/`strategy-types`/`verify-llm`/`generate`/`validate`/`render`/`export-docx` 与 MCP `pg_evaluate`/`pg_strategy_types`/`pg_export_policy`/`pg_generate_policy`/`pg_validate_policy`/`pg_render_policy`；网页 UI、登录与管理后台未迁移。
- 源码片段上下文（v0.29.0）：`POLICY_GUARD_SOURCE_CONTEXT=auto|on|off`（默认 auto 跟随 agent 模式）；仅附加命中行 ±3 行（单行 ≤240 字、总计 ≤1200 字）并随分析请求发送给 Agent，供提示词引用具体代码行/调用链解释代码块与效果；默认 builtin 不保留 src 片段。
- 真实本地模型多轮稳定性复验（2026-12-21，v0.27.0）：Apple Silicon MLX 本地 `Qwen2.5-3B-Instruct-4bit`（temperature=0、max_tokens=1024、无出网）在 `sql_injection_query` 上 3/3、5/5 与跨 3 次调用 11/11 轮同规则指纹同解释；其余 5/6 用例未产出通过校验的提案（3 例仅解释、2 例空响应）按设计回退 0.5.7 规则引擎基线；0.5B 全部回退；模型权重未入库，不构成生产质量承诺；7B（v0.28.0）覆盖率提升至 3/6（xss_reflected/rce_command/草稿 SQL 注入各 3/3 一致），但草稿用例跨 3 次独立调用规则指纹不同（rounds=5 等于基线），单轮约 57.79 s 需调大 `PG_AGENT_LLM_TIMEOUT_SECONDS`。详见 `policyguard-agent/docs/agent_local_llm_stability_2026-12-21.md`。
- 系统核心算法委托（v0.24.0，`POLICY_GUARD_CORE_BACKEND=agent`）：仅替换策略生成核心（finding 生成与 `/api/v1/policies/generate`），静态扫描/校验/渲染/报告/审批与全部页面路由仍在系统；Agent 侧未配置 LLM 或 LLM/校验失败时回退 0.5.7 引擎基线；LLM 为可选增强（本地 Ollama 或内网 OpenAI 兼容 API），多轮表决是规则指纹多数启发式，不是统计置信度；LLM 仅收到 finding 元数据与至多 300 字 `excerpt`。
- 智能体思考过程与可视化/PDF 报告（v0.44.0–v0.46.0）：`analyze_policy` 结果含 `thinking` 思考过程轨迹（Harness 编排 + 智能体推理）；CLI `pg-agent analyze`、本地 HTTP `POST /api/v1/analyze/policy/visual-report`（PPT 风格 HTML）与 `POST /api/v1/analyze/policy/visual-report.pdf`（reportlab 原生 PDF，默认 inline、`?download=1` 附件）、MCP `pg_analyze_policy` 的 `visual_report_out`/`pdf_report_out`、本地代码工作流修订与离线交付包均产出 `防护报告.html` 与原生 `防护报告.pdf`（可在 harness 内直接打开/下载，无需浏览器打印；自动发现平台 CJK 字体，`PG_AGENT_PDF_FONT`/`PG_AGENT_PDF_FONT_BOLD` 可覆盖）；系统 0.5.7 网页端与报告同步展示思考过程与可视化防护报告（`/visual-report` 端点、iframe 预览、打印/导出 PDF）。
- Agent 扩展规则（`policyguard_agent/assets/rules/extension.yml`）为 Agent 层追加的 28 条污点规则 + 6 条配置/搜索规则（CSRF 防护关闭、点击劫持防护关闭，`severity: ERROR`，CWE-352/CWE-1021），基础规则 `rules/scanning.yml` 与系统 244 个固化样本保持字节一致；扩展规则新增的 10 类检测为内部回归口径（扫描发现仍为 `candidate`），系统 0.5.7 内置扫描器不含该扩展规则集。扩展规则中 10 条含已审核净化函数（如 `ldap.filter.escape_filter_chars`、`URLEncoder.encode`、`parseInt`、`basename`、`url.QueryEscape`），Agent 层另为 11 条基础规则在内存中叠加净化函数覆盖（如 `HTMLFilter.filter`、`Encode.forHtmlContent`、`DOMPurify.sanitize`、`shlex.quote`，不修改字节锁定的基础规则文件）。
