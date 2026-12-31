# 临时防护策略生成工具 0.5.7

0.5.7 配置包采用“配置包清单.json”和“防护策略.json”，原提醒位置展示中文漏洞类型与严重等级；缺失等级显示“未评级”。验证范围说明保留在报告及使用说明的“验证说明”中。历史包需重新生成才会使用新名称。

0.5.6 对齐上游接口文件：项目仅按路径 ID 选择，可选 body.projectId 不再触发额外一致性拒绝；五个对接接口 JSON 成功与错误响应显式声明 UTF-8。交付契约 2.1.2 保留原始文件供对照，并消除原 YAML 的冲突响应定义重叠。

0.5.5 根据扩展样例修正 Java MIME 变更、Writer 覆盖、setHeader/格式化输出和原始脚本上下文；完善 Python 关键词参数、相对导入、函数绑定覆盖及分支合并。新生成配置统一 IPv6 主机、动态路径及请求方法限制，被整路由隔离覆盖的细粒度建议作为未激活备选写入报告，避免重复配置。

0.5.4 增加 Servlet HTML 响应中的 Java 反射型 XSS 检测，支持直接输出和本地 Writer 别名；对 HTML 编码、纯文本及常量输出做对照验证。Python 跨文件 SQL 流程按请求调用位置分别报告，保留 SQL 执行点和静态调用链，避免共享辅助函数的多个接口被合并。页面及防护报告同步显示实际 SQL 执行点。检测仅覆盖有界静态模式，不能据此保证所有 Java XSS 或动态 Python 调用均可识别。

0.5.3 在配置包使用说明和页面报告中加入 ModSecurity、OpenRASP、APISIX 的具体加载、验收及撤回步骤，并按本包实际配置列出可部署内容。

0.5.2 将新配置包的文档统一命名为 `防护报告.md` 和 `临时防护配置使用说明.txt`，同步报告标题、内部引用、页面预览及独立下载名称。

0.5.1 恢复结果页的完整 Markdown 报告预览，默认展开；页面预览与下载使用同一份服务器报告，保留下载、加载失败重试及旧版本响应隔离。

0.5.0 新增项目源码上传、单缺陷异步任务、状态查询、任务 ZIP 下载与取消接口，兼容上游 cobot 接口契约。包含源码快照、任务持久化、超时及重启恢复。参见 [对接说明](docs/integration/README.md) 和 [OpenAPI 契约](docs/integration/openapi.yaml)。五个对接接口按受信内网协议免登录，原网页认证保留。

0.4.0 增加多文件上传、必选代码说明、逐缺陷自动生成和独立报告。源码/ZIP 可留空目标地址或使用演示地址，系统会标记为待绑定模板。历史账号与业务数据继续使用原数据目录。

## 源码、ZIP 与漏洞 JSON 的使用流程

1. 启动程序，按启动窗口显示的地址打开浏览器。首次创建管理员，随后用账号密码登录。
2. 多选源码、ZIP 或漏洞 JSON。文件数量无固定上限，默认每批上传总量 512 MiB、源码解压总量 2048 MiB（2 GiB）、单个源文件或 JSON 2 MiB（`POLICY_GUARD_MAX_UPLOAD_BYTES`/`POLICY_GUARD_MAX_UNPACKED_BYTES` 可调）；上传与解压为流式落盘（分块写临时文件、逐成员解压，不再整包读入内存），ZIP 条目默认上限 20000（`POLICY_GUARD_MAX_ARCHIVE_MEMBERS`）。
3. 包含源码或 ZIP 时必须上传 TXT、MD 或 DOCX 代码说明（最大 2 MiB），每条位置使用相对路径、具体行号或范围和漏洞类型。例如 `app.py:11 命令执行`。服务器会验证路径和行号，来源相同且路径重复的文件需先整理为一个 ZIP。
4. 目标业务地址可选。JSON 优先读取自身目标或请求 URI，源码可自动提取受支持的路由注解。缺少真实主机或接口时输出待绑定模板（`.template.txt`），填写真实地址及接口后重新生成。
5. 处理完成后，每条发现会自动生成配置包或明确的失败结果。成功条目提供独立 ZIP、README 和详细 Markdown 报告，失败条目只提供原因和报告。
6. 源码发现保留 candidate 标记，JSON 作为已确认输入处理。生成状态包括 success、template、failed。界面区分这些状态，产品不支持时在报告中列明。
7. 在核对页面更新接口，在上传页面修改目标后，可选择条目重新生成同项目的新版本。历史版本继续可查阅。
8. 包含组合冲突的批次会取消合并包下载，仍可查看各条结果和组合校验报告。加载规则前需验证真实业务范围、产品版本、正常请求和撤回步骤。

可用环境变量 `POLICY_GUARD_MAX_UPLOAD_BYTES`、`POLICY_GUARD_MAX_UNPACKED_BYTES` 调整批次字节上限。每次扫描默认超时 60 秒。源码仅解析，不执行或安装依赖。

**分析范围限定（v0.51.0）**：上传源码时只分析代码说明列表中列出的漏洞——扫描结果中与说明位置匹配（`description_hint=true`）或已确认的漏洞 JSON 记录才会保留并参与自动生成/修订，其它扫描发现一律忽略（不分析、不生成策略、不上报）；扫描记录带 `analysis_scope`（`mode: description-list`、`listed`、`kept`、`excluded`）并在 `warnings` 中提示；不带说明的漏洞 JSON 输入为 `mode: input-list`。委托智能体的分析请求与提示词同样限定只分析当前条目、禁止分析或扩展其它漏洞。

**并发配置 runtime.json（v0.51.0）**：`POLICY_GUARD_CONFIG_FILE` 或 `<data_dir>/settings/runtime.json`（设为空字符串禁用）可配置集成任务并发：`task_workers`（1-32，默认 1；等价于并优先于 `POLICY_GUARD_TASK_WORKERS`）与 `task_timeout_seconds`（1-3600，默认 60；等价于并优先于 `POLICY_GUARD_TASK_TIMEOUT_SECONDS`）；值越界/类型错误启动即报错。示例：`{"task_workers": 16, "task_timeout_seconds": 300}`（同一文件可同时放 Agent 的 `agent_workers`）。

**任务进度（v0.53.0）**：新增只读接口 `GET /api/v1/task/{taskId}/progress`（与集成接口同款免登录、UTF-8 JSON）：PENDING 返回 `stage=queued` 与 `queuePosition` 排队位次；RUNNING 按 `prepare`（25%）→ `analyze`（50%，策略生成/智能体 LLM 多轮）→ `package`（75%）→ `done`（100%）返回 `stage/stageLabel/step/totalSteps/percent/detail/startedAt/updatedAt/elapsedSeconds`；失败/取消为 `failed`/`canceled` 并保留已到步骤与 `finishedAt`。原 `GET /api/v1/task/{taskId}/status` 的 `status/message/data` 三字段契约保持不变；进度持久化在任务表 `progress` 列（旧库启动时自动 `ALTER TABLE` 迁移）。

**渲染转义修复（v0.56.0 同步）**：`modsecurity._quoted()` 先把正则中 `\"` 归一为 `"` 再转义引号，避免 `\\"` 使 ModSecurity 规则字符串提前结束、整份配置加载失败（Docker 靶场矩阵实测发现，见 `policyguard-agent/docs/docker_matrix_2026-12-31.md`）。

**v2 契约 §7 联调场景验收（v0.70.0 同步）**：新增 `tests/test_integration_v2_scenarios.py` 11 项，逐条覆盖评审稿 §7 八个联调场景（同项目 A/B 快照与旧任务绑定、幂等重放、部分成功、跨轮证据/任务错配、无风险/未知层级保留、证据子包两种嵌套与坏清单、取消/重启并发终态唯一、交付包自洽与坏产物阻断发布）；`integration_batch.finalize_batch`（系统+引擎同步）在终态写事务内重读 `cancel_requested`：发布阶段（FINALIZING）受理的取消以 `CANCELED` 落盘并删除刚生成的 `package.zip`，发布失败时清理 `.package.tmp`。

**v2 契约审计补齐（v0.62.0 同步）**：新增 `docs/integration/openapi-v2.yaml`（`/api/v2` 机器可读契约）；终态批次过期后 `status`/`cancel` 返回 410 `BATCH_EXPIRED`、`package` 返回 410 `PACKAGE_EXPIRED`；新增 `cleanup_expired_batches`（保留期 + `POLICY_GUARD_V2_CLEANUP_GRACE_HOURS` 默认 24h 后删除索引与文件，之后 404，启动恢复时执行）；取消无运行条目即时取消返回 200；漏洞条目增加 `dynamicVerificationTaskId` ≤128 与 `cvssScore` 0–10 校验。

**v2 保留期与队列满（v0.60.0 同步）**：`/api/v2` 终态成功批次在 `status.data.packageExpiresAt` 给出保留截止（默认 7 天，`POLICY_GUARD_V2_RETENTION_HOURS`），过期后 `packageAvailable=false` 且 `GET package` 返回 410 `PACKAGE_EXPIRED`；`create-batch` 队列（`PENDING`/`RUNNING` 条目上限 `POLICY_GUARD_MAX_PENDING_BATCH_ITEMS` 默认 2000）满时返回 429 `BUSY` + `Retry-After`（`POLICY_GUARD_RETRY_AFTER_SECONDS` 默认 5）；`batches` 表新增 `finished_at`（旧库自动迁移）。

**APISIX 渲染修复与 APISIX/OpenRASP 验证（v0.59.0 同步）**：`renderers/apisix.py`（与引擎同步）对 `block_uri` 的 `uri-blocker.block_rules` 以 `$` 结尾的 URI 正则追加 `(?:\?.*)?$`，修复带 query 的真实请求（如 `/search?q=...`）不被 APISIX 拦截的问题；APISIX 3.9.1 standalone 容器 9/9、OpenRASP 插件 Node 模拟 15/15 验证通过（详见 `policyguard-agent/docs/products_validation_2026-12-31.md`）。

**报告 HTML 参照动态验证样式（v0.58.0 同步）**：`visual_report.py`（与引擎字节一致）生成的 `防护报告.html` 新增 CSP meta 与内嵌 `report-data` JSON（`policyguard-report-v1`）、吸顶目录导航、判定概览与编号章节、证据引用锚点与 SHA-256 证据清单（冻结/截断/打包）、渲染配置块复制/放大对话框与客户端语法高亮；保留原 PPT 分页与 `@page A4 landscape` 打印样式。

**v2 批次输入（v0.55.0）**：新增 `/api/v2` 六个接口——`project/upload`（返回不可变 `sourceArchiveId`）、`project/{projectId}/verification-package`（动态验证证据交接包校验）、`task/{projectId}/create-batch`（漏洞列表 1-1000 条 + `Idempotency-Key` 幂等）、`task/{taskId}/status`（批次进度/结果）、`task/{taskId}/package`（交付 ZIP：`manifest.json` + `policies/` 子包）、`task/{taskId}/cancel`；漏洞类型判定支持漏洞说明（`descript`）回退，条目按动态验证结论与证据给出 `SKIPPED/NOT_ELIGIBLE`、`SKIPPED/EVIDENCE_MISSING`、`FAILED/EVIDENCE_MISMATCH`、`SKIPPED/EVIDENCE_UNSUPPORTED`；详见 `docs/integration/README.md`「v2 批次输入」。

**项目级进度（v0.54.0）**：新增只读 `GET /api/v1/project/{projectId}/progress`——按项目聚合全部任务，返回“已完成多少个漏洞代码配置建议”：`total`、`completed`（succeeded+failed+canceled）、`percent`、`succeeded`（已生成配置建议，含模板）、`template`、`configuration`、`failed`、`canceled`、`pending`、`running`、`updatedAt`；未知项目 404。

### 核心算法委托给智能体（可选，保留系统后端与前端）

系统后端接口与前端页面保持不变，可通过管理后台或环境变量把**策略生成核心**（`/api/v1/code/*` 修订生成与 `/api/v1/policies/generate`）委托给 Agent 的本地/内网 API `POST /api/v1/analyze/policy`：

- 管理后台 → 核心算法设置（仅管理员）：直接切换内置规则引擎/智能体核心算法、填写 Agent 地址与 Token、选择失败回退策略（builtin/none）和超时并“测试连接”，保存后立即生效、无需重启。设置写入 `<data_dir>/settings/core_algorithm.json`，逐字段优先于环境变量（未保存字段继续读取环境变量与默认值）；Token 仅保存不回显，支持勾选清除。管理接口：`GET/PUT /api/v1/admin/core-backend`、`POST /api/v1/admin/core-backend/test`。Agent 侧需先运行 `pg-agent serve --engine local --port 27100`。
- 环境变量方式仍兼容：`POLICY_GUARD_CORE_BACKEND=agent`（默认 `builtin`，行为与历史完全一致）与 `POLICY_GUARD_AGENT_URL=http://127.0.0.1:27100`
- 可选 `POLICY_GUARD_AGENT_TOKEN`（对应 Agent `--api-token`）、`POLICY_GUARD_AGENT_ANALYZE_PATH`（默认 `/api/v1/analyze/policy`）、`POLICY_GUARD_AGENT_TIMEOUT_SECONDS`（默认 60）、`POLICY_GUARD_AGENT_FALLBACK=builtin|none`（默认 `builtin`）
- 系统仍负责参数校验、身份/作用域/TTL 强制对齐、完整性与冲突校验、四类渲染、打包、报告、审批门与全部页面路由；Agent 返回的策略只采用 `rules`（`strategy_analysis` 记录 `mode/model/rounds/agreement/explanation` 等，回退时 `used:false`）。
- Agent 侧每轮先从 0.5.7 引擎基线出发，可选调用本地 Ollama/内网 OpenAI 兼容 LLM（`PG_AGENT_LLM_*`、`PG_AGENT_ANALYSIS_MODE=auto|engine|llm`、`PG_AGENT_ANALYSIS_ROUNDS=1..5`），多轮按规则指纹多数表决，未通过校验或任何失败回退基线。前端（`app/static/app.js`、`index.html`、`app.css`）在发现列表、结果页汇总（`#engine-summary`）、逐条交付行与策略详情卡片展示“智能体 · LLM 提案/LLM 解释/规则基线/回退基线”“智能体回退 · 内置”“内置规则引擎”徽标及 `strategy_analysis`（分析模式、策略来源、模型、多轮结果、回退原因/错误、逐轮问题、策略解释）；页面结构与接口契约不变。v0.26.0 起服务端 `patch_reports.markdown_report` 与 `code_workflow.protection_history`（与 vendored 副本同步）写入 `strategy_analysis`：`防护报告.md`（单条/批次/修订/ZIP/集成任务）追加“策略分析”段，`revisions` API 的 `records` 与历史表“分析来源”列展示分析记录；无该字段的内置结果输出不变。v0.29.0 起 agent 模式（或 `POLICY_GUARD_SOURCE_CONTEXT=on`）为扫描/集成 finding 附加有界 `source_context`（命中行前后各 3 行、单行 ≤240 字、总计 ≤1200 字，带行号），随分析请求发送并持久化在扫描记录供手动重新生成使用；默认 builtin 不保留源码上下文。v0.44.0 起网页端在结果页与历史表展示智能体思考过程轨迹（Harness 编排步骤 + 智能体推理节选，折叠显示）与“可视化防护报告（PPT 风格·可打印为 PDF）”区块（iframe 预览、下载 HTML、打印/导出 PDF；`GET /api/v1/code/projects/{project_id}/revisions/{revision}/visual-report` 与单条 finding 端点），防护报告与 ZIP 同步含“思考过程”段与 `防护报告.html`；详见 `../policyguard-agent/docs/系统智能体核心算法对接.md`。
- 管理后台核心算法设置（2026-12-30）：新增仅管理员可用的 `GET/PUT /api/v1/admin/core-backend` 与 `POST /api/v1/admin/core-backend/test`、`<data_dir>/settings/core_algorithm.json` 运行时配置（逐字段覆盖环境变量、Token 不回显/可清除、保存后立即生效无需重启）及「核心算法设置」面板；`tests/test_core_settings.py` 5 项；本机完整 pytest 213 passed/46 skipped/1 warning。

演示代码位于 `samples/code-upload-demo.zip`，同时上传 `samples/code-upload-demo说明.md`。

## 上传与结果接口

`POST /api/v1/code/scan` 接收 multipart 表单，支持重复的 `files` 字段，兼容旧 `file` 字段。源码需附 `description_file`。返回扫描记录及 `generation` 逐项结果。工具调用者可用 `auto_generate=false` 单独扫描，再调用 `POST /api/v1/code/patches`。

`POST /api/v1/code/patches` 支持 `target_base_url` 和逐项 `route_overrides`。返回条目的 `download_url` 和 `report_url`。失败条目的 `download_url` 为 null。批次也有 `report_url`，且仅在存在可用配置并通过组合检查时提供合并包入口。

## 扫描方法、样本与当前结果

扫描器使用 40 条本地 Semgrep CE 规则（2026-12-18 新增 5 条 Go 与 12 条 C++/Rust/C# taint 规则）、两种有界函数摘要和一组有界类别语义：

- Python AST 参数到 SQL sink 摘要，支持同文件和直接绝对导入的跨文件调用，最多 8 轮不动点迭代。
- Java、JavaScript/TypeScript、PHP 的同文件 Semgrep helper 摘要，支持声明式函数/方法并最多检查前 4 个参数。
- `category_analysis.py` 用 Python AST 及限定 Java、JavaScript/TypeScript、C、Go、PHP 函数或路由块识别类别语义，包括释放后访问、整数溢出、认证/租户边界、会话轮换、敏感日志、弱随机、反序列化、消息来源、TLS、资金状态、文件竞态和请求控制正则；2026-12-18 泛化增强新增 Go `InsecureSkipVerify`→`insecure_tls`、PHP `unserialize($_GET/...)`→`deserialization` / `CURLOPT_SSL_VERIFYPEER|VERIFYHOST` 关闭→`insecure_tls` / 敏感函数 `rand/mt_rand`→`weak_randomness`、JS/TS `rejectUnauthorized: false`/`NODE_TLS_REJECT_UNAUTHORIZED=0`→`insecure_tls`。
- 扫描支持 10 类语言（Python/Java/JavaScript/TypeScript/PHP/C/C++/Go/Rust/C#），默认跳过测试目录/测试文件（`include_tests`/`--include-tests` 可包含），`max_match_per_file` 默认 1000。

摘要与类别语义只补充或佐证 Semgrep 原发现，不替换或抑制原结果。它们只覆盖已写明的语法结构，不是完整程序分析。Python 跨文件摘要保留调用链并报告真实 sink 行；上传代码只被解析，不执行、不构建、不安装依赖。

当前共有 310 个内部合成扫描案例（2026-12-18 扩样 20 例 + Go 支持 12 例），其中 281 个属于已声明支持面，29 个为保留的历史能力缺口。15 类开发扩样 30 例在本轮改进后达到 30/30 精确一致；另增 26 例独立语义验证，在改进引擎首次观察前冻结源码、13 个双候选正例、13 个安全对照和精确标签，primary 为 26 TP、0 FP、0 FN、26/26 精确一致，首验后未修改分析器。86 个带分类元数据的案例均精确一致，但这不表示 15 类已具备完整检测能力。50 例附代码说明，识别 25 条提示并佐证 25 项源码发现，新增候选 0 项，源码发现全部保留；说明辅助指标单独统计。2026-12-18 新增 `expansion_2026_12_18` 20 例（五种语言各 2 正例 + 2 安全对照），标签在观察当前引擎前按声明的规则与 sanitizer 面编写，当前 0.5.7 引擎复跑 20/20 精确一致；同日新增 `go_support_2026_12_18` 12 例（Go 6 正例 + 6 安全对照，5 条 Go taint 规则），复跑 12/12 精确一致。

| 口径 | 发现 TP/FP/FN | 精确率 | 召回率 | 精确案例一致率 |
|---|---:|---:|---:|---:|
| 15 类开发扩样 30 例，改进前 | 4/0/26 | 100% | 13.33% | 56.67% |
| 15 类开发扩样 30 例，改进后回归 | 30/0/0 | 100% | 100% | 100% |
| 新冻结语义验证 26 例，primary | 26/0/0 | 100% | 100% | 100% |
| 当前支持面 281 例（0.5.7 引擎，2026-12-18 Go 补强后） | 172/0/0 | 100% | 100% | 100% |
| 当前全部 310 例，包含历史缺口（0.5.7 引擎） | 188/0/0 | 100% | 100% | 100% |

当前 0.5.7 引擎下 310 例全部精确一致：`python_gap_crossfile_sql` 报告入口 `app.py:5` 并在 `related_locations` 指向 `helper.py:2`，命中历史标签；`java_gap_reflected_xss` 现可检出。历史 0.3.0 报告中的 170 TP、1 FP、2 FN 原样保留（`reports/scanning-acceptance-0.3.0.json`），未为追求指标修改历史标签。最新结果见 `reports/scanning-acceptance-0.5.7-expansion-2026-12-18.json`；既有 252 例回归、新集 primary 与哈希见 `reports/security-category-semantics-improvement-2026-11-02.json`，历史报告继续单独保留。

2026-12-18 扩样后确认记录为 131/131 生成成功，策略案例 113/113 与精确金标准一致（新增 12 条合成记录与 12 个精确策略案例），RASP 38/38 脚本加载与注册检查维持 0.3.0 历史记录；上传/版本工作流 16/16 通过（`samples/workflow_cases` 与 `eval/run_workflow_eval.py` 已适配 0.5.7 说明文件、显式修订、TEMPLATE 缺路由、占位目标与组合冲突语义，并新增 `expansion_python_ssrf_update` 场景，报告 `reports/workflow-acceptance-0.5.7-expansion-2026-12-18.json`）。2026-12-22 本机完整 pytest：系统 242 passed、1 warning（新增 `tests/test_acceptance.py` 3 项：未知 `rule.type`、空条件值覆盖、CIDR 缺失值冲突防护；此前新增 `tests/test_source_context.py` 5 项：源码上下文窗口/开关/路径安全/传递/集成适配，`tests/test_agent_core_backend.py` 11 项：核心算法委托 Agent 的采用/对齐/回退/严格失败/路由与修订工作流/无映射 finding 通用 draft 放行与失败；`tests/test_frontend_analysis.py` 4 项：`#engine-summary` 容器、`strategy_analysis` 渲染函数与标签、后端 mode/fallback 覆盖、CSS 选择器；`tests/test_strategy_analysis_report.py` 5 项：防护报告“策略分析”段、ZIP 报告/`防护策略.json`、`protection_history` 字段）；Agent 425 passed、3 skipped（mypy strict 81 源文件 0 错误）；v0.46.0（2026-12-28，当前版本）Agent 原生 PDF 报告与 harness 内打开/下载：新增 `policyguard_agent/report_pdf.py`（reportlab A4 横向：封面 + 每条发现一页，内容与 PPT 风格 HTML 对齐——源码节选、综合分析结果与思考过程、传播路径与 PoC、三产品卡片、Policy IR 规则表、基线对比；自动发现平台 CJK 字体并支持 `PG_AGENT_PDF_FONT`/`PG_AGENT_PDF_FONT_BOLD` 覆盖，兜底 `STSong-Light` CID）；`analysis_report.analysis_pdf` 与 CLI `pg-agent analyze --pdf-report-out FILE`/`--no-pdf-report`（默认写出 `--out` 同名 `.pdf` 或 `exports/防护报告.pdf`，JSON 字段 `visualReportPdfPath`）；本地 HTTP 新增 `POST /api/v1/analyze/policy/visual-report.pdf`（默认 `inline`，`?download=1` 为 `attachment`，RFC 5987 中文名 `防护报告.pdf`）与修订/单条 `visual-report.pdf` 端点；MCP `pg_analyze_policy` 新增 `pdf_report_out`，`pg_download_package`/交付包自动补齐 `防护报告.pdf`（`inspect_package` 返回 `visualReportPdfPath`）；离线包纳入 `reportlab>=4.2`/`pillow` wheels，三平台 CI/release 新增 `analyze --pdf-report-out` 与交付包 `防护报告.pdf` 冒烟；新增 `tests/test_report_pdf.py` 4 项及 `test_analysis_report.py`/`test_package.py`/`test_analysis_api.py`/`test_local_code_workflow.py`/`test_tools.py` 扩展，Agent 467 passed/3 skipped、mypy strict 84 源文件 0 错误、系统 254 passed/1 warning；main 后续提交（`b00f0f5` 等）新增 Agent 扩展规则 `policyguard_agent/assets/rules/extension.yml`（28 条污点规则，覆盖 Python/Java/JavaScript·TypeScript/PHP/Go，10 类新可检测漏洞 ssti/xxe/deserialization/open_redirect/xpath_injection/ldap_injection/file_upload/nosql_injection/prototype_pollution/crlf_injection，19 类策略映射覆盖 8/19→17/19，`PG_AGENT_EXTENSION_RULES=0` 可关闭）与扫描热路径优化（规则 JSON 优先加载、Python AST 共享缓存、摘要/类别分析与 semgrep-core 并发），Agent 当前 480 passed/3 skipped、mypy strict 85 源文件 0 错误（Agent 42 + engine 43）；v0.45.0（2026-12-28）Agent 侧思考过程与可视化结果：新增 `policyguard_agent/analysis_report.py`（`analysis_visual_report`/`render_analysis_text`）把任意 `analyze_policy` 结果转为 PPT 风格单页 HTML 与终端思考过程摘要（`思考过程（Harness 编排 N 步 · 智能体推理 M 步）`、输出/推理节选、多轮结果、策略解释）；CLI 新增 `pg-agent analyze --input <json> | --vuln <json> [--source-context FILE] [--rounds 1-5] [--ttl-hours N] [--llm-profile NAME] [--out FILE] [--visual-report-out FILE] [--no-visual-report] [--json]`（终端打印思考过程并默认写出 HTML：与 `--out` 同名 `.html` 或 `exports/防护报告.html`；`--json` 含 `visualReportPath`）；本地 HTTP 新增 `POST /api/v1/analyze/policy/visual-report`（`text/html; charset=utf-8`、`Content-Disposition: inline`、RFC 5987 中文名 `防护报告.html`，计入 `generate` 限速桶）；MCP `pg_analyze_policy` 新增 `visual_report_out`（路径沙箱 + `visualReport {path, bytes, filename}`）；本地代码工作流修订每条策略带 `strategy_analysis.thinking`，修订/单条可视化 HTML 与 ZIP 内 `防护报告.html`/`防护报告.md` 含思考过程（LLM 解释/提案、通用 draft 基线与失败降级同步）；本地引擎/离线交付包 `防护报告.html`/`.md` 含思考过程，`inspect_package` 返回 `visualReportPath`，`summary_text`/`run_summary.md` 显示“可视化报告”，`TaskOutcome.visualReportPath`；`pg-agent demo` stub 包写入 `防护报告.html`；引擎 `create_revision(finalize=)`/`execute_task(prepare=)` 钩子与系统副本同步，漂移 0；`tests/conftest.py` autouse `_isolate_agent_env` 隔离本机 env 文件/LLM 配置；新增 `tests/test_analysis_report.py` 9 项及 `test_analysis_api.py` +2、`test_tools.py` +1、`test_path_guard.py` 扩展、`test_local_code_workflow.py` +2、`test_local_engine.py` +1、`test_package.py` +1、`test_cli.py` +1；Agent pytest 456 passed、3 skipped（mypy strict 83 源文件 0 错误：Agent 40 + engine 43），系统 0.5.7 254 passed/1 warning 不变；v0.44.0（2026-12-28）智能体思考过程与 PPT 风格可视化报告（含打印/PDF）：Agent `analysis.py` 输出 `analysis["thinking"]` 思考过程（≤24 步，`actor`=harness/agent、`stage`=input/facts/baseline/prompt/round/validate/decide、`status`=ok/warn/error/info，含 `title`/`detail`/`output`≤400 字/`reasoning`≤1200 字/`duration_ms`/`error`，`_llm_chat` 捕获 `reasoning_content`，`ROUND_ERROR_DETAILS` 映射 `llm-error`/`invalid-json`/`empty-response`/`invalid-policy`）；系统/引擎 `patch_reports.py` 防护报告与 ZIP 新增“思考过程（Harness 编排 + 智能体推理）”段与 `防护报告.html`；新增 `app/core/visual_report.py` 与引擎 `policyguard_engine/core/visual_report.py`（字节一致、纯标准库）生成仿 PPT 单页幻灯 HTML（源码节选命中/汇聚行标注、综合分析结果 + 思考过程、问题传播路径与 PoC、WAF·ModSecurity / API 网关·APISIX / RASP·OpenRASP 三产品卡、`防护策略（Policy IR）` 表（优先级列不换行）、规则引擎基线 vs 智能体分析对比卡），A4 横版 `@page` 与分页打印 CSS、页面按钮 `打印 / 导出 PDF`（`window.print()` + 浏览器另存为 PDF）；`write_revision_files` 落盘 `{revision}.html` 与 `{revision}/{finding_id}.html` 并写 `visual_report_url`，`protection_history` 记录 `visual_report_url`；新增 `GET /api/v1/code/projects/{project_id}/revisions/{revision}/visual-report` 与 `.../findings/{finding_id}/visual-report`（系统 `routes_code.py` 与 Agent `local_api.py`/`local_workflow.py` 同步；`text/html; charset=utf-8`、`Content-Disposition: inline` RFC 5987 中文文件名；旧修订缺 `.html` 时按 `{revision}.json` 即时渲染；未知产物 404、非法 id 422）；网页端（`app/static/{index.html,app.js,app.css}`）新增思考过程轨迹（Harness/智能体步骤、状态、输出节选、模型推理节选折叠、历史表“思考过程：Harness N 步 · 智能体 M 步”）与“可视化防护报告（PPT 风格·可打印为 PDF）”区块（iframe 预览、下载 HTML、打印/导出 PDF）；测试：系统 `tests/test_strategy_analysis_report.py` 新增 7 项、`tests/test_code_workflow.py` 1 项（visual-report 端点与旧修订即时渲染、404/422 边界）、`tests/test_frontend_analysis.py` 4 项，Agent `tests/test_analysis.py` 6 项、`tests/engine/test_strategy_analysis_report.py` 7 项、`tests/test_local_code_workflow.py` 1 项；假 OpenAI 兼容 LLM 2 轮（含 `reasoning_content`）联调与浏览器实测通过（思考过程 9 步=7 Harness+2 智能体、可视化 iframe 26,193 字符、ZIP 含 `防护报告.html`）；系统 254 passed/1 warning、Agent 439 passed/3 skipped、mypy strict 82 文件 0 错误（Agent 39 + engine 43）、漂移检查 0 未登记漂移；v0.43.0（2026-12-22）真实 LLM 对比演示固化与多轮解释配对修复：`compare_static_vs_agent.py` 自动加载 `agent.env`；`analysis._llm_result` 选用提案时解释改为取所选提案同一轮次（`tests/test_analysis.py` +1，22 项）；`tests/test_compare.py` +1（10 项）；真实 `deepseek-flash` rounds=3 双样本 30 次调用演示：静态 10/10、Agent 10/10 校验通过，模式 `llm` 1 + `llm-explanation` 9，有效提案轮 1/30、stable 0/10、source_context/解释 10/10、耗时 148.9s，报告 `docs/agent_compare_demo_2026-12-22.{md,json}` 与 `docs/对比演示操作清单.md`；Agent 425 passed/3 skipped、mypy 81 文件 0 错误，系统 242 passed/1 warning 不变；v0.42.0（2026-12-22）MCP HTTP SSE 响应与 MCP 文档刷新：`POST /mcp` （含 `/api/v1/mcp` 别名）在 `Accept` 仅含 `text/event-stream`（不含 `application/json`）时返回 SSE（`event: message`/`data: <json>`，`Cache-Control: no-cache`，每条响应一个事件，写完即关闭），同时含 `application/json` 仍返回 JSON，通知保持 202；`tests/test_mcp_http.py` +1（5 项）；重写过时 `docs/mcp-setup.md` 并更新 Qoder/Codex 角色文档（21 工具、本地引擎、`agent.env`/`verify-llm`、`/mcp`、DSH、路径沙箱）；Windows 离线包模板 20→21 工具；Agent 423 passed/3 skipped、mypy 81 文件 0 错误，系统 242 passed/1 warning 不变；v0.41.0（2026-12-22）引擎/系统漂移检查与系统 validator 同步：新增 `policyguard_agent/engine_drift.py` 与 `scripts/check_engine_drift.py`（registry.py/rules/scanning.yml/244 个固化样本哈希一致；共享模块 AST 语义对比 39 文件、37 项已登记差异、0 未登记漂移；CI Linux job 新增步骤）；同步系统 `validator/integrity.py::_condition_holds` 空值保护与 `conflict.py::_condition_relation` CIDR 缺失值/IPv4-IPv6 分支；`tests/test_engine_drift.py` 3 项 + 系统 `tests/test_acceptance.py` +2；Agent 422 passed/3 skipped、mypy 81 文件 0 错误，系统 242 passed/1 warning；v0.40.0（2026-12-22）MCP HTTP 接入：`pg-agent serve` 新增无状态 `POST /mcp`（别名 `POST /api/v1/mcp`）JSON-RPC 2.0 端点，复用 `mcp_server.process_message` 支持 initialize/ping/tools/list/tools/call（21 工具同 stdio 契约）/resources/list/prompts/list、单条与批量请求、通知返回 202、GET 返回 405（Allow: POST）；请求经 serve Bearer 鉴权、`tools` 桶 HTTP 限速、工具权限/限速与路径沙箱；`tests/test_mcp_http.py` 4 项；Agent 419 passed/3 skipped、mypy 80 文件 0 错误，系统 240 passed/1 warning 不变；v0.39.0（2026-12-22）harness/MCP 路径沙箱：新增 `policyguard_agent/path_guard.py` 与 `PG_AGENT_ALLOWED_ROOTS`/`pg-agent mcp/serve --allowed-roots`，工具显式路径参数（zip_path/source_path/vuln_path/defects_path/description_path/package_dir/run_dir/output_dir/dest_dir/out_path/defects_out）与默认输出/读取目录（work_dir/packages、bindings_fragment.json、exports、config.output_dir）均先 resolve 再校验，越界返回 `PathNotAllowed`（`code=PATH_NOT_ALLOWED`），未配置保持原行为；`pg_monitor`/`pg-agent doctor`/`/healthz` 返回 `pathSandbox: {enabled, allowedRoots}`；`tests/test_path_guard.py` 5 项；Agent 415 passed/3 skipped、mypy 80 文件 0 错误，系统 240 passed/1 warning 不变；v0.38.0（2026-12-22）新增 `pg-agent verify-llm` LLM 配置自检命令：新增 `policyguard_agent/verify_llm.py` 与 CLI `verify-llm [--rounds 1-5] [--case all|supported_xss|unmapped_integer_overflow] [--out FILE] [--json]`，内置有映射 XSS 与无映射 `integer_overflow` 两用例调用 `analyze_policy`，断言 LLM 实际参与（`mode` 为 `llm`/`llm-explanation`，`engine-fallback` 判 `llm-fallback` 失败）、返回策略全部 `rule.type` ∈ `STRATEGY_TYPES`（否则 `unknown-rule-type`）、无映射用例 `generic_baseline=true`（否则 `missing-generic-baseline`）；输出 JSON 报告与中文摘要且不含 API Key；未配置 LLM 或 `ANALYSIS_MODE=engine` 直接报错；退出码 0/1；`tests/test_verify_llm.py` 6 项；真实 `deepseek-flash` 1 轮 2/2 通过（`supported_xss` 20.0s `param_validate`+`rasp_hook` valid 1/1；`unmapped_integer_overflow` 2.0s `llm-explanation` `block_uri`+`rasp_hook` generic）；Agent 410 passed/3 skipped、mypy 79 文件 0 错误，系统 240 passed/1 warning 不变；v0.37.0（2026-12-22）策略类型白名单：提示词要求 1 限定 `rule.type` 仅限 8 类内置 `STRATEGY_TYPES`（禁止自造类型），Agent 与系统 `validator/integrity.py` 新增未知 `rule.type` → `SYNTAX_ERROR` 校验（`validate_policy.integrity_passed=false`），LLM 提案该轮记 `invalid-policy` 回退基线/仅解释；`tests/test_analysis.py` 1 项 + Agent/系统 `tests/test_acceptance.py` 各 1 项；真实 `deepseek-flash` 复验（rounds=1/3）XSS 与无映射 `integer_overflow` 提案只含合法类型并通过校验；Agent 404 passed/3 skipped、系统 240 passed/1 warning；v0.30.0（2026-12-21）新增静态分析 vs 智能体对比脚本 `policyguard_agent/compare.py`/`scripts/compare_static_vs_agent.py`（同输入双跑、JSON+Markdown 对比表、内置样例/草稿/`--source-zip` 项目扫描与源码片段）；v0.31.0（2026-12-21）对比脚本默认样本切换为两个真实样本（`examples/compare_samples/samples.json`，取自 `vuln_sources_300` 修复前 parent 快照，确定性 ZIP + SHA-256）：多文件多语言多格式 Apache Arrow OSS-Fuzz-28750（5,216 文件、9 种语言、96 种扩展名、13 类格式；4 条 `path_traversal` 参与对比 + 17 条未映射跳过）与高并发 Apache Tomcat CVE-2018-8037（3,422 文件、Java 2,341、54 种扩展名；6 条 `xss` 参与对比 + 6 条未映射跳过）；`project_cases` 仅纳入 0.5.7 策略映射支持的发现并记录跳过统计，`tests/test_compare.py` 扩充至 8 项；v0.36.0（2026-12-22）Agent 环境配置文件自动加载：`PG_AGENT_ENV_FILE` 或默认 `~/.config/policyguard/agent.env`（Windows `%APPDATA%\PolicyGuard\agent.env`）自动加载 `PG_AGENT_*`/`POLICY_GUARD_*`/代理变量，不覆盖已有进程环境变量，权限过宽警告 `chmod 600`；LLM 配置一次写入后 `pg-agent` 所有命令与 harness MCP 自动生效；`examples/agent.env.example`；`tests/test_env_file.py` 6 项；Agent 402 passed/3 skipped、mypy 78 文件 0 错误；v0.35.0（2026-12-22）新增第 21 个 MCP 工具 `pg_analyze_policy`（scope llm，对应 `/api/v1/analyze/policy`：finding/vulnerability → 0.5.7 基线 + 可选 LLM 提案/解释/多轮多数/回退，支持 `llm_profile`；无映射 finding 通用 draft 基线；错误保留 `AnalysisFailure.code`），`pg-agent mcp`/`/api/v1/tools/pg_analyze_policy`/DSH 任务/`dsh-mcp` 均可用；`tests/test_tools.py` +2、MCP/策略权限/DSH 断言更新；真实联调 `dsh-mcp→DSH→worker` 调用 `pg_analyze_policy` 成功（21 工具、mode=engine、block_uri+rasp_hook）；Agent 396 passed/3 skipped、mypy 77 文件 0 错误；v0.34.0（2026-12-22）DSH 调度层与 Agent 调度增强：`pg-agent dsh`（HTTP 控制面 + SQLite 任务队列 + 多 Agent worker 最少负载路由 + 重试/幂等/取消 + `/api/v1/analyze/policy` 透传代理）与 `pg-agent dsh-mcp`（stdio MCP 代理 20 工具）；Agent 增加 `PG_AGENT_INSTANCE_ID`→`/healthz.instanceId`、`X-Request-Id` 回显/透传、`PG_AGENT_LLM_PROFILES`+`llm_profile` 按任务选模型；新增 `tests/test_dsh.py` 7 项、`test_analysis.py` 2 项、`test_local_api.py` 2 项；2 Agent worker + DSH + MCP 代理实测通过；Agent 394 passed/3 skipped、mypy 77 文件 0 错误；文档 `docs/DSH调度层.md`；v0.33.0（2026-12-22）Agent 并发扫描调度与性能优化：`scan_scheduler.py` 默认最大并行扫描 `max(1,min(4,CPU//4))`（10 核=2）+ FIFO 排队（300s 超时 503 `scan_queue_timeout`）+ 自动 jobs（`CPU//max_concurrency`≤4，显式 jobs/env 优先），接入 `/api/v1/scan`、`/api/v1/code/scan`，`/healthz` 显示 `scanScheduler`；CLI `--scan-max-concurrency/--scan-queue-timeout`；`_python_findings` 延迟计算/按需污点遍历/预编译正则；8 并发实测 Arrow 39.35s/8 有效/峰值 640MB（前 60.51s/2105MB）、Tomcat 123.41s/8 有效（默认 60s 预算）；Agent 383 passed/3 skipped、mypy 75 文件 0 错误；v0.32.0（2026-12-21）无映射 finding 通用 draft 基线 + LLM：LLM 激活时对无 `VULN_STRATEGY_MAP` 映射的候选 finding 用 `make_draft_policy` 构造通用 draft 基线（`block_uri`+`rasp_hook`）后交给 LLM 提案/解释/回退，`analysis.generic_baseline=true`，报告/前端显示“通用 draft（无专门映射）”；系统 `POLICY_GUARD_CORE_BACKEND=agent` 放行无映射候选 finding 委托 Agent（builtin 不变；Agent 无 LLM/不可达/无效策略时失败，不回退内置）；对比脚本新增 `--include-unmapped`；Agent 378 passed/3 skipped、系统 239 passed/1 warning；v0.29.0（2026-12-21）源码片段增强：系统新增 `app/core/source_context.py`（`POLICY_GUARD_SOURCE_CONTEXT=auto|on|off`，agent 模式默认开启，命中行 ±3 行/≤1200 字）与 `tests/test_source_context.py` 5 项，Agent `analysis.py` 接收 `source_context`/`related_locations`/`summary_trace` 并强化提示词（解释优先引用代码行与调用链）；v0.24.0 起系统保留后端与前端，仅策略生成核心可切换为 Agent（见上节），v0.25.0 前端展示智能体/内置/回退标记、多轮结果与策略解释，v0.26.0 将 `strategy_analysis` 写入 `防护报告.md`（单条/批次/修订/ZIP/集成任务）与历史记录（`protection_history` 字段 + 历史表“分析来源”列），浏览器实测报告预览与历史列展示正常（控制台无错误）；v0.27.0（2026-12-21）真实本地模型（MLX Qwen2.5-3B/0.5B-4bit）多轮复验：3B 在 `sql_injection_query` 3/3 与 5/5 一致并通过校验、跨 3 次调用 11 轮同指纹同解释，其余 5/6 用例与 0.5B 全回退 0.5.7 规则引擎基线；v0.28.0（2026-12-21）7B 本地模型追加复验（`PG_AGENT_LLM_TIMEOUT_SECONDS` 默认 60、7B 设 240）：6 用例×rounds=3 有效提案轮 9/18、覆盖率 3/6（xss_reflected/rce_command/草稿 SQL 注入各 3/3 一致，其余 3 例仅解释回退基线），草稿用例跨 3 次独立调用内部全一致但规则指纹不同（rounds=5 等于基线）（`policyguard-agent/docs/agent_local_llm_stability_2026-12-21.md` §7）。2026-12-18 扫描器已改为单次 `semgrep-core -targets` 调用（`-j` 上限 4），310 例扫描评估约 80 秒且结果不变；扫描预算（总超时/单规则超时/单文件大小/并发/内存/最大匹配/最大发现）可通过环境变量或 `pg-agent scan` 参数配置，扫描结果包含 `diagnostics`（partial 标志、问题分类计数与明细、生效预算）。真实源码评估基线（v0.22.0 泛化增强后，parent 修复前 worktree）：全语料 300/300 样本含受支持文件（新增 C++/Rust/C#，支持 10 类语言）；同 32 例队列复测 completed 31 / partial 1 / error 0，11 条候选（`use_after_free` 6、`insecure_tls` 4[Go oauth2-proxy，2 条位于修复改动文件]、`sensitive_data_exposure` 1），旧行命中 0（弱启发式，非准确率）；5 例原零支持样本探针 4 completed / 1 partial（>2 MiB 文件跳过）；详见 `policyguard-agent/docs/agent_real_source_baseline_expanded_2026-12-18.md`。Agent 已迁移 `/api/v1/evaluate`、`/api/v1/strategy-types` 与 `/api/v1/policies/export`（对应 CLI `pg-agent evaluate`/`strategy-types`/`export-docx` 与 MCP `pg_evaluate`/`pg_strategy_types`/`pg_export_policy`），固化评估样本随 wheel 打包在 `policyguard_engine/assets/samples`，离线复现 131/131 生成、113/113 校验、8/8 类型覆盖；策略 Word 导出使用随包 `python-docx`（含 lxml 依赖）并已纳入三平台离线包；`/api/v1/policies/generate|validate` 也已迁移（本地 HTTP 同契约）；v0.23.0 统一策略能力面：`policyguard_agent/policies.py` 共享 generate/validate/render 实现，CLI 新增 `pg-agent generate`/`validate`/`render`（`--policy-out` 可链入 validate/render），MCP `pg_generate_policy` 支持 `targets`/`existing_rules`/`ttl_hours`、`pg_validate_policy` 支持 `vuln_path`/`existing_rules`，本地 HTTP 契约不变。至此除登录、管理后台与静态 UI 外，0.5.7 的 `/api/v1` 路由均已迁移到 Agent。静态发现标记为 `candidate`，尚未确认可利用性；无发现不表示代码安全。当前结果来自内部合成样本，不是第三方独立基准或生产准确率承诺。

## 临时防护的含义

源码/ZIP 上传流程生成限定目标、路径与方法的**临时隔离草案**：WAF/网关可暂停受影响接口；支持的 RASP 检测点可在该路由触达 sink 时阻断。隔离会影响合法调用，缺少真实 PoC 时只校验结构与规则冲突，不宣称已验证漏洞覆盖。首页漏洞 JSON 与 `/policies/generate` 均使用已确认漏洞和真实 PoC 的精确策略生成链，但完整性与冲突校验仍不代替动态拦截验收。

程序只保存本地配置包，不自动连接生产设备或下发配置。实际部署需要对应产品连接信息、权限和业务验证。源代码修复、依赖漏洞清单和动态漏洞验证不在当前验收范围内。

- WAF：生成带目标 Host 限定的 ModSecurity 请求规则；响应重写与限速不伪装成 SecRule。
- RASP：对已核对的检测点生成独立 OpenRASP JavaScript 插件，带 Host、路径和到期检查。
- API 网关：生成 APISIX 路由范围、IP/URI 阻断、限速、鉴权及响应替换建议，需结合现有路由和合法调用方。
- 临时性：默认 TTL 72 小时；RASP 插件到期自动忽略，WAF/APISIX 配置需部署方撤除。

上传源码在临时目录读取，扫描后删除；持久化保存发现位置/元数据与补丁版本，默认去除源码摘录；启用智能体核心算法（或 `POLICY_GUARD_SOURCE_CONTEXT=on`）时仅额外保留命中行上下文窗口（前后各 3 行、单行 ≤240 字、总计 ≤1200 字）用于策略分析与解释，不保留完整源码。默认数据目录为 Windows `%LOCALAPPDATA%/PolicyGuard`、macOS `~/Library/Application Support/PolicyGuard`，可通过 `POLICY_GUARD_DATA_DIR` 指定。

## macOS 源码运行

需要 Python 3.11+。当前目录已有 `.venv-macos`：

```sh
.venv-macos/bin/python -m app.launcher
```

在另一台 Mac 上首次配置：

```sh
python3 -m venv .venv-macos
.venv-macos/bin/python -m pip install -e '.[dev,build]'
python3 -m venv .venv-scanner
.venv-scanner/bin/python -m pip install semgrep==1.182.1
.venv-macos/bin/python -m app.launcher
```

服务只监听 `127.0.0.1`，默认从 27080 端口开始选择。停止时按 Ctrl+C。登录会话有效期为 12 小时，密码使用 PBKDF2-HMAC-SHA256 哈希存储；管理后台位于 `/admin`，面向开发者的在线 API 文档界面已关闭。

## Linux 源码运行（无 Docker）

适用于没有 Docker 的 Linux 服务器/信创环境，需要 Python 3.11+（含 `python3-venv`）：

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -e '.[dev,build]'
python3 -m venv .venv-scanner
.venv-scanner/bin/python -m pip install semgrep==1.182.1
.venv/bin/python -m app.launcher --host 127.0.0.1 --port 27080 --no-browser
```

扫描器按 `POLICY_GUARD_SEMGREP_CORE` 环境变量、`.venv-scanner/lib/python*/site-packages/semgrep/bin/semgrep-core` 和 `PATH` 顺序查找 `semgrep-core`（见 `app/scanning/scanner.py` 的 `discover_core`）；离线环境可用 `--scanner-core` 指定本机引擎。数据目录默认 `~/.local/share/policy-guard`（遵循 `XDG_DATA_HOME`），可用 `POLICY_GUARD_DATA_DIR` 覆盖。

免登录的五个对接接口默认仅监听 `127.0.0.1`，需要其他主机访问时通过 `deploy/linux/` 的 systemd 单元 + 反向代理（例如 `policyguard-agent/deploy/prod/` 的 nginx TLS/Token 网关）暴露，不要把 `--host 0.0.0.0` 直接暴露到不可信网络。systemd 与免 systemd 的启停脚本见 `deploy/linux/README.md`。

## Windows 源码运行

不要复制 macOS 虚拟环境到 Windows；在 Windows 上创建本机环境：

```bat
py -3 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev,build]"
py -3 -m venv .venv-scanner
.venv-scanner\Scripts\python.exe -m pip install semgrep==1.182.1
.venv\Scripts\python.exe -m app.launcher
```

## Docker 部署（Linux/AMD64 容器环境）

适用于有 Docker 的目标机（Linux 服务器、运维环境），镜像内置 Semgrep CE 1.182.1 引擎，无需安装 Python：

```sh
docker compose up -d --build     # 构建并启动，浏览器访问 http://<主机IP>:27080/
docker compose logs -f           # 查看日志
docker compose down              # 停止（数据卷保留）
```

或直接 `docker build -t policy-guard:0.5.7 .` 后 `docker run -p 27080:27080 -v policy-guard-data:/data policy-guard:0.5.7`。主机端口被占用时用 `PG_PORT=27082 docker compose up -d` 换映射端口。账号、扫描元数据和历史防护包全部保存在挂载卷 `/data`，重建容器不丢数据；备份/迁移即复制该卷。对接项目的源码和任务数据保存在 `/data/integration`，也需包含在备份中。

容器模式与单机交付形态的区别：

- 服务绑定 `0.0.0.0` 供端口映射，多人可经网络访问同一实例；登录传输是 HTTP 明文，**仅限可信内网使用**，对外暴露前必须置于反向代理 + TLS 之后。
- 引擎为 Linux 版 semgrep-core（与 Windows/macOS 交付包同版本 1.182.1），规则与样本与源码一致；/docs、/redoc、/openapi.json 同样关闭。
- 首次访问仍按页面引导创建管理员；Windows 裸机验收场景（目标机无 Docker）继续使用 exe/zip 交付包。

镜像已在 Windows 11 + Docker Desktop（Linux 容器，AMD64）实测：健康检查、管理初始化、上传扫描（Linux semgrep-core 检出 rce）、防护包生成与下载、包内评估 119/119 与 101/101、`/docs` 404、数据卷重启持久化全部通过（2026-11-12）。

## 验证与打包

macOS：

```sh
.venv-macos/bin/python -m pytest -q --junitxml reports/test-results-0.3.0.xml
.venv-macos/bin/python eval/run_eval.py --output reports/evaluation-0.3.0.json
.venv-macos/bin/python eval/run_scan_eval.py --output reports/scanning-acceptance-0.3.0.json
.venv-macos/bin/python eval/run_workflow_eval.py
POLICY_GUARD_NODE=/path/to/node .venv-macos/bin/python eval/run_rasp_eval.py
.venv-macos/bin/python packaging/build.py --onefile
.venv-macos/bin/python packaging/smoke_onefile.py --output reports/onefile-smoke-0.3.0.json
.venv-macos/bin/python packaging/make_zip.py --source
```

Windows 使用本机 `.venv\Scripts\python.exe` 和本机 Semgrep core 执行对应脚本。生成的 JavaScript 行为测试需要 Node.js；不在 PATH 时设置 `POLICY_GUARD_NODE`。缺引擎、超时或解析失败必须记录，不能按无漏洞计成功。

构建输出按系统隔离到 `dist/macos-arm64/`、`dist/macos-x86_64/` 或 `dist/win64/`。单文件构建见 `packaging/跨平台构建.md`；macOS 原生构建需要 Xcode Command Line Tools。

真实防护效果、配置加载兼容性、合法业务误拦率、动态漏洞确认、设备自动下发及 Windows 原生运行仍需在目标环境验收。详细定义见 `验收说明.md` 和 `验收口径与边界.md`。
