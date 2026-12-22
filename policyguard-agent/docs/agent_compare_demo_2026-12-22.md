# 静态分析 vs 智能体对比（复杂样本 + 高并发样本）

- 生成时间（UTC）：2026-12-22T14:58:16.205980+00:00
- 模型：`deepseek-flash`；端点：`https://api.deepseek.com/v1`；LLM 是否配置：True
- 轮次（rounds）：3；样本数：2；用例总数：10

## 总体对比

| 样本 | 类型 | 漏洞编号 | 仓库 | 构成 | 静态扫描发现（对比/总数） | 静态校验/耗时(ms) | 智能体模式 | 智能体校验/耗时(ms) | stable | 与基线不同 |
| --- | --- | --- | --- | --- | ---: | --- | --- | --- | --- | ---: |
| complex（多文件、多语言、多格式复杂样本（Apache Arrow OSS-Fuzz-28750）） | complex | OSS-Fuzz-28750 | apache/arrow | 5216 文件；cpp:1319/java:691/rust:286/go:236/csharp:232/python:173/typescript:152/c:31/javascript:27；13 类格式/96 种扩展名 | 4/21 | 4/4；5.827 | `{'llm': 1, 'llm-explanation': 3}` | 4/4；63629.702 | 0/4 | 0/4 |
| concurrency（高并发样本（Apache Tomcat CVE-2018-8037）） | concurrency | CVE-2018-8037 | apache/tomcat | 3422 文件；java:2341；10 类格式/54 种扩展名 | 6/12 | 6/6；2.62 | `{'llm-explanation': 6}` | 6/6；85315.689 | 0/6 | 0/6 |
| **合计** | — | — | — | — | 10 | 10/10；8.447 | `{'llm': 1, 'llm-explanation': 9}` | 10/10；148945.391 | 0/10 | 0/10 |

## 样本 1：多文件、多语言、多格式复杂样本（Apache Arrow OSS-Fuzz-28750）

- 类型：complex；漏洞编号：OSS-Fuzz-28750；仓库：apache/arrow；数据集样本：02-010（数值计算与类型语义安全）
- 修复提交：`228e268227d6f67af600678166b673cca51480ea`；父提交（样本版本）：`54427e162133587bdc80b4061f9c1d77051163cb`；修复摘要：ARROW-11162: [C++][Parquet] Fix invalid cast on Decimal256 Parquet data（Parquet Decimal256 数据转换缺陷）
- 源码包：`complex_ossfuzz-28750_arrow.zip`；静态扫描发现 21 条（可对比 4 条，跳过不在策略映射 17 条：`{'integer_overflow': 17}`），扫描耗时 4725.698 ms（engine=semgrep-ce）

### 总览

| 指标 | 静态分析（规则引擎基线） | 智能体（Agent + LLM） |
| --- | --- | --- |
| 用例数 | 4 | 4 |
| 生成且校验通过 | 4/4 | 4/4（错误 0） |
| 与基线不同策略 | — | 0/4 |
| 总耗时 (ms) | 5.827 | 63629.702 |
| 平均耗时 (ms) | 1.457 | 15907.425（每 LLM 轮 5302.475） |
| 耗时倍数（智能体/静态） | — | 10919.8× |
| 模式分布 | — | `{'llm': 1, 'llm-explanation': 3}` |
| 策略来源分布 | — | `{'engine-baseline': 3, 'llm-proposal': 1}` |
| 多轮一致（stable） | — | 0/4 次调用 |
| 有效提案轮/总轮 | — | 1/12 |
| 含策略解释 | —（规则引擎不输出解释） | 4/4 |
| 使用源码片段 source_context | — | 4/4 |
| 通用 draft 基线（无策略映射） | — | 0/4 |

### 逐例对比

| 用例 | 类型 | 静态规则数 | 静态校验 | 静态耗时(ms) | 智能体模式 | 来源 | 有效/总轮 | 一致轮 | stable | 智能体规则数 | 校验 | 与基线相同 | 变更规则 | 智能体耗时(ms) | 源码片段 |
| --- | --- | ---: | --- | ---: | --- | --- | --- | ---: | --- | ---: | --- | --- | --- | ---: | --- |
| scan-001-path_traversal | draft | 2 | 通过 | 4.679 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 13352.0 | True |
| scan-002-path_traversal | draft | 2 | 通过 | 0.439 | llm | llm-proposal | 1/3 | 1 | False | 2 | 通过 | True | — | 22680.42 | True |
| scan-003-path_traversal | draft | 2 | 通过 | 0.43 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 18723.645 | True |
| scan-004-path_traversal | draft | 2 | 通过 | 0.279 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 8873.637 | True |

### 智能体策略解释

- **scan-001-path_traversal**（mode=llm-explanation / source=engine-baseline）：目标位于 rust/integration-testing/src/bin/arrow-file-to-stream.rs:26-32，第28-29行将 env::args()[1] 直接传入 File::open(filename)，属本地 CLI 文件路径读取，并非已绑定 HTTP 路由；当前无参数名、调用链或 PoC，无法安全新增 param_validate 或更精确文件系统 hook。基线通过 pending 路由的 block_uri 阻断访问，并以 rasp_hook 在该路由触达非空 sink 时 deny，可临时隔离风险。验证边界：需确认真实部署路由、RASP hook 映射及目录限制；否则沿用基线，避免误阻断或规则冲突。
- **scan-002-path_traversal**（mode=llm / source=llm-proposal）：针对源码第69-70行：args[1]经Path::new后直接传入File::open，未见目录白名单或路径规范化校验。规则以占位路由精确匹配阻断WAF/API Gateway请求，并以RASP hook在运行时对触达非空hook的请求deny，形成路由隔离与sink阻断双重缓解。边界：该文件为CLI入口，可能不映射HTTP路由，且仅为静态候选、无真实PoC；需验证路由映射、误阻断与正常业务影响。
- **scan-003-path_traversal**（mode=llm-explanation / source=engine-baseline）：该候选位于 rust/parquet/src/bin/parquet-rowcount.rs:60-64：命令行 args 经 Path::new(&filename) 后在第62行 File::open(&path) 打开，缺少目录边界与规范化校验。基线用 block_uri 隔离待定路由，并以 rasp_hook 在运行时阻断相关 sink，可临时降低经该路由利用的风险；但入口是 CLI 参数而非 HTTP 路由，pending route 规则及参数层无法精确绑定 filename，且未提供真实路由映射或 PoC，验证边界有限。建议代码侧 canonicalize 并限制预期目录；本次沿用基线，不提交替代 policy。
- **scan-004-path_traversal**（mode=llm-explanation / source=engine-baseline）：事实指向 rust/parquet/src/bin/parquet-schema.rs:71 的 File::open(&path)（68-74 上下文），外部输入进入文件打开 sink，存在 CWE-22 路径穿越风险。基线临时隔离 /__pending_route__/... 并在运行时阻断命中路由的非空 sink，可暂停候选接口、缓解越权读文件。因该发现为源码候选且无真实路由/PoC，无法确认 path 来源与实际 hook 名称；建议补充路径规范化、限制目录后再放开，并验证 CLI 行为。

### 结论摘要

- 静态分析（0.5.7 规则引擎基线）：4/4 例生成并通过校验，平均 1.457 ms/例，确定性、无模型依赖。
- 智能体（Agent）：4/4 例策略通过校验，模式 {'llm': 1, 'llm-explanation': 3}，有效提案轮 1/12，与基线不同策略 0 例，解释 4 例；平均 15907.425 ms/例（较静态基线 10919.8×）。
- 边界：校验通过仅代表结构/冲突/PoC 覆盖度，不等于真实拦截效果；LLM 结果存在概率性波动（尤其跨调用），未通过校验或失败时按设计回退规则引擎基线；模型权重未随离线包分发。


## 样本 2：高并发样本（Apache Tomcat CVE-2018-8037）

- 类型：concurrency；漏洞编号：CVE-2018-8037；仓库：apache/tomcat；数据集样本：14-002（并发、时序与原子性）
- 修复提交：`ed4b9d791f9470e4c3de691dd0153a9ce431701b`；父提交（样本版本）：`332877b4a6bc1d6fff287bc380111db28cea3030`；修复摘要：Improve tracking of connection closure.（改进 NIO/NIO2 端点的连接关闭跟踪与跨线程可见性，对应异步连接关闭并发竞态 CVE-2018-8037）
- 源码包：`concurrency_cve-2018-8037_tomcat.zip`；静态扫描发现 12 条（可对比 6 条，跳过不在策略映射 6 条：`{'integer_overflow': 6}`），扫描耗时 17046.917 ms（engine=semgrep-ce）

### 总览

| 指标 | 静态分析（规则引擎基线） | 智能体（Agent + LLM） |
| --- | --- | --- |
| 用例数 | 6 | 6 |
| 生成且校验通过 | 6/6 | 6/6（错误 0） |
| 与基线不同策略 | — | 0/6 |
| 总耗时 (ms) | 2.62 | 85315.689 |
| 平均耗时 (ms) | 0.437 | 14219.281（每 LLM 轮 4739.761） |
| 耗时倍数（智能体/静态） | — | 32563.2× |
| 模式分布 | — | `{'llm-explanation': 6}` |
| 策略来源分布 | — | `{'engine-baseline': 6}` |
| 多轮一致（stable） | — | 0/6 次调用 |
| 有效提案轮/总轮 | — | 0/18 |
| 含策略解释 | —（规则引擎不输出解释） | 6/6 |
| 使用源码片段 source_context | — | 6/6 |
| 通用 draft 基线（无策略映射） | — | 0/6 |

### 逐例对比

| 用例 | 类型 | 静态规则数 | 静态校验 | 静态耗时(ms) | 智能体模式 | 来源 | 有效/总轮 | 一致轮 | stable | 智能体规则数 | 校验 | 与基线相同 | 变更规则 | 智能体耗时(ms) | 源码片段 |
| --- | --- | ---: | --- | ---: | --- | --- | --- | ---: | --- | ---: | --- | --- | --- | ---: | --- |
| scan-001-xss | draft | 2 | 通过 | 0.379 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 12365.856 | True |
| scan-002-xss | draft | 2 | 通过 | 0.404 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 13541.441 | True |
| scan-003-xss | draft | 2 | 通过 | 0.373 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 21137.057 | True |
| scan-004-xss | draft | 2 | 通过 | 0.74 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 14220.414 | True |
| scan-005-xss | draft | 2 | 通过 | 0.318 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 10518.236 | True |
| scan-006-xss | draft | 2 | 通过 | 0.406 | llm-explanation | engine-baseline | 0/3 | 0 | False | 2 | 通过 | True | — | 13532.685 | True |

### 智能体策略解释

- **scan-001-xss**（mode=llm-explanation / source=engine-baseline）：事实代码第108-114行显示，cookieName 与 cookieValue 在写入 HTML 响应前均经 HTMLFilter.filter 处理（第112、114行），第111行仅为资源键输出。因此当前 XSS 判定可能为误报，暂不替换基线策略，避免弱化防护。验证边界：需核对 HTMLFilter 实现是否覆盖 HTML 属性/文本上下文，并确认运行时框架是否自动编码及实际路由；无 PoC 时保留基线临时隔离，部署后需验证业务影响并复核该过滤是否可绕过。
- **scan-002-xss**（mode=llm-explanation / source=engine-baseline）：事实定位到 CookieExample.java 第113-114行：out.print(... + HTMLFilter.filter(cookieValue))，且第112行 cookieName 已过滤；消息称未编码与现有代码证据不一致，存在误报可能。基线对该 pending 路由做 block_uri 隔离，并以 rasp_hook 阻断触达非空 sink，可临时阻止利用但可能影响正常 Cookie 示例接口。因未提供可复现 PoC 且过滤上下文覆盖需验证，暂不改进基线，保留原策略并验证。
- **scan-003-xss**（mode=llm-explanation / source=engine-baseline）：事实指向 RequestHeaderExample.java 第91行（及93行）out.println(HTMLFilter.filter(CookieFilter.filter(headerValue, sessionId)))：请求头值经 CookieFilter/HTMLFilter 后写入 HTML 响应，需确认编码是否覆盖当前输出上下文。基线以 block_uri 隔离待绑定路由并在 RASP 命中非空 sink 时阻断，可临时缓解但会暂停该路由。当前无 PoC、路由为占位，无法确认可利用性与过滤覆盖，故沿用基线；部署后需按真实路由和输出上下文验证。
- **scan-004-xss**（mode=llm-explanation / source=engine-baseline）：策略针对 RequestHeaderExample.java 第93行 `out.println(HTMLFilter.filter(headerValue));`：外部请求头值经 HTMLFilter 后写入声明为 HTML 的表格响应。基线通过 block_uri 拒绝占位路由 `/__pending_route__/454101d8a655be83dc81`，并以 rasp_hook 在运行时阻断该路由的非空 sink，可临时隔离风险接口。因事实未给出实际路由、请求头名称、HTMLFilter 实现及 PoC，无法可靠细化 header_validate 或 response_filter，故不替换基线。验证边界：需确认实际接口映射、响应上下文、过滤器对引号/标签/属性的编码能力及绕过样本。
- **scan-005-xss**（mode=llm-explanation / source=engine-baseline）：事实显示第80、82行对 firstName/lastName 已调用 HTMLFilter.filter 后再写入 HTML 响应，与“未经 HTML 编码”告警存在矛盾；且未提供实际 Servlet 路由，基线仅隔离 /__pending_route__/c282... 占位路径，部署后会停服且未必覆盖真实接口。建议先核对 HTMLFilter 实现及输出上下文，确认是否存在属性/脚本上下文绕过，并做浏览器 PoC 后再决定是否编码或阻断。当前无把握改进基线，沿用基线。
- **scan-006-xss**（mode=llm-explanation / source=engine-baseline）：源码第82行 lastName 经 HTMLFilter.filter，第80行 firstName 同样过滤；但未提供 HTMLFilter 实现、响应上下文及真实路由，不能直接判定误报。暂沿用基线：以 block_uri 隔离 /__pending_route__/3640ad288b20fdd141e0，并在运行时用 rasp_hook 阻断相关 sink。验证边界：需确认过滤器覆盖当前 HTML 输出上下文，并用实际请求 PoC 复核。

### 结论摘要

- 静态分析（0.5.7 规则引擎基线）：6/6 例生成并通过校验，平均 0.437 ms/例，确定性、无模型依赖。
- 智能体（Agent）：6/6 例策略通过校验，模式 {'llm-explanation': 6}，有效提案轮 0/18，与基线不同策略 0 例，解释 6 例；平均 14219.281 ms/例（较静态基线 32563.2×）。
- 边界：校验通过仅代表结构/冲突/PoC 覆盖度，不等于真实拦截效果；LLM 结果存在概率性波动（尤其跨调用），未通过校验或失败时按设计回退规则引擎基线；模型权重未随离线包分发。
