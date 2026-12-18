# vuln_sources_300 真实源码子集抽测（2026-12-18，扫描器批量化后复测）

对工作区真实漏洞源码集 `vuln_sources_300`（15 类 × 20 个 = 300 个真实 CVE/OSS-Fuzz 源码快照）做受控子集抽测：只读扫描、不修改样本、不执行源码、不构建依赖。结果只描述当前 0.5.7 引擎在真实代码上的可运行性、耗时与候选发现，**不是**准确率/召回率评估，也不代表发现对应 CVE。

> 注：本报告是 Go 规则补强前、固定（修复后）树上的批量化后历史抽测；Go 支持后的真实源码评估基线（parent 修复前 worktree + fix-diff 指标）见 `agent_real_source_baseline_2026-12-18.md`。

本报告为 **扫描器批量化后** 的复测结果（`scan_directory` 改为单次 `semgrep-core -targets` JSON、`-j` 上限 4）；同日优化前基线（逐文件启动 `-lang`）：32 例中 24 completed / 5 partial / **3 `scan_timeout` 错误**，合计 414.0 s、中位 4.15 s、最大 60.17 s；复测后 0 超时错误、合计 166.8 s、中位 0.43 s。

## 1. 数据集盘点（300 例全量）

- 300/300 清单状态为 `ok`，均含 `.git` 与修复前/后 commit；清单口径总大小 9,296.8 MB、669,392 个文件。
- 当前扫描器支持扩展名：`.py/.java/.js/.jsx/.ts/.tsx/.php/.phtml/.c`（`scanner.py::EXTENSIONS`）。
- **269/300（89.7%）** 样本至少含 1 个受支持源文件；**31/300（10.3%）** 无可扫描文件（主要为 Go/Rust/C++ 等未覆盖语言）。受支持文件共 **245,454 个 / 1,805.3 MB**。
- 受支持文件数分布：1–4 个 47 例、5–19 个 23 例、20–49 个 25 例、50–99 个 30 例、100–249 个 33 例、≥250 个 111 例（≥100 个共 144 例，48.0%）。
- 至少含 1 个受支持文件的样本按语言（可多语言）：JavaScript 175、Java 98、Python 95、C 50、TypeScript 42、PHP 10。

| 类别 | 样本数 | 含受支持文件样本 | 受支持文件数 | 受支持代码 MB |
| --- | ---: | ---: | ---: | ---: |
| 内存访问与对象生命周期安全 | 20 | 19 | 10,991 | 228.3 |
| 数值计算与类型语义安全 | 20 | 17 | 14,804 | 282.7 |
| 注入与动态解释执行安全 | 20 | 20 | 3,049 | 19.0 |
| 身份认证与身份可信性 | 20 | 17 | 36,668 | 262.2 |
| 授权、权限与隔离 | 20 | 19 | 10,700 | 61.8 |
| 会话、令牌与凭据生命周期 | 20 | 19 | 18,365 | 101.1 |
| 敏感信息与隐私保护 | 20 | 19 | 18,635 | 133.3 |
| 密码机制、随机性与完整性保护 | 20 | 15 | 8,025 | 37.6 |
| 文件系统、路径与文件处理 | 20 | 18 | 17,307 | 124.0 |
| 反序列化、解析与对象构造 | 20 | 20 | 40,560 | 208.7 |
| 浏览器交互与跨站信任 | 20 | 17 | 11,383 | 68.8 |
| 网络通信与外部服务信任 | 20 | 17 | 5,480 | 20.2 |
| 业务逻辑、流程与状态一致性 | 20 | 19 | 22,653 | 98.9 |
| 并发、时序与原子性 | 20 | 13 | 19,856 | 106.4 |
| 资源可用性与异常恢复 | 20 | 20 | 6,978 | 52.5 |
| **合计** | **300** | **269** | **245,454** | **1,805.3** |

## 2. 子集选择与执行方式

确定性选取 **32 例**（覆盖 15/15 类别，受支持文件合计 1,163 个 / 19.1 MB）：

- 每类 `small`：受支持文件数最少的非零样本（15 例，类别 01 最小非零即 43 文件，不再重复选 medium）。
- 每类 `medium`：20–80 个受支持文件中最小的样本（不足则取下一个不同的非零样本；14 例）。
- 规模探针 3 例：`probe_80_150` 13-016（83 文件）、`probe_150_300` 01-008（150 文件）、`probe_300_700` 13-018（329 文件）。

执行：Agent 内置 `policyguard_engine`（0.5.7）+ `semgrep-core 1.182.1`，`scan_directory` 源码单跑（无代码说明提示、不执行代码）；扫描器把全部受支持文件按语言构造为 Targets JSON，单次调用 `semgrep-core -targets`，`-j` 取 `min(4, CPU 数)`，沿用引擎 60 s 总预算；用 `git diff --name-only <parent> <fix>` 仅作“发现是否落在修复改动文件”的弱启发式对照。复现脚本：`scripts/sample_vuln_sources.py`；原始汇总：`docs/agent_vuln_sources_300_subset_2026-12-18.json`。

## 3. 结果总览（批量化后）

| 指标 | 优化前（逐文件） | 批量化后（当前） |
| --- | ---: | ---: |
| completed | 24（75.0%） | **24（75.0%）** |
| partial | 5（15.6%） | **8（25.0%）** |
| error（`scan_timeout`） | 3（9.4%） | **0（0%）** |
| 耗时合计 / 中位 / 最大 | 414.0 s / 4.15 s / 60.17 s | **166.8 s / 0.43 s / 50.62 s** |
| 候选发现 | 7 条 / 2 样本 | **7 条 / 2 样本** |

- 全部 32 例无崩溃、无 `scan_timeout` 全局错误；8 例 partial 来自 per-file Semgrep 警告（`Timeout`、`Too many matches`、`Syntax error`、`Out of memory`、Python 语法解析失败提示），结果仍返回并标明不完整。
- 候选发现（均为静态候选，未确认可利用性）：`use_after_free` 6（01-008 libjpeg-turbo `tjbench.c`/`tjunittest.c`）、`sensitive_data_exposure` 1（14-017 backintime `common/sshtools.py:272`）；全部来自 `bounded-category-semantics`，0 条 Semgrep taint 命中。
- 修复改动文件关联：32/32 `git diff` 可用；**0/7** 发现位于修复提交改动文件；该启发式不能推断漏报/误报或检测准确率。
- 优化前超时的 3 例现均在预算内完成但为 partial：03-017 totaljs/framework（58 JS，38.27 s）、15-017 lodash/lodash（26 JS，50.62 s）、13-018 parse-community/parse-server（329 JS，32.87 s）——分别因 per-file `Timeout`/`Too many matches` 降级；耗时仍较高，说明大/压缩 JS 文件的实际分析开销仍接近 60 s 预算。

## 4. 逐样本结果（批量化后）

| 样本 | 角色 | 仓库 | 受支持文件（语言） | 状态 | 耗时 s | 发现 | 说明 |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| 01-017 | small | harfbuzz/harfbuzz | 43 (c:27,python:16) | partial | 0.77 | 0 | test/subset/generate-expected-outputs.py：扫描不完整，Python 语法解析失败；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 02-018 | small | janl/node-jsonpointer | 4 (javascript:3,typescript:1) | completed | 0.22 | 0 | - |
| 02-002 | medium | jasper-software/jasper | 61 (c:61) | completed | 0.46 | 0 | - |
| 03-015 | small | go-vela/compiler | 1 (python:1) | completed | 0.23 | 0 | - |
| 03-017 | medium | totaljs/framework | 58 (javascript:58) | partial | 38.27 | 0 | 扫描不完整：Timeout；扫描不完整：Timeout |
| 04-005 | small | tharsis/evmos | 3 (javascript:3) | partial | 3.68 | 0 | 扫描不完整：Syntax error；扫描不完整：Timeout |
| 04-012 | medium | containous/traefik | 57 (javascript:57) | completed | 2.04 | 0 | - |
| 05-013 | small | google/exposure-notifications-verification-server | 1 (javascript:1) | completed | 0.89 | 0 | - |
| 05-014 | medium | ory/oathkeeper | 20 (javascript:20) | completed | 0.31 | 0 | - |
| 06-008 | small | flyteorg/flyteadmin | 1 (python:1) | completed | 0.29 | 0 | - |
| 06-015 | medium | digitalbazaar/zcap | 26 (javascript:26) | completed | 3.97 | 0 | - |
| 07-012 | small | project-zot/zot | 1 (java:1) | completed | 0.26 | 0 | - |
| 07-002 | medium | zopefoundation/Products.GenericSetup | 67 (python:67) | completed | 0.79 | 0 | - |
| 08-012 | small | rust-random/rand | 1 (python:1) | completed | 0.22 | 0 | - |
| 08-002 | medium | jpadilla/pyjwt | 23 (python:23) | completed | 0.37 | 0 | - |
| 09-014 | small | omphalos/crud-file-server | 1 (javascript:1) | completed | 0.41 | 0 | - |
| 09-013 | medium | npm/node-tar | 26 (javascript:26) | completed | 0.36 | 0 | - |
| 10-011 | small | inikulin/replicator | 3 (javascript:3) | completed | 0.33 | 0 | - |
| 10-018 | medium | BigBadaboom/androidsvg | 35 (java:17,javascript:18) | completed | 9.18 | 0 | - |
| 11-016 | small | vgno/koa-remove-trailing-slashes | 2 (javascript:2) | completed | 0.29 | 0 | - |
| 11-019 | medium | node-fetch/node-fetch | 25 (javascript:23,typescript:2) | partial | 2.97 | 0 | 扫描不完整：Too many matches；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 12-005 | small | frenchbread/private-ip | 3 (javascript:3) | completed | 0.23 | 0 | - |
| 12-012 | medium | grafana/grafana-csv-datasource | 27 (javascript:7,typescript:20) | completed | 0.4 | 0 | - |
| 13-009 | small | btcsuite/btcd | 1 (python:1) | completed | 0.36 | 0 | - |
| 13-014 | medium | cosmos/cosmos-sdk | 26 (c:14,java:4,javascript:4,python:4) | partial | 2.28 | 0 | 扫描不完整：Syntax error；扫描不完整：Out of memory |
| 14-005 | small | containers/storage | 1 (c:1) | completed | 0.32 | 0 | - |
| 14-017 | medium | bit-team/backintime | 55 (python:55) | completed | 1.21 | 1 | sensitive_data_exposure ×1：common/sshtools.py:272 |
| 15-016 | small | ashaffer/cached-path-relative | 3 (javascript:3) | completed | 0.22 | 0 | - |
| 15-017 | medium | lodash/lodash | 26 (javascript:26) | partial | 50.62 | 0 | 扫描不完整：Timeout；扫描不完整：Timeout |
| 13-016 | probe_80_150 | solana-labs/solana-pay | 83 (javascript:6,typescript:77) | partial | 0.52 | 0 | 扫描不完整：Too many matches；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 01-008 | probe_150_300 | libjpeg-turbo/libjpeg-turbo | 150 (c:109,java:12,javascript:29) | completed | 11.45 | 6 | use_after_free ×6：tjbench.c:481 / tjbench.c:482 / tjbench.c:717 等 |
| 13-018 | probe_300_700 | parse-community/parse-server | 329 (javascript:329) | partial | 32.87 | 0 | 扫描不完整：Too many matches；扫描不完整：Too many matches |

## 5. 结论与边界

- **可运行性**：32 个真实小型样本无崩溃、无全局超时错误；75% 完整完成、25% 带 per-file 警告返回；候选发现与优化前一致（7 条 / 2 样本）。
- **批量化收益**：单次 `-targets` 调用消除了逐文件进程启动开销，评估耗时从 414 s 降至 166.8 s、中位 4.15 s → 0.43 s，3 个原本 60 s 超时的样本（58/26/329 JS 文件）现在均完成（partial）。剩余耗时集中在 lodash/parse-server 类大型或压缩 JS 文件的分析本身。
- **仍存在的边界**：60 s 总预算与逐文件 `-timeout 3`/`-max_match_per_file` 会在大文件或海量文件时产生 partial 警告；扩展名覆盖仅 py/java/js/ts/php/c，31/300 样本无可扫描文件，多数真实 CVE 主代码语言未覆盖。
- **不能推导准确率**：本抽测没有行级金标准；修复提交改动文件与发现无交集（0/7），无法说明真实 CVE 检出能力；32 例中 30 例 0 发现（0 发现不代表安全）。
- 该抽测为内部工程验证，样本未修改、源码未执行、未进行修复或部署；不构成第三方基准或生产准确率承诺。
