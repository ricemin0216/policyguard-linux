# vuln_sources_300 真实源码子集抽测（2026-12-18）

对工作区真实漏洞源码集 `vuln_sources_300`（15 类 × 20 个 = 300 个真实 CVE/OSS-Fuzz 源码快照）做受控子集抽测：只读扫描、不修改样本、不执行源码、不构建依赖。结果只描述当前 0.5.7 引擎在真实代码上的可运行性、耗时与候选发现，**不是**准确率/召回率评估，也不代表发现对应 CVE。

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

执行：Agent 内置 `policyguard_engine`（0.5.7）+ `semgrep-core 1.182.1`，`scan_directory` 源码单跑（无代码说明提示、不执行代码）；每样本沿用引擎 60 s 总预算；用 `git diff --name-only <parent> <fix>` 仅作“发现是否落在修复改动文件”的弱启发式对照。复现脚本：`scripts/sample_vuln_sources.py`；原始汇总：`docs/agent_vuln_sources_300_subset_2026-12-18.json`。

## 3. 结果总览

| 指标 | 结果 |
| --- | --- |
| 状态 | **completed 24（75.0%）、partial 5（15.6%）、error 3（9.4%）**；0 崩溃/未预期异常 |
| 错误类型 | 3 个均为 `scan_timeout`（60 s 预算耗尽） |
| 耗时 | 合计 414.0 s；中位数 4.15 s；范围 0.22–60.17 s |
| 候选发现 | **7 条 / 2 个样本**：`use_after_free` 6、`sensitive_data_exposure` 1；全部来自 `bounded-category-semantics`，0 条 Semgrep taint 规则命中 |
| 修复改动文件关联 | 32/32 `git diff` 可用；**0/7** 发现位于修复提交改动文件；不能据此推断漏报/误报或检测准确率 |
| partial 原因 | 每文件 Semgrep `Timeout`（04-005、13-014）、`Too many matches`（11-019、13-016）、Python 语法解析失败提示（01-017） |

重点发现（均为静态候选，未确认可利用性）：

- `01-008 libjpeg-turbo/libjpeg-turbo`（CVE-2017-15232，probe 150 文件，31.35 s completed）：6 条 `use_after_free`（`tjbench.c` 481/482/717/718 等、`tjunittest.c` 658 等），规则 `policy-guard.c.category.use_after_free`。
- `14-017 bit-team/backintime`（CVE-2017-7572，medium 55 文件，8.89 s completed）：1 条 `sensitive_data_exposure`（`common/sshtools.py:272`），规则 `policy-guard.python.category.sensitive_data_exposure`。

超时样本：

- `03-017 totaljs/framework`（58 JS）：60.12 s `scan_timeout`。
- `15-017 lodash/lodash`（26 JS）：60.12 s `scan_timeout`（说明文件数不是唯一因素，大体积/压缩 JS 单文件解析慢同样触发预算上限）。
- `13-018 parse-community/parse-server`（329 JS）：60.17 s `scan_timeout`。

## 4. 逐样本结果

| 样本 | 角色 | 仓库 | 受支持文件（语言） | 状态 | 耗时 s | 发现 | 说明 |
| --- | --- | --- | --- | --- | ---: | ---: | --- |
| 01-017 | small | harfbuzz/harfbuzz | 43 (c:27,python:16) | partial | 6.19 | 0 | test/subset/generate-expected-outputs.py：扫描不完整，Python 语法解析失败；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 02-018 | small | janl/node-jsonpointer | 4 (javascript:3,typescript:1) | completed | 0.71 | 0 | - |
| 02-002 | medium | jasper-software/jasper | 61 (c:61) | completed | 8.31 | 0 | - |
| 03-015 | small | go-vela/compiler | 1 (python:1) | completed | 0.23 | 0 | - |
| 03-017 | medium | totaljs/framework | 58 (javascript:58) | error | 60.12 | 0 | scan_timeout |
| 04-005 | small | tharsis/evmos | 3 (javascript:3) | partial | 42.94 | 0 | 扫描不完整：Timeout；扫描不完整：Timeout |
| 04-012 | medium | containous/traefik | 57 (javascript:57) | completed | 9.83 | 0 | - |
| 05-013 | small | google/exposure-notifications-verification-server | 1 (javascript:1) | completed | 0.9 | 0 | - |
| 05-014 | medium | ory/oathkeeper | 20 (javascript:20) | completed | 3.09 | 0 | - |
| 06-008 | small | flyteorg/flyteadmin | 1 (python:1) | completed | 0.3 | 0 | - |
| 06-015 | medium | digitalbazaar/zcap | 26 (javascript:26) | completed | 7.67 | 0 | - |
| 07-012 | small | project-zot/zot | 1 (java:1) | completed | 0.26 | 0 | - |
| 07-002 | medium | zopefoundation/Products.GenericSetup | 67 (python:67) | completed | 9.97 | 0 | - |
| 08-012 | small | rust-random/rand | 1 (python:1) | completed | 0.22 | 0 | - |
| 08-002 | medium | jpadilla/pyjwt | 23 (python:23) | completed | 3.74 | 0 | - |
| 09-014 | small | omphalos/crud-file-server | 1 (javascript:1) | completed | 0.45 | 0 | - |
| 09-013 | medium | npm/node-tar | 26 (javascript:26) | completed | 4.21 | 0 | - |
| 10-011 | small | inikulin/replicator | 3 (javascript:3) | completed | 0.65 | 0 | - |
| 10-018 | medium | BigBadaboom/androidsvg | 35 (java:17,javascript:18) | completed | 22.63 | 0 | - |
| 11-016 | small | vgno/koa-remove-trailing-slashes | 2 (javascript:2) | completed | 0.45 | 0 | - |
| 11-019 | medium | node-fetch/node-fetch | 25 (javascript:23,typescript:2) | partial | 7.03 | 0 | 扫描不完整：Too many matches；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 12-005 | small | frenchbread/private-ip | 3 (javascript:3) | completed | 0.5 | 0 | - |
| 12-012 | medium | grafana/grafana-csv-datasource | 27 (javascript:7,typescript:20) | completed | 4.09 | 0 | - |
| 13-009 | small | btcsuite/btcd | 1 (python:1) | completed | 0.35 | 0 | - |
| 13-014 | medium | cosmos/cosmos-sdk | 26 (c:14,java:4,javascript:4,python:4) | partial | 45.97 | 0 | 扫描不完整：Timeout；扫描不完整：Timeout |
| 14-005 | small | containers/storage | 1 (c:1) | completed | 0.32 | 0 | - |
| 14-017 | medium | bit-team/backintime | 55 (python:55) | completed | 8.89 | 1 | sensitive_data_exposure ×1：common/sshtools.py:272 |
| 15-016 | small | ashaffer/cached-path-relative | 3 (javascript:3) | completed | 0.48 | 0 | - |
| 15-017 | medium | lodash/lodash | 26 (javascript:26) | error | 60.12 | 0 | scan_timeout |
| 13-016 | probe_80_150 | solana-labs/solana-pay | 83 (javascript:6,typescript:77) | partial | 11.82 | 0 | 扫描不完整：Too many matches；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 01-008 | probe_150_300 | libjpeg-turbo/libjpeg-turbo | 150 (c:109,java:12,javascript:29) | completed | 31.35 | 6 | use_after_free ×6：tjbench.c:481 / tjbench.c:482 / tjbench.c:717 等 |
| 13-018 | probe_300_700 | parse-community/parse-server | 329 (javascript:329) | error | 60.17 | 0 | scan_timeout |

## 5. 结论与边界

- **可运行性**：在 32 个真实小型样本上扫描器无崩溃，75% 完整完成；候选发现集中在 C `use_after_free` 与 Python 敏感日志类别语义，32 例中 30 例 0 发现（0 发现不代表安全）。
- **规模瓶颈**：当前扫描器对每个受支持文件单独启动一次 `semgrep-core`（`scanner.py::_batches`），并对整包共享 60 s 预算；58/26/329 个 JS 文件的样本均超时，部分大文件样本以 per-file `Timeout`/`Too many matches` 降级为 partial。面对 144 个（48%）≥100 受支持文件的真实仓库，全量扫描大概率超时。
- **语言覆盖缺口**：31/300 样本完全不含受支持扩展名，另有大量样本仅含个别 JS/Python 测试文件；当前 6 语言规则面无法覆盖 Go/Rust/C++ 等真实 CVE 主代码。
- **不能推导准确率**：本抽测没有行级金标准；修复提交改动文件与发现无交集（0/7），无法说明对真实 CVE 的检出能力。真实源码上的误报/发现价值需人工复核，本报告只把它记为候选。
- 该抽测为内部工程验证，样本未修改、源码未执行、未进行修复或部署；不构成第三方基准或生产准确率承诺。
