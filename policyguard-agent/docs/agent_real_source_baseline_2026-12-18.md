# 真实源码评估基线（vuln_sources_300，2026-12-18，Go 规则补强后）

本基线在 `vuln_sources_300`（15 类 × 20 个真实 CVE/OSS-Fuzz 源码快照）上建立可复跑的 **修复前（parent）快照** 真实源码评估：只读扫描临时 git worktree，不修改样本、不执行源码/依赖；用 `parent → fix` 的 diff 文件与旧行范围作为弱启发式对齐指标。**不是**精确率/召回率金标准，不证明真实 CVE 检出或生产准确率。

## 1. 语料与 Go 支持

- 300/300 清单状态 `ok`（9,296.8 MB / 669,392 文件）；扫描器扩展名新增 `.go`（分析器 `go`），支持语言为 Python / Java / JavaScript / TypeScript / PHP / C / **Go**。
- 至少含 1 个受支持文件的样本由 269/300 提升为 **295/300（98.3%）**，仅 5 例仍无可扫描文件；含 Go 的样本 **64 例**，覆盖 13 个类别。
- 至少含 1 个受支持文件的样本语言分布：JavaScript 175、Java 98、Python 95、**Go 64**、C 50、TypeScript 42、PHP 10。
- 新增 5 条 Go taint 规则（`policy-guard.go.sql_injection/rce/ssrf/path_traversal/xss`），规则总数 23 → **28**：net/http（`r.URL.Query().Get`/`FormValue`/`PostFormValue`/`Header.Get`/`PathValue`）与 Gin/Echo 常见 source（`c.Query`/`PostForm`/`QueryParam`/`Param`/`FormValue`/`GetHeader`/`DefaultQuery`），sink 覆盖 `database/sql`/GORM、`exec.Command`/`CommandContext`/`syscall.Exec`、`http.Get/Post/Head/NewRequest*`、`os.Open/OpenFile/ReadFile/Create`/`ioutil.*`/`http.ServeFile`、`fmt.Fprintf/Fprint`/`io.WriteString`/`ResponseWriter.Write`；sanitizer 含 `filepath.Base`/`path.Base`/`html.EscapeString`/`template.HTMLEscapeString` 等。

## 2. 基线与指标定义

- 子集：确定性抽选 **32 例**（15 类最小非零支持样本 15 例 + 20–80 文件 medium 样本 14 例 + 规模探针 3 例：83/150/314 支持文件；共 1,163 受支持文件 / 19.1 MB），其中 **7 例含 Go**（gorilla/websocket、go-vela/compiler、prometheus/exporter-toolkit、sylabs/scs-library-client、opencontainers/selinux、oauth2-proxy/oauth2-proxy、go-vela/server）。
- 扫描对象：每个样本通过 `git worktree add --detach <tmp> <parent>` 取 **修复前（parent）** 树，`scan_directory` 源码单跑（0.5.7 vendored 引擎，semgrep-core 1.182.1，批量化 `-targets`，`-j = min(4, CPU)`，60 s 总预算）；固定树历史结果见 `agent_vuln_sources_300_subset_2026-12-18.md`。
- 对齐指标：`git diff --name-only parent fix` → `findings_in_changed_files`；`git diff -U0 parent fix` 旧行 hunk 范围 → `findings_in_changed_old_lines`（精确）与 `findings_near_changed_old_lines`（±3 行）；这些仅为弱启发式，不是金标准行级标签。
- 复现：`POLICY_GUARD_SEMGREP_CORE=<semgrep-core> .venv/bin/python scripts/sample_vuln_sources.py /path/to/vuln_sources_300 --ref parent --out docs/agent_real_source_baseline_2026-12-18.json`。

## 3. 结果（parent 快照，32 例）

| 指标 | 结果 |
| --- | --- |
| 状态 | **completed 28（87.5%）、partial 4（12.5%）、error 0（0%）**；无崩溃、无全局 `scan_timeout` |
| 耗时 | 合计 **63.9 s**；中位 **0.51 s**；最大 21.59 s（lodash，partial `Timeout`） |
| 候选发现 | **9 条 / 3 个样本**：`use_after_free` 6（01-008 libjpeg-turbo）、`xss` 2（11-012 oauth2-proxy，`policy-guard.go.xss`，`oauthproxy_test.go:461/642`）、`sensitive_data_exposure` 1（14-017 backintime） |
| 检测来源 | `bounded-category-semantics` 7、`semgrep` 2（均为新增 Go xss 规则） |
| 修复改动文件命中 | 1/32 样本（11-012 oauth2-proxy，2 条 Go xss 候选位于修复改动文件 `oauthproxy_test.go`，但均为测试文件且不在旧行 hunk 内） |
| 修复旧行精确 / ±3 行命中 | **0/9** / **0/9**；修复 diff 启发式未命中，不代表漏报率（无金标准） |
| partial 原因 | Python 语法解析失败提示（01-017）、`Too many matches`（05-018、11-019）、`Timeout`（15-017） |

## 4. Go 真实样本观察

7 个含 Go 的子集样本全部完成（0 error/0 timeout）：其中 6 个 0 发现；`11-012 oauth2-proxy/oauth2-proxy` 有 2 条 `xss` 候选，均位于 `oauthproxy_test.go`（测试文件，非修复旧行）。当前 Go 规则在真实 Go 代码上的行为符合“候选提示”定位：可运行、低噪声但覆盖有限，不宣称真实 CVE 识别能力；后续可增加测试文件过滤/来源约束与更多真实框架（Gin/Echo/GORM）模式。

## 5. 逐样本结果

| 样本 | 角色 | 仓库 | 受支持文件（语言） | 状态 | 耗时 s | 发现 | 修复文件命中 | 说明 |
| --- | --- | --- | --- | --- | ---: | ---: | ---: | --- |
| 01-017 | small | harfbuzz/harfbuzz | 43 (c:27,python:16) | partial | 0.61 | 0 | 0 | test/subset/generate-expected-outputs.py：扫描不完整，Python 语法解析失败；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 02-018 | small | janl/node-jsonpointer | 4 (javascript:3,typescript:1) | completed | 0.28 | 0 | 0 | - |
| 02-017 | medium | gorilla/websocket | 39 (go:39) | completed | 0.53 | 0 | 0 | - |
| 03-019 | small | garimpeiro-it/node-key-sender | 1 (javascript:1) | completed | 0.35 | 0 | 0 | - |
| 03-015 | medium | go-vela/compiler | 50 (go:49,python:1) | completed | 0.45 | 0 | 0 | - |
| 04-009 | small | manvel-khnkoyan/jpv | 6 (javascript:6) | completed | 0.28 | 0 | 0 | - |
| 04-006 | medium | prometheus/exporter-toolkit | 7 (go:7) | completed | 0.34 | 0 | 0 | - |
| 05-018 | small | unshiftio/url-parse | 4 (javascript:4) | partial | 1.49 | 0 | 0 | 扫描不完整：Too many matches；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 05-004 | medium | jenkinsci/groovy-sandbox | 23 (java:23) | completed | 0.52 | 0 | 0 | - |
| 06-009 | small | patrickfuller/camp | 2 (javascript:1,python:1) | completed | 0.31 | 0 | 0 | - |
| 06-006 | medium | sylabs/scs-library-client | 23 (go:23) | completed | 0.52 | 0 | 0 | - |
| 07-004 | small | ionicabizau/parse-url | 4 (javascript:3,typescript:1) | completed | 0.32 | 0 | 0 | - |
| 07-002 | medium | zopefoundation/Products.GenericSetup | 67 (python:67) | completed | 1.07 | 0 | 0 | - |
| 08-012 | small | rust-random/rand | 1 (python:1) | completed | 0.31 | 0 | 0 | - |
| 08-002 | medium | jpadilla/pyjwt | 23 (python:23) | completed | 0.47 | 0 | 0 | - |
| 09-014 | small | omphalos/crud-file-server | 1 (javascript:1) | completed | 0.51 | 0 | 0 | - |
| 09-013 | medium | npm/node-tar | 26 (javascript:26) | completed | 0.52 | 0 | 0 | - |
| 10-011 | small | inikulin/replicator | 3 (javascript:3) | completed | 0.39 | 0 | 0 | - |
| 10-018 | medium | BigBadaboom/androidsvg | 35 (java:17,javascript:18) | completed | 11.4 | 0 | 0 | - |
| 11-016 | small | vgno/koa-remove-trailing-slashes | 2 (javascript:2) | completed | 0.4 | 0 | 0 | - |
| 11-019 | medium | node-fetch/node-fetch | 25 (javascript:23,typescript:2) | partial | 3.82 | 0 | 0 | 扫描不完整：Too many matches；静态扫描结果为候选漏洞，未执行目标应用或确认可利用性；未发现问题不代表代码安全 |
| 12-005 | small | frenchbread/private-ip | 3 (javascript:3) | completed | 0.3 | 0 | 0 | - |
| 12-002 | medium | jenkinsci/ccm-plugin | 30 (java:30) | completed | 0.32 | 0 | 0 | - |
| 13-019 | small | apollographql/router | 8 (javascript:1,typescript:7) | completed | 0.51 | 0 | 0 | - |
| 13-001 | medium | delvedor/find-my-way | 43 (javascript:41,typescript:2) | completed | 0.79 | 0 | 0 | - |
| 14-010 | small | opencontainers/selinux | 17 (go:17) | completed | 0.3 | 0 | 0 | - |
| 14-017 | medium | bit-team/backintime | 55 (python:55) | completed | 1.3 | 1 | 0 | sensitive_data_exposure ×1：common/sshtools.py:272 |
| 15-016 | small | ashaffer/cached-path-relative | 3 (javascript:3) | completed | 0.29 | 0 | 0 | - |
| 15-017 | medium | lodash/lodash | 26 (javascript:26) | partial | 21.59 | 0 | 0 | 扫描不完整：Timeout；扫描不完整：Timeout |
| 11-012 | probe_80_150 | oauth2-proxy/oauth2-proxy | 80 (go:80) | completed | 0.7 | 2 | 2 | xss ×2：oauthproxy_test.go:461 / oauthproxy_test.go:642（2 条在修复改动文件） |
| 01-008 | probe_150_300 | libjpeg-turbo/libjpeg-turbo | 150 (c:109,java:12,javascript:29) | completed | 11.68 | 6 | 0 | use_after_free ×6：tjbench.c:481 / tjbench.c:482 / tjbench.c:717 |
| 05-012 | probe_300_700 | go-vela/server | 314 (go:314) | completed | 1.18 | 0 | 0 | - |

## 6. 边界

- 扫描的是修复前 parent 快照；样本工作区本身位于固定提交，已通过临时 worktree 隔离，扫描后清理，不修改原仓库。
- 修复 diff 文件/行范围只表示修复提交触碰位置，不等价于漏洞精确位置；32 例子集为最小可用样本抽样，不代表 300 例总体。
- 4 例 partial 来自 semgrep per-file 警告；结果仍返回但标记不完整；60 s 总预算和大文件/压缩 JS 仍有耗时压力。
- 内部工程基线，非第三方独立基准或生产准确率承诺；静态发现为 `candidate`，未确认可利用性。
