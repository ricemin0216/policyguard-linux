# 真实源码评估基线增强（vuln_sources_300，2026-12-18，v0.22.0）

本报告在原有 0.5.7 真实源码 parent 快照基线基础上，记录新增语言覆盖、测试文件默认排除、匹配上限调整和 Go/PHP/JS 类别语义后的**同队列复测**与**新增语言探针**。仍为弱启发式工程基线，**不是**精确率/召回率金标准或生产准确率承诺。

## 1. 扫描器泛化改动

- **语言覆盖扩展**：在原有 `.py/.java/.js/.jsx/.ts/.tsx/.php/.phtml/.c/.go` 基础上新增 C++（`.cpp/.cc/.cxx/.hpp/.hh/.h` → `cpp`）、Rust（`.rs` → `rust`）、C#（`.cs` → `csharp`）；同步更新 scanner、`code_workflow.SOURCE_EXTENSIONS`、上传契约/说明文件位置正则、系统静态页 accept 与 `scripts/sample_vuln_sources.py`。
- **规则扩充（28 → 40 条）**：系统与 vendored `rules/scanning.yml` 同步新增 12 条 taint 规则——C++ `sql_injection/rce/path_traversal`（getenv/argv source；mysql_query/sqlite3_exec/PQexec、system/popen/execl/execlp、fopen/open/std::ifstream/ofstream sink）、Rust `sql_injection/rce/path_traversal/ssrf`（env::var/args source；rusqlite-like execute/query_row/prepare、Command::new、fs::*、reqwest/ureq sink）、C# `sql_injection/rce/path_traversal/ssrf/xss`（Request.Query/Form/Headers source；SqlCommand、Process.Start、File/StreamReader、HttpClient/WebClient、Response.Write sink）。
- **测试文件默认排除（可关闭）**：默认跳过测试目录（`test/tests/__tests__/spec/specs/testdata/test_data/fixtures/autotests`）与测试文件（`test_*.py`、`*_test.go`、`*.test.js`、`*.spec.ts`、`*Test.java`、`conftest.py` 等）；新增 `include_tests` 扫描预算（默认 `false`），支持 `POLICY_GUARD_SCAN_INCLUDE_TESTS`/`PG_AGENT_SCAN_INCLUDE_TESTS`、CLI `--include-tests`、MCP `pg_scan_source.include_tests`、HTTP `/api/v1/scan` 表单 `scan_include_tests`。被跳过的测试文件数量写入 `warnings`，不产生 diagnostics 问题。
- **JS 大文件匹配上限**：`max_match_per_file` 默认 100 → **1000**（仍可环境变量/参数覆盖），避免大型 JS 项目的 helper-summary 内部调用规则因 100 条匹配上限触发 `Too many matches`。
- **类别语义补强**：Go 新增 `InsecureSkipVerify: true` / `.InsecureSkipVerify = true`（忽略注释行）→ `insecure_tls`；PHP 新增请求数据直接进入 `unserialize(...)` → `deserialization`、`CURLOPT_SSL_VERIFYPEER/VERIFYHOST` 关闭 → `insecure_tls`、敏感函数名内 `rand/mt_rand` → `weak_randomness`；JavaScript/TypeScript 新增 `rejectUnauthorized: false` / `NODE_TLS_REJECT_UNAUTHORIZED=0` → `insecure_tls`。C++ 不套用原有 C 线性 free 后使用分析（在真实 C++ 预处理器分支上误报高），仅保留解析覆盖与 Semgrep 规则。

## 2. 全语料覆盖（vuln_sources_300）

| 指标 | 旧扩展名（v0.21.0 口径） | 新扩展名（v0.22.0） |
| --- | ---: | ---: |
| 含至少 1 个受支持文件的样本 | 295/300（98.3%） | **300/300（100%）** |
| 受支持文件数 / 大小 | 旧报告口径 245,454 文件（仅到 Go） | **313,169 文件 / 2,573.2 MB** |
| 支持语言 | Python/Java/JS/TS/PHP/C/Go | 增加 **C++/Rust/C#**（共 10 类） |
| 按文件数语言分布 | — | Java 174,160、Go 39,306、Python 30,326、**C++ 27,167**、C 20,548、JS 12,745、TS 7,385、**Rust 816**、**C# 426**、PHP 290 |
| 按样本数语言分布 | — | JS 175、Java 98、Python 95、Go 64、C++ 50、C 50、TS 42、**C# 13**、PHP 10、**Rust 10** |

之前 5 个无受支持文件的样本（KDE/kimageformats、3 个 Rust、SSharpSmartThreadPool C#）全部纳入支持面。

## 3. 同 32 例队列复测（parent 快照，`--select-from` 固定样本与角色）

| 指标 | 旧基线（v0.21.0 引擎） | 新基线（v0.22.0 引擎） |
| --- | ---: | ---: |
| 状态 | completed 28、partial 4、error 0 | **completed 31、partial 1、error 0** |
| 耗时合计 | 63.9 s | **54.8 s** |
| 候选发现 | 9 条 | **11 条**（`use_after_free` 6、`insecure_tls` 4、`sensitive_data_exposure` 1） |
| 修复改动文件命中（弱启发式） | 1/32 样本（2 条，位于测试文件） | **1/32 样本（2 条，位于 `oauthproxy.go` 修复改动文件）** |
| 修复旧行精确 / ±3 行命中 | 0/9 / 0/9 | 0/11 / 0/11 |

变化点：

- 原先 3 例 `Too many matches`/测试文件导致 partial 的样本（`05-018` url-parse、`11-019` node-fetch、`15-017` lodash）在默认排除测试文件后变为 **completed**；`10-018`、`14-010` 等保持 completed；`15-017` 仍耗时约 19 s（大文件 `lodash.js` 等生产文件）。
- 仅 `01-017` harfbuzz 仍为 partial：新增 C++ 头文件 `src/hb.hh` 触发 Semgrep `PartialParsing` 警告（旧 partial 原因是测试文件 Python 语法错误）；其余 31 例完成。`01-017` 新扫描 214 个受支持文件（含 C++），未产生新候选。
- `11-012` oauth2-proxy：旧规则在 `oauthproxy_test.go` 的 2 条 Go xss 测试文件候选被测试过滤移除；新增 Go `insecure_tls` 类别语义报告 4 条候选：`oauthproxy.go:154`、`oauthproxy.go:222`、`pkg/sessions/redis/redis_store.go:91`、`pkg/validation/options.go:34`；其中 2 条落在修复改动文件，但不在修复旧行 hunk 内（仍按 0 行命中记录）。
- 其余发现：`01-008` libjpeg-turbo 6 条 C `use_after_free`、`14-017` backintime 1 条 `sensitive_data_exposure` 与旧基线相同；新增 C++/Rust/C# 文件扫描后未在 32 例中产生额外候选。

## 4. 新增语言探针（原 5 个零支持样本，parent 快照）

| 样本 | 仓库 | 语言 | 状态 | 受支持/已扫描文件 | 发现 |
| --- | --- | --- | --- | ---: | ---: |
| 01-018 | KDE/kimageformats | cpp | completed | 32 / 26 | 0 |
| 02-019 | paritytech/libsecp256k1 | rust | completed | 18 / 16 | 0 |
| 14-004 | Amanieu/parking_lot | rust | completed | 38 / 37 | 0 |
| 14-014 | oznetmaster/SSharpSmartThreadPool | csharp | completed | 69 / 69 | 0 |
| 14-019 | paritytech/libsecp256k1 | rust | partial | 17 / 15 | 0 |

`14-019` 为 partial：`src/ecmult/const.rs` 超过默认 2 MiB 单文件上限被跳过（`skipped_large_file`，与旧预算行为一致）；其余 4 例 completed。探针验证了新增语言可解析、可完成扫描流程；0 发现不代表安全或检测能力缺失/存在。

## 5. 合成冻结样本与测试

- 310 例 `samples/scanning_cases` 复跑仍 **310/310 精确一致**（支持面 281 例 172 TP/0 FP/0 FN/137 TN；全部 310 例 188 TP/0 FP/0 FN/150 TN）；未修改任何冻结标签或历史报告。
- 扫描器测试：Agent `tests/engine/test_scanning.py` / 系统 `tests/test_scanning.py` 新增 3 项（C++/Rust/C# 规则与扩展名、Go/PHP/JS 新类别语义、测试文件默认排除与 `include_tests`）；Agent 另新增 2 项本地扫描切换测试（CLI/MCP/HTTP）。
- 复现命令（在 `policyguard-agent/`）：

```sh
export POLICY_GUARD_SEMGREP_CORE=<semgrep-core>
.venv/bin/python scripts/sample_vuln_sources.py /path/to/vuln_sources_300 --ref parent \
  --select-from docs/agent_real_source_baseline_2026-12-18.json \
  --out docs/agent_real_source_baseline_expanded_2026-12-18.json
.venv/bin/python scripts/sample_vuln_sources.py /path/to/vuln_sources_300 --ref parent \
  --sample-ids 01-018,02-019,14-004,14-014,14-019 --role language_probe \
  --out docs/agent_real_source_language_probe_2026-12-19.json
```

## 6. 边界

- 扫描对象仍为 parent 修复前临时 worktree，只读、不执行源码/依赖；修复 diff 文件/行范围仅弱启发式，不是漏洞行金标准；旧行命中 0 不代表漏报率。
- 测试文件默认过滤是精度取舍：测试代码中的漏洞默认不报（可 `--include-tests`/`include_tests=true` 恢复），可能影响依赖测试代码作为攻击面的场景。
- 新增 C++/Rust/C# 规则与 Go/PHP/JS/TLS 类别语义均为**有界、附加式候选规则**，仅覆盖列出的语法结构，不是对应类别的完备覆盖；C++ 头文件存在 Semgrep `PartialParsing` 警告时如实标记 partial。
- 内部工程基线，不是第三方独立基准或生产准确率承诺；静态发现为 `candidate`，未确认可利用性。
