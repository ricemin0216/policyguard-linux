# 对比样本（examples/compare_samples）

`scripts/compare_static_vs_agent.py` 默认使用这里的两个真实样本，同一个源码 ZIP 分别跑：

- **静态分析**：0.5.7 确定性规则引擎 `generate_finding`（基线）；
- **智能体**：`analyze_policy`（规则引擎基线 + 可选 LLM 提案/解释 + 校验闸门 + 多轮多数表决）。

两个 ZIP 均取自 `vuln_sources_300` 数据集的**修复前 parent 快照**（不含 `.git`、符号链接与目录项），
按固定时间戳 `2026-12-21 00:00:00`、路径排序、权限 `0644`、Deflate 压缩重新打包，因此字节内容可复现；
`archive_bytes` 与 `archive_sha256` 记录在 `samples.json` 中，并由 `tests/test_compare.py` 校验。

| id | 类型 | 来源 | 规模与构成 | 静态扫描候选发现（可生成策略 / 跳过） |
| --- | --- | --- | --- | --- |
| `complex` | 多文件、多语言、多格式复杂样本 | `apache/arrow` OSS-Fuzz-28750（数据集样本 02-010） | 5,216 文件；9 种受支持语言（C++ 1,319 / Java 691 / Rust 286 / Go 236 / C# 232 / Python 173 / TypeScript 152 / C 31 / JavaScript 27）；96 种扩展名；13 类格式（`.bat .cfg .css .html .json .md .sh .sql .toml .txt .xml .yaml .yml`） | 共 21 条：`path_traversal` 4 条（Rust）参与对比；`integer_overflow` 17 条不在 0.5.7 策略映射内，跳过 |
| `concurrency` | 高并发（并发、时序与原子性）样本 | `apache/tomcat` CVE-2018-8037（数据集样本 14-002） | 3,422 文件；Java 2,341；54 种扩展名；10 类格式（`.bat .css .html .json .jsp .md .properties .sh .txt .xml`） | 共 12 条：`xss` 6 条参与对比；`integer_overflow` 6 条跳过 |

## 来源与提交

| id | 仓库 | 修复前 parent（ZIP 内容） | 修复后 commit | 修复摘要 |
| --- | --- | --- | --- | --- |
| `complex` | `apache/arrow` | `54427e162133587bdc80b4061f9c1d77051163cb` | `228e268227d6f67af600678166b673cca51480ea` | ARROW-11162: [C++][Parquet] Fix invalid cast on Decimal256 Parquet data |
| `concurrency` | `apache/tomcat` | `332877b4a6bc1d6fff287bc380111db28cea3030` | `ed4b9d791f9470e4c3de691dd0153a9ce431701b` | Improve tracking of connection closure.（NioEndpoint/Nio2Endpoint 并发可见性） |

- `complex` 取自真实数据集中的 OSS-Fuzz 样本（非 CVE 编号），符合“多语言、多格式可不在 CVE 中找”的约定；
- `concurrency` 的漏洞类别为“并发、时序与原子性”，项目为高并发 Java Web 应用服务器，修复提交为 NIO/NIO2 连接关闭跟踪的并发修复；
- 扫描出的发现是 0.5.7 静态规则引擎在**修复前**快照上产生的**候选**（`status=candidate`），不等同于 CVE 根因或已确认可利用漏洞；
  样本仅用于对比“同一发现下静态基线与智能体策略生成”的耗时、校验通过率、规则差异、多轮一致性与解释能力。

## 使用

```bash
cd policyguard-agent
# 默认：两个样本都跑；未配置 LLM 时智能体侧仅返回 0.5.7 基线
NO_PROXY=127.0.0.1,localhost \
POLICY_GUARD_SEMGREP_CORE=/path/to/semgrep-core \
.venv/bin/python scripts/compare_static_vs_agent.py --rounds 1 \
  --out /tmp/compare.json --summary-md /tmp/compare.md

# 只跑其中一个样本
... --sample complex
... --sample concurrency

# 无映射发现（如 integer_overflow）也纳入对比（需配置 LLM；Agent 用通用 draft 基线 + LLM，静态侧无映射仍失败）
... --include-unmapped

# 接入本地/内网 OpenAI 兼容模型后对比智能体增量
PG_AGENT_LLM_BASE_URL=http://127.0.0.1:11435/v1 \
PG_AGENT_LLM_MODEL=mlx-community/Qwen2.5-7B-Instruct-4k-bit \
.venv/bin/python scripts/compare_static_vs_agent.py --rounds 3 \
  --out /tmp/compare_llm.json --summary-md /tmp/compare_llm.md
```

输出报告结构：`summary` 为两样本聚合；`samples[i]` 含 `sample`（清单元数据）、`project`（扫描信息，含
`findings_total` / `findings` / `findings_skipped_unsupported` / `skipped_types` / `elapsed_ms` / `warnings`）、
`results`（逐发现对比）与 `summary`（该样本小计）。Markdown 依次为“总体对比”与“样本 1/2”明细。

## 扫描告警说明

- 两个样本扫描时均默认跳过测试目录/测试文件（引擎默认策略）；
- `complex`（Arrow）含 C++ `PartialParsing` 告警（semgrep-ce 对个别 C++ 文件解析不完整），ZIP 扫描耗时约 4–10 s；
- `concurrency`（Tomcat）含 6 条 `Timeout` 扫描不完整告警，ZIP 扫描耗时约 17–28 s；
- 以上告警会原样写入报告的 `warnings` 字段，不以“未告警”方式呈现。
- 默认只对比 0.5.7 策略映射支持的发现；`--include-unmapped` 会把无映射发现也纳入（静态侧 `UNSUPPORTED_VULNERABILITY` 失败，Agent 侧在配置 LLM 时用通用 draft 基线 `block_uri`+`rasp_hook` + LLM，`generic_baseline=true`，未配置 LLM 时同样失败）。
- 旧的 `--cases` / `--include-draft` / `--source-zip` 参数仍保留，用于兼容内置小样本与自定义 ZIP。
