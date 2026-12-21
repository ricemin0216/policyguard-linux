# 真实本地模型多轮稳定性复验（2026-12-21）

对 `policyguard_agent.analysis.analyze_policy`（本地 HTTP `POST /api/v1/analyze/policy` 同一实现）使用真实本地量化模型做多轮复验：引擎基线 → 可选 LLM 提案/解释 → 结构与 `validate_policy` 校验门 → `rounds` 轮规则指纹多数表决 → 失败回退基线。

## 1. 环境与方法

- 主机：macOS arm64（Apple Silicon），Python 3.12.16；`mlx-lm 0.32.2` + `mlx_lm.server` 本地 OpenAI 兼容端点 `http://127.0.0.1:11435/v1`（`temperature=0`、`max_tokens=1024`、无 API key、权重本地 4bit 量化、推理无出站网络）。
- 模型：
  - `mlx-community/Qwen2.5-3B-Instruct-4bit`（下载 1,666.9 MB，作为会议 0.5B 之外更强的本地模型）
  - `mlx-community/Qwen2.5-0.5B-Instruct-4bit`（283.0 MB，对照）
  - `mlx-community/Qwen2.5-7B-Instruct-4bit`（4,096.9 MB，v0.28.0 追加，详见第 7 节）
- 用例（全部来自 Agent 内置语料）：5 个已确认漏洞样例（`sql_injection_query`、`xss_reflected`、`rce_command`、`ssrf_localhost`、`path_traversal`，走 finding 生成路径）+ 1 个演示草稿发现（`app.py:11 GET /search` SQL 注入候选，走静态候选路径）。
- 指标：`mode`（`llm`/`llm-explanation`/`engine-fallback`/`engine`）、`policy_source`、`valid_rounds/rounds`、`agreement`、`stable`（严格过半）、是否与基线规则指纹相同、回退原因/逐轮问题、单轮耗时。规则指纹为 `sha256(json.dumps(policy.rules, ensure_ascii=False, sort_keys=True))`。
- 脚本：`scripts/verify_analysis_stability.py`；原始结果：`docs/agent_local_llm_stability_2026-12-21.json`。

## 2. 3B 模型：6 用例 × rounds=3 矩阵

| 用例 | 类型 | mode | policy_source | valid/rounds | agreement | stable | 与基线相同 | 规则 基线→提案 | 耗时 (s) |
| --- | --- | --- | --- | --- | ---: | --- | --- | --- | ---: |
| sql_injection_query | confirmed | llm | llm-majority | 3/3 | 3 | true | false | 2→2（变更 `VULN-2026-0001-rasp_hook`） | 78.90 |
| xss_reflected | confirmed | engine-fallback | engine-baseline | 0/3 | 0 | false | true | 3→3 | 86.72 |
| rce_command | confirmed | llm-explanation | engine-baseline | 0/3 | 0 | false | true | 2→2 | 62.75 |
| ssrf_localhost | confirmed | engine-fallback | engine-baseline | 0/3 | 0 | false | true | 2→2 | 97.73 |
| path_traversal | confirmed | llm-explanation | engine-baseline | 0/3 | 0 | false | true | 2→2 | 82.82 |
| draft_demo_sql_injection | draft | llm-explanation | engine-baseline | 0/3 | 0 | false | true | 2→2 | 60.85 |

汇总：6 次调用、18 个 LLM 轮，总耗时 469.77 s，平均 **26.10 s/轮**；有效提案轮 3/18（16.7%）；`mode` 分布 `llm` 1、`llm-explanation` 3、`engine-fallback` 2；逐轮问题 `empty-response` 6、`invalid-policy` 3；回退原因 `invalid-proposals` 2。

- 唯一产生有效提案的 `sql_injection_query`：3 轮全部通过校验且 3/3 一致（`agreement=3`、`stable=true`、`policy_source=llm-majority`），规则数 2 与基线相同，仅 `rasp_hook` 规则内容与基线不同；解释原文：
  > 针对用户信息接口的 SQL 注入漏洞，策略通过在 URI 和方法上设置条件，仅在请求路径为 /api/user/info 且方法为 GET 时启用阻断规则。同时在运行时使用 RASP 检测点进行额外检测，以提高防护效果。
- `rce_command`：3 轮均有提案与解释，但提案未通过校验（`invalid-policy`）被丢弃 → 保留解释，策略沿用基线（`llm-explanation`）。
- `path_traversal`、`draft_demo_sql_injection`：3 轮均只返回解释、未给出 `policy` → 策略沿用基线（`llm-explanation`）。
- `xss_reflected`、`ssrf_localhost`：3 轮均解析不到有效 `explanation`/`policy`（`empty-response`）→ 整体 `engine-fallback`（`invalid-proposals`），回退 0.5.7 规则引擎基线。

## 3. 3B 模型：有效用例深化与跨调用一致性

对 `sql_injection_query` 追加两次独立调用（`rounds=3` 与 `rounds=5`）：

| 调用 | rounds | valid_rounds | agreement | stable | mode / policy_source | 规则指纹前 16 位 | 耗时 (s) |
| --- | ---: | ---: | ---: | --- | --- | --- | ---: |
| run1（矩阵） | 3 | 3 | 3 | true | llm / llm-majority | `8b35c932118344ab` | 78.90 |
| run2 | 3 | 3 | 3 | true | llm / llm-majority | `8b35c932118344ab` | 77.74 |
| run3 | 5 | 5 | 5 | true | llm / llm-majority | `8b35c932118344ab` | 128.23 |

- 3 次独立调用（3+3+5 = 11 个 LLM 轮）产出**完全相同的规则指纹与完全相同的解释文本**，跨调用一致；`agreement` 随轮数 3/3、5/5 全一致。
- 规则差异：基线 2 条规则 → 提案 2 条规则，仅 `VULN-2026-0001-rasp_hook` 内容变化，其余规则一致。

## 4. 0.5B 对照

同用例 `sql_injection_query`、`rounds=3`：3 轮全部 `empty-response` → `engine-fallback`（`invalid-proposals`），总耗时 25.58 s（平均 **8.53 s/轮**）；0.5B 模型无法按当前提示词稳定产出可解析且可校验的策略提案，只能回退基线。

## 5. 发现与修复

- 修复前首次 3B 冒烟在 `sql_injection_query` 上返回 `invalid-json`（耗时 26.1 s）；检查原始响应发现 3B 模型把结果分两段输出为相邻的两个 JSON 对象（先 `{"explanation": ...}`，再 `{"policy": {...}}`），原 `_extract_json` 只按单个 JSON 对象解析而失败。
- 已修复 `policyguard_agent/analysis.py::_extract_json`：单对象/围栏/花括号切片解析失败后，用 `json.JSONDecoder.raw_decode` 顺序扫描并合并相邻对象中的 `explanation`/`policy`；修复后同一用例稳定得到 `mode=llm`、`llm-majority` 提案。
- 新增回归测试 `tests/test_analysis.py::test_llm_split_json_objects_are_merged`（相邻对象 + 中间夹带文字的响应）。

## 6. 结论与边界

- 多轮稳定性：对能产出有效提案的用例，真实本地 3B 模型 3 轮/5 轮/跨 3 次调用全部 100% 一致（3/3、5/5、11/11 轮同指纹同解释），多数表决与校验门工作正常。
- 覆盖率现实：3B-4bit 在其余 5/6 用例上未产出通过校验的策略提案（3 例仅解释、2 例空响应），由 0.5.7 规则引擎基线兜底；0.5B 全部回退。说明“多轮取稳定”目前只在少部分用例产生增量，**传统规则引擎基线兜底仍是主力**；提升提案覆盖率需要更大模型或面向策略 IR 的微调/少样本提示。
- 7B 追加复验（v0.28.0，见第 7 节）：提案覆盖率提升至 **3/6（50%）**，全部有效提案 3/3 一致；但草稿用例 3 次独立调用的规则指纹各不相同（rounds=5 落到基线），说明跨调用波动仍存在，需跨调用多数/校验门继续兜底。
- 边界：单机 4bit 量化、`temperature=0`、`max_tokens=1024`、6 条内部样例（5 确认 + 1 草稿），不代表全部漏洞类型或生产质量；校验通过仅覆盖结构/冲突/PoC 覆盖度，不等于真实拦截效果；模型权重未入库、未打包进离线包，本报告不构成模型质量承诺。本地演示与对比材料可用 `strategy_analysis` 的 `mode/policy_source/agreement/stable/explanation`（已展示于前端、防护报告与历史记录）作为证据。

## 7. 7B 模型追加复验（v0.28.0）

配置：`mlx-community/Qwen2.5-7B-Instruct-4bit`（4,096.9 MB，下载 330.3 s），同一 `mlx_lm.server`（`temperature=0`、`max_tokens=1024`）。7B 单轮较慢，原 60 s 客户端超时会把长响应记为 `llm-error`（首次冒烟 60.04 s 超时回退）；已新增 `PG_AGENT_LLM_TIMEOUT_SECONDS`（默认 60，7B 复验设 240）。

### 7.1 6 用例 × rounds=3

| 用例 | mode | policy_source | valid/rounds | agreement | stable | 与基线相同 | 规则 基线→提案 | 耗时 (s) |
| --- | --- | --- | --- | ---: | --- | --- | --- | ---: |
| sql_injection_query | llm-explanation | engine-baseline | 0/3 | 0 | false | true | 2→2 | 211.45 |
| xss_reflected | llm | llm-majority | 3/3 | 3 | true | false | 3→3（变更 `block_q`、`block_uri`） | 235.14 |
| rce_command | llm | llm-majority | 3/3 | 3 | true | false | 2→2（变更 `block_uri`） | 192.84 |
| ssrf_localhost | llm-explanation | engine-baseline | 0/3 | 0 | false | true | 2→2 | 152.16 |
| path_traversal | llm-explanation | engine-baseline | 0/3 | 0 | false | true | 2→2 | 155.68 |
| draft_demo_sql_injection | llm | llm-majority | 3/3 | 3 | true | false | 2→1（变更 `isolate`/`param-check`/`sink-isolate`） | 92.97 |

汇总：6 次调用、18 个 LLM 轮，总耗时 1,040.24 s，平均 **57.79 s/轮**；有效提案轮 **9/18（50%）**；`mode` 分布 `llm` 3、`llm-explanation` 3、`engine-fallback` 0；逐轮问题仅 `invalid-policy` 9（`sql_injection_query`、`ssrf_localhost`、`path_traversal` 各 3 轮提案未通过校验）；3 个有效用例均 3/3 一致（`agreement=3`、`stable=true`、`llm-majority`）。

- 覆盖率：**3/6（50%）** 用例产出通过校验的智能体提案，较 3B 的 1/6（16.7%）与 0.5B 的 0/6 提升；仍有一半用例仅解释、策略沿用规则引擎基线。
- `sql_injection_query` 在 3B 上是通过校验的，换 7B 后 3 轮提案均 `invalid-policy`（解释仍生成）——模型增大不代表所有用例提案更稳定/更合规。`xss_reflected`、`rce_command`、草稿用例在 3B 上无有效提案，7B 上均 3/3 通过校验。

### 7.2 跨调用稳定性（草稿用例 rounds=3 / 5 追加）

| 调用 | rounds | valid_rounds | agreement | stable | mode / policy_source | 规则指纹前 16 位 | 与基线相同 | 耗时 (s) |
| --- | ---: | ---: | ---: | --- | --- | --- | --- | ---: |
| matrix run | 3 | 3 | 3 | true | llm / llm-majority | `1bacb243a09ae34d` | false（2→1 规则） | 92.97 |
| deep run | 3 | 3 | 3 | true | llm / llm-majority | `795667c45641817f` | false（2→1 规则） | 96.72 |
| deep run | 5 | 5 | 5 | true | llm / llm-majority | `9d11ecda82d92422` | true（等于基线） | 218.04 |

- 每次调用内部 3/3、5/5 全一致，但 **3 次独立调用的规则指纹各不相同**（其中 rounds=5 的多数结果落到基线策略），解释文本也有细微差异；说明 `temperature=0` 下 7B 仍有跨调用波动，“单次调用内多轮全一致”不等于“跨调用稳定”，需要在演示/上线时考虑跨调用重复与校验门兜底。
- 结论：7B 将覆盖率从 1/6 提升到 3/6，且有效用例单次调用内多轮 100% 一致；但跨调用仍会变化，规则引擎基线兜底与校验门必须保留。单机 4bit 量化与 6 条样例的边界不变，不构成生产质量承诺。

## 8. 复现

```sh
cd policyguard-agent
# 先启动本地 OpenAI 兼容端点（示例：mlx_lm.server --model <本地模型路径> --host 127.0.0.1 --port 11435 --max-tokens 1024 --temp 0）
PG_AGENT_LLM_BASE_URL=http://127.0.0.1:11435/v1 \
PG_AGENT_LLM_MODEL=mlx-community/Qwen2.5-3B-Instruct-4bit \
.venv/bin/python scripts/verify_analysis_stability.py \
  --rounds 3 --include-draft \
  --out /tmp/stability.json --summary-md /tmp/stability.md
```

原始逐例结果与汇总见 `docs/agent_local_llm_stability_2026-12-21.json`。
