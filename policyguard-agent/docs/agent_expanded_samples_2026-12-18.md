# Agent 扩样测试记录（2026-12-18）

本轮在内部固化样本基础上扩样，并用 0.5.7 引擎（系统 `policy-guard-0.5.7/app` 与 vendored `policyguard_engine`）复验三条已冻结评估链路中的确认记录、策略检查与代码扫描；样本均为内部合成回归集，不是第三方独立基准，也不证明真实漏洞可利用性。

## 1. 扩样清单

| 样本集 | 扩样前 | 新增 | 扩样后 | 新增内容 |
| --- | ---: | ---: | ---: | --- |
| `samples/scanning_cases` | 278（249 支持面 + 29 历史缺口） | 20 | 298（269 + 29） | `expansion_2026_12_18`：Python/Java/JavaScript/TypeScript/PHP 各 2 正例 + 2 安全对照 |
| `samples/vulns` | 119 | 12 | 131 | `VULN-2026-0120` ~ `VULN-2026-0131`：SQLi/XSS/SSRF/路径遍历/RCE/SSTI/XXE/文件上传/CSRF/反序列化，带必需/禁止策略类型与 Host/路径期望 |
| `samples/policy_cases` | 101 | 12 | 113 | `expansion_case_01` ~ `expansion_case_12`：clean、CONTRADICT、REDUNDANT、TTL_MISSING、SYNTAX_ERROR、MISSING_FIELD、COVERAGE_MISS、existing_rules 冲突 |

扫描新增样本覆盖：POST 表单/请求头/JSON 源，`executeQuery`/`Runtime.exec`/`execute`/`eval`/`axios.post`/`readFileSync`/`curl_init`/`PDO->query`/`urlopen` 等 sink 变体，以及参数化、`int()`、`parseInt`、`Number.isFinite`、`is_numeric` 退出、容器白名单、`escapeHtml` 等安全对照。标签均在观察当前引擎前按声明的规则/sanitizer 面编写。

扩样样本已同步到 Agent 测试数据 `policyguard-agent/tests/engine/data/samples/`（与系统 `samples/` 逐文件一致），并新增 `tests/engine/test_expansion_samples.py`（4 项：manifest 计数与平衡、20 例扫描精确标签、12 条记录生成/校验、12 个策略案例精确问题与冲突）。

## 2. 评估结果（0.5.7 引擎）

命令（在 `policy-guard-0.5.7/` 下，使用 Python 3.12 + semgrep-core 1.182.1）：

```sh
python eval/run_eval.py --output reports/evaluation-0.5.7-expansion-2026-12-18.json
POLICY_GUARD_SEMGREP_CORE=<semgrep-core> python eval/run_scan_eval.py \
  --output reports/scanning-acceptance-0.5.7-expansion-2026-12-18.json
```

| 检查 | 结果 |
| --- | --- |
| 扫描样本完成率 | **298/298**，0 引擎错误 |
| 支持面 269 例 | **166 TP、0 FP、0 FN、131 TN**；精确率/召回率/精确案例一致率 100% |
| 全部 298 例（含 29 历史缺口） | **182 TP、0 FP、0 FN、144 TN**；精确率/召回率/精确案例一致率 100% |
| 新增 `expansion_2026_12_18` 20 例 | **20/20 精确一致**（10 正例、10 安全对照） |
| 50 份代码说明辅助指标 | 识别 25、佐证 25、新增候选 0、源码发现全部保留（单独统计） |
| 确认记录生成率 | **131/131 = 100%** |
| 策略案例精确校验 | **113/113 = 100%**；策略类型覆盖 8/8 |

报告：`policy-guard-0.5.7/reports/scanning-acceptance-0.5.7-expansion-2026-12-18.json`、`policy-guard-0.5.7/reports/evaluation-0.5.7-expansion-2026-12-18.json`。

说明：当前 0.5.7 引擎对旧 278 例也达到 278/278 精确一致（`python_gap_crossfile_sql` 报告入口 `app.py:5`，`related_locations` 指向 `helper.py:2`；`java_gap_reflected_xss` 可检出）；0.3.0 历史报告中的 170 TP、1 FP、2 FN 原样保留，历史标签未修改。29 个历史缺口标签仍保留在 `all_cases` 分母中。

## 3. 测试与类型检查

| 检查 | 结果 |
| --- | --- |
| 系统 0.5.7 完整 pytest | **205 passed, 2 warnings** |
| Agent 完整 pytest（含 107 项迁移引擎测试、4 项扩样回归） | **304 passed, 3 skipped** |
| Agent mypy strict | **Success: no issues found in 28 source files** |
| Agent `tests/engine/test_expansion_samples.py` | **4 passed**（无 semgrep-core 时扫描用例自动 skip） |

## 4. 边界

- 旧 `eval/run_workflow_eval.py`（0.3.0 15 场景）依赖旧上传契约（无代码说明文件、无自动生成修订、英文包文件名），与 0.5.7 `/api/v1/code/scan` 契约不一致，本次未修改该脚本也未将其计入通过项；0.5.7 的 `/api/v1/code/*` 工作流由 Agent 侧 `tests/test_local_code_workflow.py` 与本地 API 覆盖。
- 新增样本为内部合成回归用例，只覆盖已写明的规则/sanitizer/校验语义，不代表 15 类完备检测、真实产品加载拦截或生产准确率。
