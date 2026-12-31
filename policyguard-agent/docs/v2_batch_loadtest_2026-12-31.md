# v2 批次并发压测与 soak 记录（2026-12-31，v0.66.0）

## 环境与口径

- 被测服务：本机 Windows 生产化部署的 PolicyGuard 0.5.7（`http://127.0.0.1:27080`，`/api/v2`）。
- 并发配置（16）：`D:\monitor\policyguard-agent\.pg_win_data\settings\runtime.json` 与
  `%APPDATA%\PolicyGuard\runtime.json` 均为 `{"task_workers": 16, "agent_workers": 16}`；
  `deploy\windows\.env` 为 `POLICY_GUARD_TASK_WORKERS=16`、`POLICY_GUARD_TASK_TIMEOUT_SECONDS=120`
  （server runtime.json 优先级高于 .env，实际生效 16）。
- 压测脚本：`policyguard-agent/scripts/loadtest_v2_batch.py`
  - 每轮合成：源码 ZIP（`app.py`）+ 动态验证证据交接 ZIP（每个 TP 缺陷一个
    `sast-evidence-bundle-v2` 子包，`verdict=TP`，task_id 与缺陷
    `dynamicVerificationTaskId` 一致）+ 漏洞列表（全部 TP、`ruleName=命令执行`）→ 上传项目/证据包 →
    `create-batch`（带 `Idempotency-Key`）→ 立即同键同参重放（期望 200 原 `taskId`）→ 轮询状态并
    采样进度 → 下载交付 ZIP 并校验 `manifest.json`（`cobot-temp-protection-delivery` v1.0、
    `results` 全 SUCCESS、`policies/item-000N.zip` 齐全）。
  - `--rounds N` 做连续 soak；`--cancel-check` 额外执行“创建 12 条 TP 批次后立即取消”的并发取消检查。
- 运行命令：
  ```bash
  python scripts/loadtest_v2_batch.py --base-url http://127.0.0.1:27080 \
    --project v2-load-32 --defects 32 --rounds 1 --out docs/v2_batch_loadtest_2026-12-31.json
  python scripts/loadtest_v2_batch.py --base-url http://127.0.0.1:27080 \
    --project v2-soak-16 --defects 16 --rounds 3 --out docs/v2_batch_soak_2026-12-31.json
  python scripts/loadtest_v2_batch.py --base-url http://127.0.0.1:27080 \
    --project v2-cancel-12 --defects 0 --rounds 0 --cancel-check --cancel-defects 12 \
    --out docs/v2_batch_cancel_2026-12-31.json
  ```

## 结果

### 并发负载（16 worker，单批 32 条 TP）

| 项目 | 值 |
| --- | --- |
| 批次状态 | SUCCESS（32/32，failed/skipped/canceled = 0） |
| 建批→交付包就绪耗时 | 18.89 s |
| 幂等重放（同键同参） | 通过（HTTP 200 原 taskId） |
| 交付包 | 1,477,476 字节；`manifest.json` 与 32 个 `policies/item-000N.zip` 校验通过 |
| 进度采样 | 首条完成 t≈8.3s，随后 processed 1→32 连续推进（8.56s 3、9.33s 10、13.69s 17、15.52s 26、18.62s 32），体现 16 并发多条目并行完成 |

结果文件：`docs/v2_batch_loadtest_2026-12-31.{json,md}`（含逐次进度采样）。
另 4 条预热：SUCCESS，9.08 s（首条延迟约 8 s，含任务准备/策略生成/打包，后续条目并行完成）。

### Soak（16 worker，3 轮 × 16 条 TP，连续提交）

| 轮次 | 条目 | 状态 | 耗时(s) | 成功/失败/跳过/取消 | 幂等重放 | 交付包字节 | 清单校验 |
| ---: | ---: | --- | ---: | --- | --- | ---: | --- |
| 1 | 16 | SUCCESS | 11.67 | 16/0/0/0 | 通过 | 741,211 | 通过 |
| 2 | 16 | SUCCESS | 11.94 | 16/0/0/0 | 通过 | 739,928 | 通过 |
| 3 | 16 | SUCCESS | 15.50 | 16/0/0/0 | 通过 | 739,604 | 通过 |

汇总：48/48 成功，全部轮次通过，总耗时 39.11 s。
结果文件：`docs/v2_batch_soak_2026-12-31.{json,md}`。

### 并发取消检查（12 条 TP 批次，创建后立即取消）

- 取消请求：HTTP 200，批次终态 CANCELED，`cancellationRequested=true`；
- 进度：`total=12, processed=12, succeeded=0, failed=0, skipped=0, canceled=12`，结果分布 CANCELED=12；
- 取消后取包：HTTP 409 `PACKAGE_NOT_AVAILABLE`；总耗时 0.25 s。
- 结果文件：`docs/v2_batch_cancel_2026-12-31.{json,md}`。

## 结论与局限

- 16 并发下 v2 批次全链路（上传 → 证据包 → 建批 → 幂等重放 → 并发执行 → 进度 → 交付包校验）稳定：
  32 条单批 18.89 s、3×16 soak 48/48 成功、即时取消 200/CANCELED/取包 409 符合契约。
- 局限：单客户端顺序轮次，未做多客户端竞争或故障注入（v1 有 `soak_agent.py` 故障代理，本轮 v2 聚焦
  并发与稳定）；未采集服务进程内存曲线；由于本机系统启用智能体核心（LLM）路径，单条延迟包含
  模型/回退耗时（进度采样为首条约 8 s 后批量完成）。
