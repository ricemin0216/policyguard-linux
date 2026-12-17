# Agent 扩大样本集测试记录（2026-12-15）

日期：2026-12-15（运行时间 2026-12-14T18:57Z）  
入口：`http://127.0.0.1:27080`（PolicyGuard 本地服务）  
样本：`batch628` 中 50 个此前纳入根因分析的样本（8 个测试路由绑定样本 + 42 个未绑定样本）  
方式：Agent `Orchestrator` 直接编排，4 个样本并发执行（每个样本 `workers=1`、strict、task_timeout=90、retries=1），独立 `project_id` 与运行目录

## 选择与结果总览

- 8 个已绑定测试域名 `demo.internal` 的样本：`03-132`、`11-084`、`03-113`、`10-136`、`11-146`、`12-058`、`12-090`、`11-098`。
- 其余 42 个按文件名排序选取：`03-002, 03-003, 03-004, 03-005, 03-006, 03-007, 03-012, 03-013, 03-017, 03-018, 03-019, 03-020, 03-021, 03-022, 03-023, 03-025, 03-026, 03-028, 03-029, 03-030, 03-033, 03-034, 03-035, 03-040, 03-041, 03-042, 03-043, 03-044, 03-046, 03-049, 03-050, 03-051, 03-052, 03-055, 03-059, 03-060, 03-063, 03-067, 03-068, 03-069, 03-070, 03-071`。
- 总耗时：**13.94s**（4 并发样本）；结果：`AWAITING_APPROVAL=8`、`TEMPLATE=42`、`BAD=0`、交付包 **50/50**。
- 42 个未绑定样本缺少 `targetBaseUrl`，返回 `TEMPLATE` 符合预期；8 个已绑定样本全部通过完整生成并停在人工审批。

## 8 个绑定样本结果

| 样本 | 项目 ID | 状态 | taskId | modsecurity / apisix / openrasp | 包 |
| --- | --- | --- | --- | --- | ---: |
| 03-132 | pg-03-132 | AWAITING_APPROVAL | T2eb90976a7bc4ac0a95ebe8677ae96cf | CONFIGURATION / CONFIGURATION / CONFIGURATION | 1 |
| 11-084 | pg-11-084 | AWAITING_APPROVAL | T791ccd1f4cc64d7dbb3ba35332e932f3 | CONFIGURATION / CONFIGURATION / UNSUPPORTED | 1 |
| 03-113 | pg-03-113 | AWAITING_APPROVAL | T5516a193870848198ae434b5236645db | CONFIGURATION / CONFIGURATION / CONFIGURATION | 1 |
| 10-136 | pg-10-136 | AWAITING_APPROVAL | Td4d8bf7d513145169b5d0d9df6c4e536 | CONFIGURATION / CONFIGURATION / UNSUPPORTED | 1 |
| 11-146 | pg-11-146 | AWAITING_APPROVAL | Tee697cc8865f423893c278bce47a1cb1 | CONFIGURATION / CONFIGURATION / UNSUPPORTED | 1 |
| 12-058 | pg-12-058 | AWAITING_APPROVAL | Tfc9c9220f3fb4b109fad78af6feabb4c | CONFIGURATION / CONFIGURATION / CONFIGURATION | 1 |
| 12-090 | pg-12-090 | AWAITING_APPROVAL | T5f304118a7a4425da97b6510cc271d9f | CONFIGURATION / CONFIGURATION / CONFIGURATION | 1 |
| 11-098 | pg-11-098 | AWAITING_APPROVAL | Tdd394123d6054d5b863131269cc33c6d | CONFIGURATION / CONFIGURATION / UNSUPPORTED | 1 |

说明：openrasp 在部分样本（11-084、10-136、11-146、11-098）仍为 `UNSUPPORTED`，与单样本测试一致；modsecurity 与 apisix 均生成成功。

## 全量结果与边界

- 逐样本结果与 taskId/包路径：`runs/expanded_sample_test_20261215/results.json`；各样本运行报告在 `runs/expanded_sample_test_20261215/<project>_<timestamp>/run_summary.md`。
- 验证了 Agent 在 50 个不同漏洞样本上的上传、建单、轮询、取包、完整性/冲突校验、strict 审批门和报告流程；0 `FAILED/ERROR/TIMEOUT/CANCELED`，50/50 包存在。
- 样本源码为内部整理的小型源码 ZIP，目标均为测试域名 `demo.internal`；本次未执行审批后的实际加载/业务回归，也未覆盖全部 2250/505 样本。
