# Agent 并发压测记录

日期：2026-12-13  
入口：`https://127.0.0.1:8443`（TLS + Bearer）  
源码：`examples/demo_project/source.zip`  
缺陷：48 条合成缺陷（SQLi/XSS 交替，同一 `app.py`）  
PolicyGuard：`POLICY_GUARD_TASK_WORKERS=4`

## 方法

固定 48 条缺陷，分别用 Agent 并发 4 / 8 / 16 各跑一轮；每轮使用独立 project_id、独立运行目录和账本。统计总耗时、吞吐、状态计数、异常数、包完整数。

## 结果

| 批次 | 缺陷数 | Agent 并发 | 耗时(s) | 吞吐(任务/s) | 状态计数 | 异常 | 包完整 |
| --- | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| 1 | 48 | 4 | 8.812 | 5.447 | TEMPLATE=48 | 0 | 48/48 |
| 2 | 48 | 8 | 7.047 | 6.811 | TEMPLATE=48 | 0 | 48/48 |
| 3 | 48 | 16 | 6.890 | 6.967 | TEMPLATE=48 | 0 | 48/48 |

补充阶梯测试：

- 8 条 / 4 并发：1.97s，4.06 任务/s
- 24 条 / 8 并发：3.67s，6.54 任务/s
- 48 条 / 16 并发：9.49s，5.06 任务/s

## 分析

- 4 → 8 并发吞吐提升约 25%，8 → 16 仅提升约 2%；服务端 4 个 worker 和单机生成/轮询是主要瓶颈。
- 144 条任务全部成功进入 `TEMPLATE`，无 FAILED/TIMEOUT/ERROR/CANCELED；每个交付包都存在，包完整 144/144。
- Agent 的并发主要减少“等待与轮询”时间，不能突破 PolicyGuard 服务端 worker 上限。
- 本次没有出现重复任务或账本冲突。

## 建议

- 当前单机配置建议 Agent `--workers 4-8`；16 并发收益很小，反而增加内存和日志压力。
- 需要更高吞吐时优先调大 PolicyGuard `POLICY_GUARD_TASK_WORKERS`（在服务端资源允许范围内），再匹配 Agent 并发。
- 生产前补：route-bound 审批包并发、长时间 soak、内存/CPU/句柄、网络抖动和失败注入。

## 边界

- 本地测试域名和示例源码，48 条合成缺陷，不代表生产容量。
- 未测试真实 targetBaseUrl 的审批/交付链路并发；审批门已单独做单任务验证。
- 未测高可用、跨机网关、长时间运行和真实业务回归。

## 复现

```powershell
python scripts/loadtest_agent.py `
  --sizes 48,48,48 --concurrency 4,8,16 `
  --env-file deploy/windows/.env --no-verify-tls `
  --json runs/loadtest_fixed48_20261213.json `
  --report docs/agent_loadtest_2026-12-13.md
```
