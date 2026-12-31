# v2 批次并发压测/soak 结果

- 时间（UTC）：2026-12-31T09:25:32.892766+00:00 ~ 2026-12-31T09:25:33.628793+00:00
- 服务：`http://127.0.0.1:27080`；项目：`v2-cancel-12`；每轮漏洞数：0；轮次：0
- 汇总：0/0 条成功，全部轮次通过：True，总耗时 0s

| 轮次 | 条目 | 状态 | 耗时(s) | 进度(成功/失败/跳过/取消) | 幂等重放 | 交付包字节 | 清单校验 |
| ---: | ---: | --- | ---: | --- | --- | ---: | --- |

## 并发取消检查

- 批次 `B4a7e76dc734143c19fa5bf7c76005606`，12 条缺陷；创建后立即取消：HTTP 200
- 终态：CANCELED，cancellationRequested=True，progress={'total': 12, 'processed': 12, 'succeeded': 0, 'failed': 0, 'skipped': 0, 'canceled': 12}，结果分布={'SUCCESS': 0, 'FAILED': 0, 'SKIPPED': 0, 'CANCELED': 12}
- 取消后取包：HTTP 409（PACKAGE_NOT_AVAILABLE），耗时 0.25s，通过：True
