# Agent 本机端到端流程验证

日期：2026-12-13  
入口：`https://127.0.0.1:8443`（TLS 网关，Bearer Token）  
服务：PolicyGuard pid=9316、Gateway pid=24824

## 1. 健康与 MCP

- `pg-agent health`：`{"alive": true, "baseUrl": "https://127.0.0.1:8443", "probeStatus": 404}`
- MCP stdio：
  - `initialize` 返回 `policyguard-agent 0.1.0`
  - `tools/list` 返回 8 个工具
  - `tools/call pg_health` 返回 `alive=True, probeStatus=404`
- 未打印/记录 token。

## 2. CLI 批量 E2E

命令参数（token 通过环境变量传入）：

- project-id：`local-e2e-20261213b`
- source：`examples/demo_project/source.zip`
- defects：`examples/demo_project/defects_real.json`（SQLi/XSS 2 条）
- workers：2；approval：strict；task-timeout：120s

结果：

- 上传源码成功；
- 2 条任务创建、轮询、取包完成；
- 计数：`TEMPLATE=2, total=2, reused=0`；
- exit code 0。

Task IDs：

| 缺陷 | 状态 | taskId | 产品 |
| --- | --- | --- | --- |
| DEMO-SQL-001 | TEMPLATE | T7c38f14a72a648f8bf5ff410dffa93bd | modsecurity/apisix/openrasp TEMPLATE |
| DEMO-XSS-002 | TEMPLATE | Tcd0a6018b5754b1aa6c4ad4136a6247c | modsecurity/apisix TEMPLATE；openrasp UNSUPPORTED |

## 3. 交付物

运行目录：

`runs/e2e_local_20261213b/local-e2e-20261213b_20261213T153756Z/`

- `run_summary.json`
- `run_summary.md`
- `packages/DEMO-SQL-001/`（14 个文件）
- `packages/DEMO-XSS-002/`（14 个文件）

`inspect_package` 可正常读取包清单、模板、报告。

## 4. 结论与边界

- 上传、建单、轮询、取包、报告、包检查、MCP 健康工具均在本机真实链路跑通。
- 本次 demo 未提供 `targetBaseUrl`，因此结果为 `TEMPLATE`，未进入 `AWAITING_APPROVAL`；审批门路径已在 8 条测试路由中单独验证（8/8 AWAITING_APPROVAL）。
- 没有修改 PolicyGuard 服务端源码，没有自动下发配置。
- 运行产物在 `runs/`，不进入生产资产结论。
