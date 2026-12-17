# Agent 完整端到端流程验证（2026-12-15）

日期：2026-12-15（运行时间 2026-12-14T17:11–17:12Z）  
入口：`https://127.0.0.1:8443`（Windows TLS 网关 + Bearer Token，自签证书临时校验关闭）  
服务：PolicyGuard `127.0.0.1:27080` / Gateway `127.0.0.1:8443` 均在监听；`PolicyGuardAgent` 任务计划 `Ready`、`LastTaskResult=0`

## 1. 健康检查

- 网关：`pg-agent health --base-url https://127.0.0.1:8443 --no-verify-tls --token <from deploy/windows/.env>` → `alive=true, probeStatus=404`，exit 0。
- 本地直连：`http://127.0.0.1:27080` → `alive=true, probeStatus=404`，exit 0。
- 注意：`.env` 首行带 UTF-8 BOM，读取 token 时需去掉 BOM/CR；本次未打印或记录 token。

## 2. 新项目完整批量流程（上传→建单→轮询→取包→报告→包检查）

命令参数：

- `--project-id e2e-full-20261215`
- `--source examples/demo_project/source.zip`（SHA-256 `deea7d44...62991c`）
- `--defects examples/demo_project/defects_real.json`（SQLi + XSS 2 条）
- `--workers 2 --approval strict --task-timeout 120 --out runs/e2e_full_20261215`

结果（exit 0）：

| 缺陷 | 状态 | taskId | 说明 |
| --- | --- | --- | --- |
| DEMO-SQL-001 | TEMPLATE | `Tf4690914d280454a8d6ff6cbcc60f9ae` | 缺少 `targetBaseUrl`，生成待绑定模板；integrity/conflict 校验通过 |
| DEMO-XSS-002 | TEMPLATE | `T6198c60d5fed43ca89fbcf6d276e1721` | 缺少 `targetBaseUrl`；integrity/conflict 校验通过 |

- 计数：`TEMPLATE=2, total=2, reused=0`；上传成功、2 条任务创建/轮询/取包/报告全部完成。
- 运行目录：`runs/e2e_full_20261215/e2e-full-20261215_20261214T171159Z/`
- 产物：`ledger.sqlite`、`run_summary.json/md`、2 个任务 ZIP、`packages/DEMO-SQL-001`、`packages/DEMO-XSS-002`。
- `pg-agent inspect packages/DEMO-SQL-001`：文件数 10、60167 字节、产品 `apisix/modsecurity/openrasp`、待绑定模板 4 个；报告显示 `unbound.invalid`、`GET /search`、integrity/conflict 均通过。
- 说明：demo 项目未绑定 `targetBaseUrl`，`TEMPLATE` 是预期结果，agent 不猜测地址。

## 3. 审批门流程（真实 targetBaseUrl 测试域名）

命令参数：

- `--project-id pg-03-132`
- `--source batch628/sources/03-132.zip`（SHA-256 `0d40b9dc...0afcd`）
- `--defects batch628/defects/03-132.json`（CWE-94，K8sNamespaceController.java:123）
- `--workers 1 --approval strict --task-timeout 180 --out runs/e2e_full_20261215_approval`

结果（exit 0）：

- 上传成功；任务 `T996b654467604126a1f115764923107f`，状态 **`AWAITING_APPROVAL`**。
- `generationStatus=CONFIGURATION`、`deployable=true`、`missingFields=[]`、`approvalRequired=true`。
- 产品：modsecurity / apisix / openrasp 全部 `CONFIGURATION`。
- 封装 7 个文件（57806 字节）：`gateway/apisix.json`、`waf/modsecurity.conf`、`rasp/policy-guard-2aeaaa513f84.js`、`配置包清单.json`、`防护策略.json`、`防护报告.md`、`临时防护配置使用说明.txt`。
- 报告确认目标：`demo.internal`，接口 `POST /k8s-namespace`，有效期 72 小时；integrity/conflict 均通过。
- 运行目录：`runs/e2e_full_20261215_approval/pg-03-132_20261214T171209Z/`
- strict 模式下包停在待审批，未执行任何自动下发/改动服务端。

## 4. MCP stdio 验证

- `initialize` → `policyguard-agent 0.1.0`。
- `tools/list` → 8 个工具：`pg_health, pg_upload_project, pg_create_task, pg_task_status, pg_download_package, pg_cancel_task, pg_inspect_package, pg_plan_binding`。
- `tools/call pg_health`（指向 `http://127.0.0.1:27080`）→ `{"ok": true, ..., "alive": true, "probeStatus": 404}`。

## 5. 结论

- Agent 端到端可执行：TLS 网关鉴权、源码上传、建单、并发轮询、取包、报告、包检查、strict 审批门、MCP 协议与探活均在本机真实链路通过。
- 边界：未执行审批后的实际部署/下发与业务回归；`TEMPLATE` 与 `AWAITING_APPROVAL` 均为预期状态；未修改 PolicyGuard 服务端源码；运行产物保留在 `runs/`，不作为生产资产结论。
