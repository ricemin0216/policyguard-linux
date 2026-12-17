# PolicyGuard Agent 验收记录

日期：2026-12-13  
版本：`policyguard-agent 0.1.0`  
验收口径：个人开发、本机运行、测试域名；不包含生产部署和真实攻击验证。

## 1. 验收结论

**通过（个人使用范围）**。Agent 已覆盖上传、建单、轮询、取包、包检查、MCP 工具、审批门和批量编排；未发现阻断性问题。

## 2. 自动化测试

- 本地：`pytest -q tests` → **77 passed**（2026-12-14 新增 soak 故障注入回归后为 **80 passed**）
- 覆盖：客户端/重试、配置、模型、编排、审批门、MCP、网关、包安全、CLI、SBOM/生产门禁、消费方模板、协调材料、Windows 脚本
- CI：unit-tests / production-gate / collect-and-gate 三个 job；最新运行以 GitHub Actions 页面为准
- Windows 专用测试在 Linux CI 自动跳过

## 3. 本机真实链路

| 项 | 结果 |
| --- | --- |
| PolicyGuard | pid=9316，27080 |
| Gateway | pid=24824，8443，TLS + Bearer |
| 探针 | no_token=401，with_token=404 |
| MCP | initialize 0.1.0；tools/list 8 个；pg_health alive=True |
| 批量 TEMPLATE | 2 条任务，TEMPLATE=2，exit 0 |
| 审批门 | pg-03-132，target=demo.internal，POST /k8s-namespace，AWAITING_APPROVAL |
| 交付包 | 7 个文件：gateway/waf/rasp/清单/策略/报告/说明 |

E2E 记录：

- `docs/agent_e2e_local_2026-12-13.md`
- `docs/agent_approval_e2e_2026-12-13.md`

## 4. 功能验收

| 能力 | 结论 |
| --- | --- |
| 五接口客户端 | 通过 |
| 并发 fan-out / 轮询 | 通过 |
| SQLite 幂等复用 | 通过（复用测试） |
| 失败分类/重试 | 通过（flaky/unsupported/timeout） |
| strict 审批门 | 通过（AWAITING_APPROVAL，不自动下发） |
| report 模式 | 通过（保持 SUCCESS） |
| MCP stdio | 通过（8 工具） |
| TLS/Token/IP/审计 | 通过（网关测试 + 本机 401/404） |
| 包安全检查 | 通过（防 zip-slip） |
| CLI health/run/inspect | 通过 |
| CI/生产 SBOM 门禁 | 通过（示例/空提交/坏提交测试） |

## 5. 边界

- `demo.internal` 是测试域名，不是生产目标；真实域名需授权后切换。
- TEMPLATE 表示缺少 targetBaseUrl/targetPath，不代表防护策略失败。
- 审批后的实际部署、业务回归、拦截效果未在本次验收范围。
- 未做公网、多机或超过 48 条的并发压测。

## 7. 验收补记（2026-12-14）

- 并发压测：48 条固定缺陷，Agent 并发 4/8/16 → 5.45/6.81/6.97 任务/s，0 失败、48/48 包；`docs/agent_loadtest_2026-12-13.md`。
- 10 分钟 soak：78 轮 / 936 任务，0 异常、936/936 包完整；`docs/agent_soak_2026-12-13.md`。
- 30 分钟失败注入 soak：339 轮 / 4101 任务，0 非预期异常；注入 503×251、reset×83 全部被重试吸收；33/33 UNSUPPORTED 按预期永久失败；4068/4068 包完整；`docs/agent_soak_2026-12-14.md`。
- 测试：新增 `tests/test_soak_harness.py`，全量 80 项通过。
- Windows 任务计划：2026-12-14 通过 UAC 提权注册 `PolicyGuardAgent`（Lenovo / Interactive / Limited，登录延迟 30s）；停止服务后冷启动 RunNow：State Ready、Last result=0，pid 25688/33908 valid=True，探针 401/404。
- Agent 不修改 PolicyGuard 服务端源码，不自动下发配置。

## 6. 后续建议

1. 对真实业务镜像/主机跑 90 组生产 SBOM。
2. 按需接入真实 targetBaseUrl 并做业务回归。
3. Windows 任务计划已注册（PolicyGuardAgent，2026-12-14）；下次登录后复核自启与探活。
4. 继续保持 CI 三个 job 全绿，新增功能同步补测试。

## 8. 验收补记（2026-12-15 完整 E2E）

- 入口：`https://127.0.0.1:8443` TLS 网关（token 从 `deploy/windows/.env` 读取并去 BOM/CR，不打印）；服务探活 `alive=true, probeStatus=404`。
- 新项目 `e2e-full-20261215`：上传 `examples/demo_project/source.zip` + 2 条缺陷，`--workers 2 --approval strict` → `TEMPLATE=2, total=2, reused=0`，exit 0；2 条任务均完成取包、报告和 inspect。
- 审批门 `pg-03-132`：`batch628/03-132`（CWE-94）→ `AWAITING_APPROVAL=1`，task `T996b654467604126a1f115764923107f`，`deployable=true`，目标 `demo.internal`/`POST /k8s-namespace`，封装 7 文件，未自动下发。
- MCP stdio：`initialize` 0.1.0、`tools/list` 8 工具、`pg_health` alive=true/probeStatus=404。
- 完整记录：[agent_full_e2e_2026-12-15.md](agent_full_e2e_2026-12-15.md)。
- MCP `pg_advise` 真实 LLM 验证（2026-12-15）：本地 Ollama `v0.40.22` + `qwen2.5:0.5b`（CPU 模式，无 API key）→ MCP `pg_advise` 返回 `ok=true`、`advisoryOnly=true`，耗时约 4s；记录见 [agent_pg_advise_ollama_2026-12-15.md](agent_pg_advise_ollama_2026-12-15.md)。
