# 验收记录

日期：2026-12-07  
环境：Windows x64，Python 3.12.4，httpx 0.28.1，pytest 8.3.5  
被测系统：PolicyGuard 0.5.7（`D:\monitor\monitor`，未做任何代码或配置修改）

## 1. 单元与集成测试

```bash
cd D:\monitor\policyguard-agent
python -m pytest -q
```

结果：

```
29 passed in 18.78s
```

覆盖点：

- 缺陷路径归一化（反斜杠、`./`、绝对路径、`..`、NUL）、字段别名、行号校验、JSON/JSONL/目录加载、重复 ID；
- 五接口客户端：探活、上传、建单、轮询、取包、未成功取包 409、未知项目 404；
- 编排：SUCCESS / AWAITING_APPROVAL / TEMPLATE / FAILED / TIMEOUT 状态、包落盘、报告生成；
- 幂等复用：同一运行目录第二次执行复用 4 条成功结果；
- 可恢复失败重试：`EXECUTION_TIMEOUT` 第一次失败、第二次成功，attempts=2；
- 审批模式：`strict` 产生 `AWAITING_APPROVAL`，`report` 保持 `SUCCESS`；
- MCP：initialize、tools/list、未知工具 isError、上传→建单→轮询→取包全流程；
- 包安全：Zip Slip 拒绝、清单/报告/模板识别；
- 绑定片段：合法目标地址写入本地 `bindings_fragment.json`，非法地址拒绝，且不触碰服务端。

## 2. 离线自检（stub）

```bash
pg-agent demo --out _demo_check
```

stub 按 2.1.2 契约实现五接口与包结构，故意注入四类情况：

| 缺陷 | 设计 | Agent 结果 |
| --- | --- | --- |
| D-OK-001 | SQL 注入，可部署 | AWAITING_APPROVAL |
| D-OK-002 | XSS，可部署 | AWAITING_APPROVAL |
| D-TEMPLATE-003 | 缺目标绑定 | TEMPLATE（targetBaseUrl, targetPath） |
| D-UNSUPPORTED-004 | CWE-9999 | FAILED / permanent |
| D-FLAKY-005 | 首次 `EXECUTION_TIMEOUT` | 第 1 次失败、重试后 AWAITING_APPROVAL，attempts=2 |

汇总：`AWAITING_APPROVAL=3, TEMPLATE=1, FAILED=1, total=5, reused=0`。  
产物：`_demo_check/run/packages/*`、`run_summary.md`、`run_summary.json`、`ledger.sqlite`。

## 3. 真实 PolicyGuard 端到端

启动方式（只读使用现有系统，数据目录指向临时目录；复验分别使用 28123 / 28124 端口）：

```bash
cd D:\monitor\monitor
POLICY_GUARD_DATA_DIR=D:\monitor\policyguard-agent\_real_e2e\pgdata \
POLICY_GUARD_TASK_WORKERS=2 \
.venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 28123
```

测试源码 `app.py`：Flask 路由 `/search`（SQL 注入，第 11 行）与 `/hello`（反射 XSS，第 17 行）。

### 3.1 已绑定项目

`bindings.json` 提供 `https://demo.internal` 与两条路由。执行：

```bash
pg-agent run --base-url http://127.0.0.1:28123 \
  --project-id pg-agent-e2e-bound \
  --source _real_e2e/assets/source.zip \
  --defects _real_e2e/assets/defects_bound.json \
  --out _real_e2e/runs --workers 2
```

结果：`AWAITING_APPROVAL=2, total=2`。  
解压包实际内容（以 E2E-SQL 为例）：

```
waf/modsecurity.conf
gateway/apisix.json
rasp/policy-guard-*.js
配置包清单.json
防护策略.json
临时防护配置使用说明.txt
防护报告.md
```

报告包含目标 `demo.internal`、接口 `GET /search`、有效期 72 小时、完整性/冲突校验结果。

### 3.2 未绑定项目

同一源码，项目 ID 无 `bindings.json` 配置：

结果：`TEMPLATE=1`，`missingFields=[targetBaseUrl, targetPath]`，包内出现 `templates/*.template.txt`。Agent 未猜测目标地址。

### 3.3 不支持的缺陷类型

缺陷 `cweId=CWE-9999`：

结果：`FAILED=1`，message 以 `UNSUPPORTED_DEFECT_TYPE` 开头，Agent 归类为 `permanent`，未重试。

### 3.4 幂等复用（resume）

对 3.1 的运行目录执行：

```bash
pg-agent resume --run-dir _real_e2e/runs/pg-agent-e2e-bound_... \
  --base-url http://127.0.0.1:28124 --project-id pg-agent-e2e-bound \
  --source _real_e2e/assets/source.zip --defects _real_e2e/assets/defects_bound.json
```

结果：`AWAITING_APPROVAL=2, reused=2`，两条均标注「复用」，且未重新上传源码（全部命中账本时跳过上传与探活）。
即使服务端暂时不可用，已完成结果仍可从账本与本地包恢复。

## 4. MCP stdio 实测

```bash
printf '%s\n%s\n%s\n' \
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
 '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"pg_health","arguments":{}}}' \
 | PG_AGENT_BASE_URL=http://127.0.0.1:28123 pg-agent mcp
```

返回三条合法 JSON-RPC 响应：协议版本 `2024-11-05`、8 个工具清单、`pg_health` 成功。stdio 上无额外日志（日志走 stderr）。

## 5. 对现有系统的影响

- 未修改 `D:\monitor\monitor` 下任何文件；仅以只读方式启动服务，数据写入单独的临时目录。
- Agent 仅调用公开的五个对接接口，不依赖内部模块，不读取服务端数据目录（`pg_plan_binding` 只生成本地片段）。
- 全程未执行任何配置下发或设备连接动作。
