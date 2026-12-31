# Docker 靶场矩阵实验（第 5 条要求）

用真实 Docker 容器验证 PolicyGuard 生成的临时防护策略：一个零依赖漏洞应用镜像（SQL 注入 /
路径遍历 / 命令注入三条路由）+ `owasp/modsecurity-crs` 镜像，逐种策略规则组合把生成的
ModSecurity SecRule 交给 ModSecurity 实际加载，并发送攻击/正常探针判定是否按预期拦截。

## 目录

| 路径 | 说明 |
| --- | --- |
| `apps/app.py`、`apps/Dockerfile` | 漏洞应用（python:3.12-slim，无第三方依赖，仅本地靶场） |
| `run_matrix.py` | ModSecurity 矩阵：生成策略 → 启停 ModSecurity 容器 → 探针 → 写结果 |
| `run_products.py`、`rasp_harness.js` | APISIX standalone 容器矩阵 + OpenRASP 插件 Node vm 模拟验证 |
| `results/matrix_<时间>.{json,md}` | ModSecurity 矩阵结构化结果与可读矩阵表 |
| `results/products_<时间>.{json,md}` | APISIX 容器与 OpenRASP 插件模拟结果 |

## 运行

前提：Docker Desktop 已启动；本机已有 `python:3.12-slim` 与 `owasp/modsecurity-crs`
（nginx 版）镜像。默认源镜像 id 为 `0141ad826b50`，可用 `PG_MODSEC_IMAGE` 指定，
脚本会 `docker tag` 为 `pg-modsecurity-crs:lab`。

```bash
cd policyguard-agent
PYTHONIOENCODING=utf-8 .venv/Scripts/python.exe labs/docker_matrix/run_matrix.py
```

脚本结束时自动清理容器与网络；退出码 0 表示全部组合符合预期。

## 矩阵设计

- **输入（3 个）**：`sql_injection`（`/search?q=`）、`path_traversal`（`/file?name=`）、
  `command_injection`（rce，`/ping?host=`）。每个输入构造 `VulnRecord`（含 PoC 载荷），
  复用与服务端相同的确定性流程：`generate_policy` → 按路由/方法加作用域
  （`target_path_pattern`/`target_method`）→ `separate_covered_alternatives` 拆出备选规则。
- **配置组合**：
  - `control(无策略)`：空规则，确认漏洞可利用（响应命中利用标记）；
  - `active(实际下发)`：拆分后活跃规则（WAF 可渲染部分即 `block_uri` 路由隔离）；
  - `备选子集:*`：活跃规则与被 `block_uri` 覆盖的备选规则（`param_validate`/`header_validate`）
    的全部非空子集；
  - `host_mismatch(...)@other-host.invalid`：完整 WAF 规则但目标主机不匹配，验证绑定作用域。
- **ModSecurity 加载方式**：替换镜像模板 `setup.conf.template` 仅包含
  `modsecurity.conf` 与生成的 `modsecurity-override.conf`，不加载 OWASP CRS 规则，
  避免 CRS 规则干扰对生成规则自身的判定。
- **探针**：`attack`（攻击载荷、无 Referer）、`benign_route_referer`（同路由正常参数、带
  Referer）、`benign_route_no_referer`（同路由正常参数、无 Referer）、`benign_other`
  （`/health`）。预期由规则类型集合推导：`block_uri` 拦截整条路由；`param_validate` 只拦
  命中载荷的请求；`header_validate`（缺失 Referer）拦无 Referer 请求。

最近一次结果见 `results/matrix_20261231-135354.md`（19/19 组合通过）；实验说明与结论见
`../../docs/docker_matrix_2026-12-31.md`。

## APISIX / OpenRASP 验证（run_products.py）

前提：Docker Desktop 已启动、本机有 `node`（v18+）与 APISIX 镜像
（默认 `docker.m.daocloud.io/apache/apisix:3.9.1-debian`，可用 `PG_APISIX_IMAGE` 指定；
`docker pull docker.m.daocloud.io/apache/apisix:3.9.1-debian`）。

```bash
cd policyguard-agent
PYTHONIOENCODING=utf-8 .venv/Scripts/python.exe labs/docker_matrix/run_products.py
```

- **APISIX**：以 `APISIX_STAND_ALONE=true` + 挂载 `config.yaml`（data_plane/yaml）与生成的
  `apisix.yaml`（生成的 route/plugins + 上游 `matrix-app:8000` + 低优先级兜底 `/*` 路由）启动
  容器；对 3 个输入 × {control、active、host_mismatch} 验证 `uri-blocker` 路由隔离行为。
- **OpenRASP**：`rasp_harness.js` 在 Node `vm` 中提供桩 `RASP`（记录 `register` 的检查点处理器），
  加载生成的 `plugin_source`，模拟 attack/benign/wrong_host/wrong_path/expired 五类用例。
- 最近结果：`results/products_20261231-152728.md`（APISIX 9/9、OpenRASP 15/15），说明见
  `../../docs/products_validation_2026-12-31.md`。
