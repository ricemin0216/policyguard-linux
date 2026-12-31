# Docker 靶场矩阵实验（2026-12-31，第 5 条要求）

## 结论摘要

- 针对 3 个测试输入（SQL 注入、路径遍历、命令注入），构建 Docker 靶场（漏洞应用容器 +
  `owasp/modsecurity-crs` 容器），对 PolicyGuard 生成的 ModSecurity SecRule 做
  **19 种配置组合** 实测：**19/19 符合预期**。
- 实际下发配置 `active`（`block_uri` 路由隔离）在 ModSecurity 中真实拦截攻击（403，响应
  不再命中利用标记），同路由正常请求也 403（路由级隔离的已知语义），`/health` 不受影响。
- 备选 `param_validate` 只拦截命中攻击特征的请求（攻击 403、正常同路由 200 放行）；
  `header_validate`（缺失 Referer）会连带拦截无 Referer 的正常客户端（自动化/API 客户端
  常见），验证了其作为备选而非默认下发的定位。
- `host_mismatch`（规则目标主机为 `other-host.invalid`）下所有探针放行、攻击仍可利用，
  证明主机绑定在真实 ModSecurity 中生效；`control` 组证明三个漏洞应用确实存在可被利用行为
  （SQL 注入返回全量行、路径遍历读到 `LAB-SECRET-CANARY`、命令注入执行 `id`）。
- 实验过程中发现并修复一个真实渲染缺陷：SQL 注入 `param_validate` 正则中的 `\"` 经
  `modsecurity._quoted()` 转义后成为 `\\"`，ModSecurity 将其解析为“转义反斜杠 + 字符串提前
  结束”，导致整份规则加载失败（`nginx: [emerg] ... Expecting an action`）。修复为先归一
  `\"` → `"` 再转义引号（ModSecurity 双引号字符串实为 `\"` 转义、其余反斜杠原样传给
  PCRE），系统与引擎两份渲染器同步修正并各加 1 项回归测试。

## 环境与镜像

| 项 | 值 |
| --- | --- |
| 宿主 | Windows 11 + Docker Desktop 29.8.0（linux/x86_64） |
| 应用镜像 | `pg-matrix-app:lab`（`python:3.12-slim` + `labs/docker_matrix/apps/app.py`，零依赖） |
| 防护镜像 | `pg-modsecurity-crs:lab`（本地 `owasp/modsecurity-crs` nginx 1.27.0 / ModSecurity-nginx 1.0.3 / libmodsecurity3 3.0.12，仅加载生成的 SecRule，不含 OWASP CRS 规则） |
| 靶场网络 | `pg-matrix-net`，应用服务名 `matrix-app:8000` |

## 测试输入

| 输入 | 漏洞类型 | 路由 | 攻击载荷 | 正常值 | 利用标记 |
| --- | --- | --- | --- | --- | --- |
| `sql_injection` | `sql_injection` | `GET /search?q=` | `' OR '1'='1` | `apple` | 响应含 `banana`（返回全部种子行） |
| `path_traversal` | `path_traversal` | `GET /file?name=` | `../secret.txt` | `ok.txt` | 响应含 `LAB-SECRET-CANARY` |
| `command_injection` | `rce` | `GET /ping?host=` | `127.0.0.1;id` | `127.0.0.1` | 响应含 `uid=` |

策略生成复用引擎确定性流程：`generate_policy(vuln)` → 设置 `target_path_pattern`/`target_method`
→ `scoped_conditions` → `separate_covered_alternatives`。三个输入拆分结果一致：
活跃规则 = `block_uri` + `rasp_hook`（ModSecurity 只渲染 `block_uri`）；备选规则 =
`param_validate`（+ 可能 `header_validate`/`rate_limit`）。

## 配置组合与判定

- `control(无策略)`：期望 4 探针全放行、攻击命中利用标记。
- `active(实际下发)`：期望 attack / benign+Referer / benign 无 Referer 均 403，`/health` 200。
- `备选子集:*`：对可用 WAF 规则类型（`block_uri`/`param_validate`/`header_validate`）的全部非空
  子集（排除与 active 相同的集合）逐一渲染部署；期望由规则语义推导：
  attack 被任一规则拦截；benign+Referer 仅被 `block_uri` 拦截；benign 无 Referer 被
  `block_uri` 或 `header_validate` 拦截；`/health` 永不被拦。
- `host_mismatch(...)@other-host.invalid`：完整 WAF 规则但主机不匹配，期望全放行且攻击仍命中利用标记。

## 结果

完整矩阵表见 `policyguard-agent/labs/docker_matrix/results/matrix_20261231-135354.md`
（JSON 同目录）。组合数：`sql_injection` 9 组、`path_traversal` 5 组、`command_injection` 5 组，共 19 组全部 PASS。

| 输入 | 组合数 | 通过 | 关键观察 |
| --- | ---: | ---: | --- |
| sql_injection | 9 | 9 | active/含 block_uri 组合拦整条路由；`param_validate` 仅拦攻击载荷；`header_validate` 拦无 Referer 正常请求；host_mismatch 不生效 |
| path_traversal | 5 | 5 | active 拦路由；`param_validate`（`../` 特征）仅拦攻击；host_mismatch 不生效 |
| command_injection | 5 | 5 | 同上（`;id` 命中 `;\s*(cat|ls|id|...)` 特征） |

## 附带修复

- `policy-guard-0.5.7/app/renderers/modsecurity.py` 与
  `policyguard-agent/policyguard_engine/renderers/modsecurity.py` 的 `_quoted()`：
  `\"` → 先归一为 `"` 再转义为 `\"`，避免生成 `\\"` 使 ModSecurity 规则字符串提前结束。
- 回归测试：系统 `tests/test_acceptance.py::test_modsecurity_rule_strings_stay_loadable_for_quote_escaping_regexes`
  与引擎 `tests/engine/test_acceptance.py` 同名用例（断言规则行不含 `\\"`，解码后的正则能
  匹配 `1' OR 1=1 --` 且不匹配 `apple`）。

## 复现

```bash
cd policyguard-agent
PYTHONIOENCODING=utf-8 .venv/Scripts/python.exe labs/docker_matrix/run_matrix.py
```

实现与目录说明见 `policyguard-agent/labs/docker_matrix/README.md`。

## 局限与后续

- 本矩阵只覆盖确定性基线策略（无 LLM 参与；无映射类型/通用 draft 未包含），防护产品只实测了
  ModSecurity；APISIX 配置（`gateway/apisix.json`）与 OpenRASP 插件尚未做容器内实际执行。
- 建议后续（第 6 条）把“docker 作为输入 + 自动生成应用脚本放入验证包 + 自动测试”做成独立
  阶段/模块，复用本靶场的应用镜像与探针判定逻辑。
- 后续进展：第 6 条已落地为 `pg-agent docker-verify`（见 `docker_verify_2026-12-31.md`）；
  v0.59.0 已补齐 APISIX 容器实跑与 OpenRASP 插件模拟验证并修复 APISIX `uri-blocker`
  查询串匹配缺陷（见 `products_validation_2026-12-31.md`）。
