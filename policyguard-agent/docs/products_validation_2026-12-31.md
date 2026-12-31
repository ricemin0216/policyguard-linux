# APISIX / OpenRASP 渲染验证与 APISIX 渲染修复（2026-12-31，v0.59.0）

## 结论摘要

- **APISIX 真实容器**：在 APISIX 3.9.1（`docker.m.daocloud.io/apache/apisix:3.9.1-debian`）
  standalone YAML 模式下加载 `policyguard_engine.renderers.apisix` 生成的 route/plugins，
  对 3 个漏洞输入 × {`control(无策略)`、`active(实际下发)`、`host_mismatch`} 共 **9 组合 9/9 通过**：
  active 的 `uri-blocker` 对攻击/正常同路由请求均 403、`/health` 经兜底路由 200；
  host_mismatch 不命中生成路由、全部放行；control 组确认漏洞可利用。
- **发现并修复 APISIX 渲染缺陷**：生成 `block_uri` 的 `uri-blocker.block_rules` 直接使用
  `^/search$`，而 APISIX 的 uri-blocker 按含 query 的 request URI 匹配，带参数的真实攻击请求
  （`/search?q=...`）**不会被拦截**（护栏只挡住无 query 的 `/search`）。修复：渲染时对以 `$`
  结尾的 URI 正则追加 `(?:\?.*)?$`（与 ModSecurity 渲染器一致），`block_rules` 变为
  `^/search(?:\?.*)?$`；系统与引擎两份渲染器同步，两边 `test_acceptance.py` 各 +1 项回归测试。
- **OpenRASP 插件逻辑**：用 Node `vm` 沙箱与桩 `RASP` 运行时加载生成的 `plugin_source`
  （`rasp_harness.js`），3 个输入 × 5 用例（attack / benign / wrong_host / wrong_path /
  expired）共 **15/15 通过**：检查点注册正确（sql；readFile+directory；command）、攻击载荷
  block、正常输入 ignore、主机/路径不匹配 ignore、过期后 ignore。
- 局限：OpenRASP 为插件运行时模拟（非真实 Java/PHP/Node agent 进程内 hook）；APISIX 仅验证
  `uri-blocker` 路由隔离配置（`param_validate` 无原生网关插件、`response-rewrite` 等未纳入本轮）。

## APISIX 渲染修复

- 文件：`policy-guard-0.5.7/app/renderers/apisix.py`、
  `policyguard-agent/policyguard_engine/renderers/apisix.py`。
- 修改：`block_uri` 分支：
  ```python
  value = c.value
  if value.endswith("$"):
      value = value[:-1] + r"(?:\?.*)?$"
  entry["block_rules"].append(value)
  ```
- 回归测试（系统 `tests/test_acceptance.py` 与引擎 `tests/engine/test_acceptance.py`）：
  `test_apisix_uri_blocker_pattern_blocks_query_string_requests` —— 断言 `block_rules == [r"^/search(?:\?.*)?$"]`，
  `re.search` 命中 `/search?q=%27%20OR%20%271%27%3D%271` 与 `/search`，不命中 `/health`。

## 验证方法

- 脚本：`policyguard-agent/labs/docker_matrix/run_products.py`（复用 `run_matrix.py` 的应用镜像、
  网络、策略构造与探针判定；`rasp_harness.js` 为 Node 模拟运行时）。
- 运行：`policyguard-agent/.venv/Scripts/python.exe labs/docker_matrix/run_products.py`
  （需要 Docker、APISIX 镜像，可用 `PG_APISIX_IMAGE` 覆盖；需要 Node）。
- 结果：`labs/docker_matrix/results/products_20261231-152728.{json,md}`。
- APISIX standalone 配置要点（写入实验脚本）：`config.yaml` 使用
  `deployment.role: data_plane` + `role_data_plane.config_provider: yaml`，启动加
  `APISIX_STAND_ALONE=true`；`apisix.yaml` 由生成的 route + plugins、上游 `matrix-app:8000`
  与低优先级兜底路由 `/*` 组成（`#END` 结尾）；YAML 中标量/列表用 JSON 形式序列化以兼容镜像内
  tinyyaml 解析（双引号内反斜杠需按 JSON 转义，直接写 `\?` 会被 YAML 解析器拒绝）。

## 备注

- APISIX `vars` 里的 `uri` 变量为不含 query 的路径，生成的 `^/search$` 路由范围条件正常生效；
  需要 query 容忍的只有 `uri-blocker` 插件。
- 实验脚本另记录了 APISIX 容器镜像拉取源（daocloud 镜像代理在本机可用）。
