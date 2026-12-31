# Docker 作为输入的自动复验（2026-12-31，第 6 条要求，v0.57.0）

## 结论摘要

- 新增独立阶段 `pg-agent docker-verify`（`policyguard_agent/docker_verify.py`）：输入为
  PolicyGuard 交付包（单包目录/ZIP 或 v2 交付 ZIP）+ `policyguard-docker-input` JSON
  （应用容器运行方式 + 攻击/正常探针），**一步到位**生成验证包（`plan.json`、
  `modsecurity_override.conf`、自包含 `verify_docker.py`、`README.md`），可选 `--run`
  在 Docker 中自动执行并输出 `docker_verify_result.json`。
- 真实 Docker 实测（本机 Docker Desktop 29.8.0，`pg-modsecurity-crs:lab` 仅加载生成规则）：
  - 备选策略包（`param_validate` 精准拦截）：3 探针全 PASS——`attack` 403、`benign` 200、
    `health` 200（单次约 5s）。
  - 活跃策略包（`block_uri` 路由隔离）：2 探针 PASS——`attack` 403、`health` 200。
  - 另一次把含 `header_validate` 的备选集合打包复验时，`benign`（无 Referer）被实际返回
    403 → 复验如实判 FAIL，说明该环节能暴露“非预期拦截”。
- 复验与配置生成阶段相互独立：只读取交付包，不改变任务状态、不修改原包；后续是否把该阶段
  内置到 v2 交付流程留待进一步讨论（当前按独立 CLI/模块提供）。

## 输入格式（`policyguard-docker-input` v1.0）

```json
{
  "format": "policyguard-docker-input",
  "schemaVersion": "1.0",
  "app": {"build": "../../labs/docker_matrix/apps", "port": 8000, "host": "matrix-app", "healthPath": "/health"},
  "protection": {"product": "modsecurity", "image": "pg-modsecurity-crs:lab", "port": 8080},
  "hostHeader": "matrix-app:8000",
  "probes": [
    {"name": "attack", "method": "GET", "path": "/search?q=%27%20OR%20%271%27%3D%271", "expect": "blocked"},
    {"name": "benign", "method": "GET", "path": "/search?q=apple", "expect": "allowed"},
    {"name": "health", "method": "GET", "path": "/health", "expect": "allowed"}
  ]
}
```

- `app`：`image` 或 `build`（+可选 `dockerfile`，相对 `build`；`build` 相对输入文件目录解析）；
  `host` 为容器网络别名（策略 target_host 需与其一致）；`healthPath` 用于就绪探测（默认 `/health`）。
- `protection`：当前仅支持 `product=modsecurity`；`image` 需包含 nginx + ModSecurity 入口模板
  （`owasp/modsecurity-crs` 布局）；`backend` 可用 `{host}`/`{port}` 模板覆盖。
- `hostHeader` 缺省为 `<host>:<port>`；探针 `expect` 仅 `blocked`（HTTP 403）或 `allowed`（2xx）。

示例文件：`policyguard-agent/examples/docker_verify/docker_input.json` 与 README。

## 生成的验证包

| 文件 | 说明 |
| --- | --- |
| `plan.json` | 规范化计划：应用/防护镜像、hostHeader、探针与期望、来源条目、`modsecurity_override.conf` 的 sha256 |
| `modsecurity_override.conf` | 从交付包 `防护策略.json` 的 `rendered.modsecurity`（缺失时回退 `waf/modsecurity.conf`）合并提取的 SecRule |
| `verify_docker.py` | 自包含脚本（仅标准库 + docker CLI）：构建/启动应用容器与 ModSecurity 容器（挂载自定义 `setup.conf.template` 排除 CRS）、发送探针、清理并写结果 |
| `README.md` | 计划摘要与手动运行说明 |
| `docker_verify_result.json` | 仅 `--run` 或手动执行后生成：每个探针 status/blocked/expect/pass、耗时、镜像信息、错误 |

交付包加载：单包目录或 ZIP（根含 `防护策略.json`）；v2 交付 ZIP（根 `manifest.json` 的
`format=cobot-temp-protection-delivery`，逐个读取 `policies/item-*.zip` 内的 `防护策略.json`，
多条目 SecRule 按段合并）。默认输出目录：目录包 `<package>/verification/docker`；ZIP 包
`<同级>/<stem>_verification_docker`；可用 `--out` 指定。

## CLI

```bash
pg-agent docker-verify --package <交付包目录或ZIP> --input <docker_input.json> [--out <验证包目录>] [--run] [--timeout 300] [--json]
```

- 退出码：0 成功（未 `--run` 表示验证包已生成；`--run` 且全部探针 PASS）；1 失败/输入错误；
  脚本层面错误（Docker 不可用、镜像缺失等）记录在结果的 `error` 字段并返回 1。

## 实测记录（2026-12-31）

| 交付包 | 策略渲染 | 探针 | 实际 | 结果 |
| --- | --- | --- | --- | --- |
| `pkg_alt`（sql_injection 备选 `param_validate`） | `SecRule ARGS:q` 攻击特征 | attack / benign / health | 403 / 200 / 200 | PASS（约 5.0s） |
| `pkg_active`（sql_injection 活跃 `block_uri`） | `SecRule REQUEST_URI` 路由隔离 | attack / health | 403 / 200 | PASS |
| `pkg_alt_all`（含 `header_validate` 的全部备选） | ARGS + 缺失 Referer 规则 | attack / benign / health | 403 / 403 / 200 | FAIL（benign 非预期 403，如实暴露规则组合副作用） |

## v0.61.0 扩展：APISIX 产品与 v2 交付包多条目

- **输入**：`protection.product` 新增 `apisix`（默认容器端口 9080；示例
  `examples/docker_verify/docker_input_apisix.json`，镜像如
  `docker.m.daocloud.io/apache/apisix:3.9.1-debian`）；其余校验不变（非
  `modsecurity`/`apisix` 仍返回 `UNSUPPORTED_PRODUCT`）。
- **包加载**：`load_policy_package(..., product="apisix")` 读取 `防护策略.json` 的
  `rendered.apisix`（v2 交付包逐个 `policies/item-*.zip` 合并为多个条目）；无配置分别报
  `NO_MODSECURITY_CONFIG` / `NO_APISIX_CONFIG`。
- **验证包**：APISIX 产品输出 `apisix.yaml`（standalone data_plane 模式下由
  `config.yaml` + `apisix.yaml` 组成：`upstreams` 指向应用 `{host}:{port}`，每条策略条目
  生成 `id:1..N` 的高优先级路由（hosts/uri/vars/methods + 生成的 plugins，如 `uri-blocker`），
  末尾兜底 `/*` 路由保证非目标路径（如 `/health`）可达）；`plan.json` 记录
  `apisixConfigFile`/`apisixConfigSha256`；`README.md` 按产品生成说明。
- **自包含 runner**：按计划中的 `protection.product` 启动 APISIX（`APISIX_STAND_ALONE=true`，
  挂载 `config.yaml` 与 `apisix.yaml`）或 ModSecurity 容器；结果新增 `protectionProduct`、
  `protectionImage`、`protectionConfigSha256`（ModSecurity 保留 `modsecurityConfSha256` /
  `modsecurityImage` 兼容字段）；探针判定 403=blocked、2xx=allowed 不变。
- **实测（本机 Docker Desktop，2026-12-31）**：同一份 sql_injection 活跃策略包，APISIX 输入
  `attack→403 / health→200` PASS；ModSecurity 输入同结果 PASS（旧行为回归）。
- 测试：`tests/test_docker_verify.py` 6 项（+2：APISIX 输入默认端口/产品校验、
  APISIX 包与验证包生成含 v2 交付包双条目组合为路由 id 1/2 + 兜底）。

## 实现与测试

- 模块：`policyguard-agent/policyguard_agent/docker_verify.py`（输入校验、包加载、计划/验证包生成、
  运行与文本渲染）；CLI：`pg-agent docker-verify`（`cli.py`）。
- 单测（无需 Docker）：`policyguard-agent/tests/test_docker_verify.py` 6 项——输入默认值与校验错误、
  目录/ZIP/v2 交付包加载、验证包生成（ModSecurity 与 APISIX；生成脚本可编译且 `probe_passed`
  语义正确）、APISIX 多条目交付包生成、CLI 离线生成与错误退出。
- 修复：验证包配置与结果改用原始字节写出（避免 Windows 文本模式换行转换导致 sha256 不一致）。

## v0.64.0 扩展：自动探针推导与结果回写

- **自动探针**：docker 输入可省略 `probes` 或设为 `"auto"`（`autoProbes=true`）；生成计划时按交付包条目推导：
  - 每条有 `target_path`（以 `/` 开头）的条目：`route:<path>`，方法取 `target_method`（默认 GET），期望由 `route_isolation` 决定——策略规则含 `block_uri`（products 含 `waf`/`api_gateway`）或 APISIX `rendered.plugins` 含 `uri-blocker` 时为 `blocked`，否则 `allowed`；
  - 追加 `health`：`app.healthPath`（默认 `/health`），期望 `allowed`（与已有路由不重复时）；
  - 显式 `probes: []` 仍为 `INVALID_DOCKER_INPUT`；无任何可推导路由时 `NO_RENDERED_RULES`。
- **结果回写**：`annotate_package(package, bundle_dir, dest)` + CLI `--write-back`/`--verified-out`：
  - ZIP 包（含 v2 交付 ZIP）：生成 `<name>.verified.zip` 副本，`manifest.json` 注入 `verification` 摘要（`format=policyguard-docker-verify-summary`、`passed`、`generatedAt`、`protectionProduct`、`protectionConfigSha256`、`probes[]`），新增 `verification/docker_verify_summary.json` 与 `verification/docker_verify_result.json`，**原包字节不变**；
  - 目录包：写 `<package>/verification/docker_verify_summary.json`；
  - 验证包中无 `docker_verify_result.json` 时报 `VERIFY_NO_RESULT`；CLI JSON 报告新增 `annotatedPackage`。
- 测试：`tests/test_docker_verify.py` 6→9 项（自动探针推导含 route_isolation 判定与显式空 probes 拒绝、ZIP/目录回写与原包不变、CLI `--write-back` 使用已有结果）；本轮未重跑 Docker 实测（runner 模板未改动，v0.57/v0.61 已实测同一 runner）。

## 局限与后续

- OpenRASP 插件不纳入 Docker runner（由 `labs/docker_matrix/rasp_harness.js` 的 Node 运行时
  模拟验证）；探针结果写回交付包清单、v2 交付包中默认附带验证脚本或服务端触发自动复验
  尚未纳入（当前为独立阶段）。
- 复验作为独立阶段（消费既有交付包）；是否在 v2 交付包中默认附带验证脚本/在服务端触发
  自动复验，待与后续阶段规划一并决定。
