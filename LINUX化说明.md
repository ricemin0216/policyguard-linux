# PolicyGuard 0.5.7 系统 + policyguard-agent Linux 化说明

日期：2026-12-17  
输入：`agent/PolicyGuard_0.5.7_Agent_2026-12-17.zip`（解压于 `agent/unpacked/`，未改动原件）  
产出：`agent/linux/policy-guard-0.5.7/`（系统）与 `agent/linux/policyguard-agent/`（Agent）  
打包：`agent/PolicyGuard_0.5.7_Linux_2026-12-17.tar.gz`（含本说明、迁移方法与本地引擎/离线部署实现；SHA-256 见同目录 `.sha256` 文件）  
交付副本已清理运行产物、缓存与 macOS venv；`deploy/linux/.env`、证书在目标机 `init.sh` 重新生成。

---

## 1. 交付包解析

`PolicyGuard_0.5.7_Agent_2026-12-17.zip`（246,548,712 字节，SHA-256 `6ca88e64…d0846da`，740 个条目）由两个子项目组成：

### 1.1 `PolicyGuard-0.5.7/`（系统，官方交付包原样重打包）

| 目录 | 内容 |
| --- | --- |
| `01_Windows/` | `policy-guard-0.5.7-win64.exe`（87.8 MB，PyInstaller onefile，Windows x64） |
| `02_Linux/` | `policy-guard-0.5.7-linux-amd64-docker.tar.gz`（149.7 MB 离线镜像）+ `.sha256` + `policy-guard-0.5.7-kylin-start.sh`（海光/麒麟兼容启动脚本）+ `银河麒麟部署步骤.txt` |
| `03_系统源码/` | `policy-guard-0.5.7-source.zip`，843 个条目 |
| `04_接口说明/` | `openapi.yaml`、`upstream-openapi-v2.1.0.yaml`、`upstream-design-v2.1.md`（契约 2.1.2 / 五个对接接口） |
| `05_测试样例/`、`06_配置包示例/` | 测试样例合集与中文配置包示例 |
| 根目录 | `README.md`、`SHA256SUMS.txt`、`更新与使用说明.txt`、`额外文档/`（部署指南、验收说明） |

**系统源码**（`policy-guard-0.5.7-source`，Python ≥3.11，FastAPI）：

- `app/` 约 **5,881 行 Python**（49 个模块）：
  - `api/`：网页认证 + `/api/v1/policies/*`（生成/校验/导出/评估）+ `/api/v1/code/*`（源码批量上传）+ `/api/v1/project/upload`、`/api/v1/task/{id}/*`（五个对接接口）
  - `core/`：`scanner` 调用链、`code_workflow`（上传/修订/持久化）、`integration_*`（项目快照、SQLite 任务队列、子进程 worker）、`generator`/`finding_generation`（策略生成）、`validator/`（完整性与冲突校验）、`target_binding`、`patch_reports`、`deployment_instructions`
  - `renderers/`：ModSecurity、OpenRASP（JS 插件）、APISIX（JSON）
  - `exporters/docx.py`
  - `scanning/`：Semgrep CE 1.182.1 本地规则（`rules/scanning.yml`，1,890 行）+ Python AST 跨文件摘要 + helper 摘要 + 13 类语义分析
  - `static/`：登录页、主页面、管理页
- `tests/` 18 个测试文件（199 项测试）；`samples/` 278 个扫描案例目录、101 个策略案例；`eval/` 评估脚本；`packaging/` 打包脚本（PyInstaller spec、`build.py/.sh/.bat`、`make_zip.py`、Docker/麒麟脚本）；`Dockerfile`、`docker-compose.yml`、`.github/workflows/build.yml`。

### 1.2 `policyguard-agent/`（Agent）

- `policyguard_agent/` 16 个模块：`client`（五个对接接口 HTTP 客户端）、`orchestrator`（上传→并发建单→轮询→取包→校验→汇总）、`models`、`ledger`（SQLite 幂等账本）、`package`（安全解压/包检查）、`tools`（9 个 MCP 工具）、`mcp_server`（stdio JSON-RPC）、`brain`（失败策略/审批门/可选 LLM 审核）、`report`、`cli`（`pg-agent`）、`gateway`（TLS+Token+IP 白名单参考网关）、`stub`（离线契约桩）、`demo`、`config`、`errors`
- `tests/` 35 个测试文件（106 项测试）；`scripts/`（压测、soak、`start-local-policyguard.cmd`）；`examples/`；`docs/` 23 个文件；`remediation/` 599 个文件（修复计划/工单/升级/SBOM 等非运行时代码）
- `deploy/prod/`（nginx/Caddy + TLS、Compose、systemd，生产加固）、`deploy/windows/`（11 个 PowerShell 脚本 + 任务计划注册材料）
- `harness/codex/policyguard-agent.toml`（Codex 角色指令）

### 1.3 两者关系

Agent **不修改系统本体**，只是系统五个对接接口的编排客户端：

```
本地 harness / 命令行 / MCP
        │  pg-agent CLI 或 stdio MCP（9 工具）
        ▼
policyguard-agent（httpx + SQLite 账本 + 审批门 + 可选参考网关）
        │  五个对接接口：POST /api/v1/project/upload、POST /api/v1/task/{id}/create、
        │  GET /api/v1/task/{id}/status、GET /api/v1/task/{id}/package、POST /api/v1/task/{id}/cancel
        ▼
PolicyGuard 0.5.7（扫描/生成/校验/渲染/打包均由系统完成）
```

---

## 2. Windows 专有实现盘点与 Linux 化处理

### 2.1 系统（PolicyGuard 0.5.7 源码）

| 位置 | Windows 相关实现 | 处理 |
| --- | --- | --- |
| `app/core/integration_worker.py` | `msvcrt` 文件锁、`taskkill.exe /T /F`、`CREATE_NO_WINDOW`（仅在 `os.name == 'nt'` 分支） | **无需改**：非 nt 分支已用 `fcntl.flock`、`os.setsid()` + `os.killpg(SIGKILL)` |
| `app/core/code_workflow.py` `data_dir()` | `win32 → %LOCALAPPDATA%/PolicyGuard`；`darwin → ~/Library/...`；else `XDG_DATA_HOME/policy-guard` | **无需改**：Linux 走 XDG。新增测试锁定 Linux/Windows 两个分支 |
| `app/scanning/scanner.py` | `semgrep-core.exe`（win32）vs `semgrep-core`；`CREATE_NO_WINDOW` | **无需改**：Linux 查找 `.venv-scanner/lib/python*/site-packages/semgrep/bin/semgrep-core`、`PATH` 与 `POLICY_GUARD_SEMGREP_CORE`；新增测试锁定 override |
| `app/launcher.py` | 只支持 `--port`/`--no-browser`，固定 `127.0.0.1`，`webbrowser.open` 未防无桌面环境 | **改**：新增 `--host`（默认仍 127.0.0.1，0.0.0.0 时不自动找空闲端口）、浏览器打开异常保护 |
| `packaging/build.sh` | 默认解释器硬编码 `.venv-macos/bin/python` | **改**：依次探测 `.venv`、`.venv-linux`、`.venv-macos`、`python3`、`python`，或 `PYTHON=` 指定 |
| `packaging/build.bat` | Windows 批处理 | 保留（Windows 构建用），Linux 用 `build.sh` |
| `packaging/make_zip.py` | `SOURCE_ITEMS` 缺 `lab/policy-inputs`、`deploy`（源码包缺此 3 个 JSON 导致 3 项验收测试失败） | **改**：加入 `lab/policy-inputs`、`deploy`；并从本工作区补齐 `lab/policy-inputs/*.json`（3 个文件） |
| `packaging/使用说明.txt` | 仅 Windows/macOS 启动与数据目录说明 | **改**：补充 Linux 启动方式、Linux 数据目录、`--host`、deploy/linux 指引 |
| `.github/workflows/build.yml` | 构建矩阵只有 `macos-latest`、`windows-latest` | **改**：加入 `ubuntu-latest` |
| `README.md` | 只有 macOS/Windows 源码运行与 Docker 部署 | **改**：新增「Linux 源码运行（无 Docker）」章节 |
| （缺失）Linux 裸机部署 | Docker 之外没有 systemd/脚本部署 | **新增** `deploy/linux/`：`policy-guard.service.in`、`policy-guard.env.example`、`init.sh`、`start.sh`、`stop.sh`、`status.sh`、`install-service.sh`、`uninstall-service.sh`、`verify-service.sh`、`selftest.sh`、`lib.sh`、`README.md` |
| `01_Windows/*.exe` | Windows PE 可执行文件 | 无法“转换”：Linux 用源码运行 / 现有 Linux Docker 镜像 / 在 Linux 上 `packaging/build.sh`（PyInstaller 原生构建） |

### 2.2 policyguard-agent

| 位置 | Windows 相关实现 | 处理 |
| --- | --- | --- |
| `policyguard_agent/*.py` | 平台无关（pathlib/httpx/sqlite）；`models._ABS_WINDOWS` 仅用于拒绝 `C:` 形式的缺陷路径（安全逻辑） | **无需改** |
| `deploy/windows/*.ps1`（11 个） | 初始化 token/证书、启停、状态、计划任务、防火墙 | 保留；**新增对等** `deploy/linux/`（见下） |
| `deploy/prod/` | 已是 Linux 方案（nginx/Caddy/systemd/Compose） | 未改 |
| `scripts/loadtest_agent.py`、`scripts/soak_agent.py` | `--env-file` 默认硬编码 `deploy/windows/.env` | **改**：按 `deploy/linux/.env` → `deploy/prod/.env` → `deploy/windows/.env` 自动探测，支持 `PG_AGENT_ENV_FILE` |
| `scripts/start-local-policyguard.cmd` | Windows 批处理启动本地系统 | 保留；**新增** `scripts/start-local-policyguard.sh` |
| `examples/mcp.json` | `"C:\path\to\pg_agent_mcp"` 是**非法 JSON 转义**；且为 Windows 路径 | **改**：修正转义；**新增** `examples/mcp.linux.json`（Linux 路径） |
| `pyproject.toml` | dev 依赖缺 `openpyxl`、`pyyaml`（新环境测试收集报 12 个错误） | **改**：dev extras 增加 `openpyxl>=3.1`、`pyyaml>=6.0` |
| `README.md` | 快速开始为 Windows 风格（`^`、`D:\...`、`C:\Python312\...`） | **改**：新增「Linux 快速开始」与 `deploy/linux` 条目 |
| （缺失）Linux 参考网关脚本 | `deploy/windows` 的 Linux 等价物 | **新增** `deploy/linux/`：`init.sh`、`generate-cert.sh`、`start.sh`、`stop.sh`、`status.sh`、`install-service.sh`、`uninstall-service.sh`、`verify-service.sh`、`selftest.sh`、`lib.sh`、`policyguard.service.in`、`policyguard-gateway.service.in`、`README.md` |

---

## 3. 改动/新增文件清单

### 3.1 `policy-guard-0.5.7/`

修改（6）：
- `app/launcher.py`
- `packaging/build.sh`
- `packaging/make_zip.py`
- `packaging/使用说明.txt`
- `.github/workflows/build.yml`
- `README.md`

新增：
- `deploy/linux/`（12 个文件：`README.md`、`lib.sh`、`init.sh`、`start.sh`、`stop.sh`、`status.sh`、`install-service.sh`、`uninstall-service.sh`、`verify-service.sh`、`selftest.sh`、`policy-guard.service.in`、`policy-guard.env.example`）
- `lab/policy-inputs/CVE-2021-41773.json`、`CVE-2021-44228.json`、`CVE-2023-23752.json`（从工作区 `lab/policy-inputs` 补入，对应 `tests/test_acceptance.py` 3 项验收测试）
- `tests/test_linux_support.py`（6 项测试）

### 3.2 `policyguard-agent/`

修改（6）：
- `scripts/loadtest_agent.py`、`scripts/soak_agent.py`
- `examples/mcp.json`
- `pyproject.toml`
- `README.md`

新增：
- `deploy/linux/`（13 个文件：`README.md`、`lib.sh`、`init.sh`、`generate-cert.sh`、`start.sh`、`stop.sh`、`status.sh`、`install-service.sh`、`uninstall-service.sh`、`verify-service.sh`、`selftest.sh`、`policyguard.service.in`、`policyguard-gateway.service.in`）
- `scripts/start-local-policyguard.sh`
- `examples/mcp.linux.json`
- `tests/test_linux_scripts.py`（5 项测试）

---

## 4. 验证记录（2026-12-17）

环境：macOS 26.7.3 arm64（POSIX 兼容层，用 `sh`/`bash` 与 Linux 同源脚本；Python 3.12.16 venv；semgrep-core 1.182.1 arm64）。本机 Docker daemon 不可用、systemd 不可用，因此 Docker 镜像未重建、systemd 仅做渲染校验（见 §6）。

### 4.1 单元/集成测试

| 对象 | 命令 | 结果 |
| --- | --- | --- |
| 系统（改前基线） | `.venv/bin/python -m pytest -q`（补 lab 数据后） | 199 passed |
| 系统（Linux 化后） | 同上 | **205 passed**（199 + 6 项新增 `test_linux_support.py`） |
| Agent（改前基线） | `NO_PROXY=127.0.0.1,localhost .venv/bin/python -m pytest -q` | 106 passed, 3 skipped |
| Agent（Linux 化后） | 同上 | **111 passed, 3 skipped**（106 + 5 项新增 `test_linux_scripts.py`） |

说明：
- 系统源码包原本缺 `lab/policy-inputs/`，`tests/test_acceptance.py` 有 3 项 `FileNotFoundError`；补入 3 个 JSON 并加入 `SOURCE_ITEMS` 后全绿。
- Agent 3 项 skipped 为 Windows-only（`test_windows_scripts.py` 的 PowerShell 用例）及依赖本机 `.env`/证书的用例；Linux/CI 同样跳过。
- 本机测试时发现 macOS 系统代理（`127.0.0.1:7897`）会被 httpx 的 `trust_env=True` 捕获，导致 `tests/test_soak_harness.py::test_fault_proxy_injects_503_and_reset_and_skips_probe` 拿到代理返回的 502；设置 `NO_PROXY=127.0.0.1,localhost` 后通过（与代码无关的环境问题，Linux 服务器一般无此问题；deploy/linux 的探活脚本用 `ProxyHandler({})` 显式绕过系统代理）。

### 4.2 deploy/linux 脚本

| 检查 | 结果 |
| --- | --- |
| 系统 `sh deploy/linux/selftest.sh` | 31 PASS / 0 FAIL，`linux selftest passed` |
| 系统 `init.sh` + `install-service.sh --dry-run` | 单元渲染成功，无残留 `@占位符@`，含 `NoNewPrivileges`/`ProtectSystem=strict`/`ReadWritePaths` |
| 系统 `start.sh` → `status.sh` → `stop.sh` | `200 {"status":"ok","version":"0.5.7"}`；`valid=true`；重复 start 幂等；stop 后 `status` 返回 1 |
| Agent `sh deploy/linux/selftest.sh` | 39 PASS / 0 FAIL，`linux selftest passed` |
| Agent `init.sh` + `start.sh` | PolicyGuard pid + Gateway pid 启动；`/healthz` 就绪 |
| Agent `status.sh` | `policyguard.pid alive=true valid=true`、`gateway.pid alive=true valid=true`、`no_token=401 with_token=404` |
| Agent `install-service.sh --dry-run` | 两个单元渲染成功，无残留占位符，网关 `--allow 127.0.0.1/32` 正确展开 |
| Agent `stop.sh` | 网关与 PolicyGuard 均按校验后的 PID 停止，无残留监听端口 |

### 4.3 真实端到端（系统源码 + 网关 + Agent，非 stub）

| 步骤 | 结果 |
| --- | --- |
| `pg-agent health --base-url https://127.0.0.1:8443 --no-verify-tls --token <token>` | `{"alive": true, "probeStatus": 404}` |
| `pg-agent run … --project-id linux-demo --source examples/demo_project/source.zip --defects examples/demo_project/defects_real.json --workers 2 --task-timeout 120` | 退出码 0；`TEMPLATE=2, total=2, reused=0`；taskId `T8f6557…`、`T8cd36a…` |
| `pg-agent inspect <run_dir>/packages/DEMO-SQL-001` | 10 个文件、60,153 字节；产品 `apisix, modsecurity, openrasp`；4 个待绑定模板 |
| `pg-agent demo --out /tmp/pg_demo_linux_check`（离线 stub） | `AWAITING_APPROVAL=3, TEMPLATE=1, FAILED=1, total=5`（与既有文档一致） |
| `pg-agent mcp`（stdio，环境变量指向 8443 网关） | `initialize` 返回 `policyguard-agent 0.1.0`；`tools/list` 9 个工具；`pg_health` → `ok=true, alive=true, probeStatus=404` |
| `sh scripts/start-local-policyguard.sh` | 自动定位同级 `../policy-guard-0.5.7` 与 `.venv`，`GET /healthz` 返回 `{"status":"ok","version":"0.5.7"}` |

---

## 5. Linux 使用速查

### 5.1 依赖安装（Linux 主机一次）

```sh
# 系统
cd policy-guard-0.5.7
python3 -m venv .venv && .venv/bin/python -m pip install -e .
python3 -m venv .venv-scanner && .venv-scanner/bin/python -m pip install semgrep==1.182.1
# Agent
cd ../policyguard-agent
python3 -m venv .venv && .venv/bin/python -m pip install -e '.[dev]'
```

> 离线机器：用同架构在线机 `pip download` 打包 wheel，或用 `POLICY_GUARD_SEMGREP_CORE=/path/to/semgrep-core` 复用已有引擎。

### 5.2 裸机单跑系统

```sh
cd policy-guard-0.5.7
bash deploy/linux/init.sh
bash deploy/linux/start.sh && bash deploy/linux/status.sh
# systemd： sudo bash deploy/linux/install-service.sh && bash deploy/linux/verify-service.sh
```

### 5.3 系统 + 参考网关（Deploy/windows 的 Linux 版）

```sh
cd policyguard-agent
bash deploy/linux/init.sh      # .env（随机 token）+ 自签证书
bash deploy/linux/start.sh
bash deploy/linux/status.sh    # 期望 no_token=401 with_token=404
export PG_AGENT_BASE_URL=https://127.0.0.1:8443
export PG_AGENT_TOKEN=$(grep '^PG_PROXY_TOKEN=' deploy/linux/.env | cut -d= -f2)
.venv/bin/pg-agent health --base-url "$PG_AGENT_BASE_URL" --no-verify-tls --token "$PG_AGENT_TOKEN"
bash deploy/linux/stop.sh
# systemd： sudo bash deploy/linux/install-service.sh && bash deploy/linux/verify-service.sh
```

### 5.4 其他已有 Linux 通道（未改动）

- Docker：`docker compose up -d --build`（源码根目录 `Dockerfile` / `docker-compose.yml`）或 `02_Linux/` 离线镜像 + `kylin-start.sh`（海光麒麟）。
- 生产加固：`policyguard-agent/deploy/prod/`（nginx TLS + Token + IP 白名单 + 限流，Caddy 备用，systemd/Compose）。
- 构建：`sh packaging/build.sh [--onefile] [--scanner-core /path/semgrep-core]`（在 Linux 上原生构建 Linux 可执行包）；CI 矩阵已加 `ubuntu-latest`。

---

## 6. 限制与未验证项

1. 本机是 macOS（POSIX），**不是真实 Linux 发行版**：脚本用 POSIX `sh` 编写、`/proc` 读取带 `ps` 回退，`sh -n` 语法与功能均在 POSIX 上验证；未在 Ubuntu/Kylin 实机跑过。
2. 本机 **Docker daemon 不可用**：未重建 `policy-guard-0.5.7-linux-amd64-docker.tar.gz` 镜像（原镜像仍可沿用；源码与镜像同版本 0.5.7）。
3. 本机 **systemd 不可用**：两个 systemd 单元只做了 `--dry-run` 渲染与占位符/加固项静态检查，未实际 `systemctl enable --now`；单元含 `ProtectHome=true`，部署在 `/opt` 或非 home 目录（或按 README 调整）。
4. 未做 Windows 侧回归（本机无 Windows）；Windows 分支代码与 `deploy/windows/`、`build.bat` 均原样保留，未删除。
5. 源码包补入的 `lab/policy-inputs` 3 个 JSON 取自本工作区 `lab/policy-inputs/`（文件名与 3 项验收测试对应：CVE-2021-41773 / CVE-2021-44228 / CVE-2023-23752）。
6. 自签证书仅适合测试；生产请用组织 CA 或 `deploy/prod` 的 nginx TLS。
7. 五个对接接口在应用内免登录，跨机暴露前必须置于 Token + IP 白名单 + TLS 反代之后；不要把 `--host 0.0.0.0` 或 27080 直接暴露到不可信网络。

---

## 7. 后续实现（2026-12-17）：本地引擎模式、本地 API 与离线包

对应 [agent脱离原系统迁移方法.md](agent脱离原系统迁移方法.md) 的推荐路线 A，已在 `policyguard-agent/` 落地：

- **引擎 vendor**：`policyguard_engine/`（38 个来自系统 `app/` 的模块，`ENGINE_VERSION = "0.5.7"`；`assets/rules/scanning.yml`、`assets/cacert.pem`、`assets/third-party/`；`engine_root()` / `discover_core()` / `data_dir()` 已改造；不含 FastAPI/static/worker）。
- **本地引擎后端**：`policyguard_agent/local_engine.py` 的 `LocalEngineClient`，与 `PolicyGuardClient` 同 6 个方法（health/upload_project/create_task/task_status/download_package/cancel_task），复用 `Store` + `commit_project` + `execute_task`，进程内线程执行任务。
- **接线**：`config.py` 增 `engine`（`PG_AGENT_ENGINE=remote|local`）与 `engine_data_dir`（`PG_AGENT_ENGINE_DATA`，默认 `pg_agent_engine`）；`client.build_client()` 工厂；`orchestrator` 默认走工厂（`run_summary.baseUrl` 本地为 `local://engine`，`config.engine` 记录在摘要）；`cli` 增 `--engine` / `--engine-data` / `serve`；`tools` 用工厂且 local 模式的 `pg_plan_binding` note 指向引擎数据目录的 `bindings.json`。
- **本地 HTTP API**：`policyguard_agent/local_api.py` + `pg-agent serve`（`127.0.0.1:27100`，默认 local 引擎）：保留 5 个 0.5.7 契约接口 + `GET /healthz` + `POST /api/v1/run`（一步式）+ `GET /api/v1/tools` + `POST /api/v1/tools/{name}`；标准库 `http.server`，无新依赖。
- **离线包**：`scripts/build_offline_bundle.sh` → `dist/policyguard-agent-offline-<ver>-<os>-<arch>/`（`wheels/` 含 policyguard_agent 与 httpx/pydantic/pyyaml 全部 wheel、`semgrep-core`(+`libs/`)、`install.sh`/`run.sh`、`examples/`、`README_离线使用.md`、`SHA256SUMS.txt`）；目标机 `sh install.sh` 仅用本地 wheel 建 `.venv`。
- **测试**：`tests/engine/`（从系统迁移的 107 项非 HTTP 引擎测试 + 2.4MB 测试数据）、`tests/test_local_engine.py`（7）、`tests/test_local_api.py`（6）；`tests/engine/conftest.py` 在无 semgrep-core 时自动跳过 3 个扫描测试文件。
- **文档**：`policyguard-agent/docs/本地引擎与离线部署.md`（命令、API 表、离线包结构、验证记录、边界）。

验证（2026-12-17，同一 macOS arm64 环境）：

| 项 | 结果 |
| --- | --- |
| `tests/engine`（有 semgrep-core） | 107 passed |
| `tests/engine`（无 semgrep-core） | 49 passed, 58 skipped（自动跳过扫描模块） |
| `tests/test_local_engine.py` / `tests/test_local_api.py` | 7 passed / 6 passed |
| Agent 全量 pytest | **231 passed, 3 skipped**（Windows-only 3 项） |
| Golden parity（真实 0.5.7 服务端 vs `--engine local`） | 未绑定：2 包 10/10 文件一致；已绑定（`AWAITING_APPROVAL`, `CONFIGURATION`, `deployable=true`）：7/6 文件一致；差异仅为任务 ID、时间戳与 `expires_at_ms` |
| 离线包：构建 + `install.sh`（仅本地 wheel）+ 死代理环境 `health/run/inspect` | 成功，无出站请求；TEMPLATE=2，包 10 文件 |
| 离线包内置 semgrep-core 扫描 `examples/demo_project` | `sql_injection app.py:11`（engine=semgrep-ce, status=completed） |
| 离线包 `serve` + curl | `/healthz`、`/api/v1/run`、`/api/v1/tools/pg_health` 正常（engine=local） |

补充（同日二轮）：
- 新增本地静态扫描入口：`policyguard_agent/scan.py` + `pg-agent scan` + `POST /api/v1/scan`（候选发现，需要 semgrep-core；测试 5 项）；`POST /api/v1/scan` 与未迁移的 0.5.7 网页修订工作流区别见本地引擎文档。
- 新增 Windows 离线包脚本 `policyguard-agent/scripts/build_offline_bundle.ps1`（含 `install.ps1` / `run.cmd` 模板；未在 Windows 实机验证，待 CI 验证）。
- Agent 全量 pytest 更新为 **236 passed, 3 skipped**。

补充（同日三轮）：`pg-agent scan --defects-out` 导出缺陷清单（scan → defects → `run --engine local` 闭环）；新增 MCP 工具 `pg_scan_source`（共 10 个工具）；版本号升至 0.2.0；新增标签触发的 Release 工作流 `.github/workflows/release.yml`（三平台构建离线包 → 离线验证 → 自动上传/发布）；Agent 全量 pytest 更新为 **238 passed, 3 skipped**。

补充（同日四轮）：新增 4 个 MCP 工具——`pg_run`（批量编排一步完成，remote/local 均可）、`pg_generate_policy`（VulnRecord → 策略 IR + 校验 + 三产品渲染）、`pg_validate_policy`、`pg_render_policy`（共 14 个工具）；版本 0.3.0；新增 `tests/test_mcp_policy_tools.py`（6 项），Agent 全量 pytest **244 passed, 3 skipped**。

补充（同日五轮）：新增 3 个监控/报告类 MCP 工具——`pg_monitor`（引擎/服务/引擎数据/bindings/最近运行只读快照）、`pg_runs`（运行历史列表与过滤）、`pg_run_report`（单次运行报告：计数、失败/模板/待审批/需人工处理分组 + run_summary.md 全文）；新增 `policyguard_agent/monitor.py` 与 `tests/test_mcp_monitor_tools.py`（6 项，含 local 与 remote stub 两种模式）；MCP 工具共 17 个；版本 0.4.0；Agent 全量 pytest **250 passed, 3 skipped**。

补充（同日六轮）：为 MCP 工具层（`ToolRegistry`，stdio MCP 与本地 API `/api/v1/tools/{name}` 共用）新增**权限控制与限速**——4 类 scope（read/scan/task/llm）+ profile（readonly/standard/full）、工具白名单/黑名单（拒绝优先）、全局与按工具滑动窗口限速（默认 120 次/60s，`PG_AGENT_TOOL_*` 或 `pg-agent mcp|serve --scopes/--allow-tools/--deny-tools/--rate-limit/--rate-window/--tool-rate-limits`）；拒绝/限速返回 `PermissionDenied`/`RateLimited` 统一错误结构；`pg_monitor.toolPolicy` 暴露生效配置；新增 `policyguard_agent/tool_policy.py` 与 `tests/test_tool_policy.py`（10 项）；版本 0.5.0；Agent 全量 pytest **260 passed, 3 skipped**。

补充（同日七轮）：迁移 0.5.7 `/api/v1/code/*` 批量上传与修订工作流到本地路由——`POST /api/v1/code/scan`（多文件 multipart：源码/ZIP/漏洞 JSON + 代码说明，默认自动生成 r0001 修订）、`POST /api/v1/code/patches`（route_overrides/ttl_hours/existing_revision/target_base_url，过期修订 409）、`GET /api/v1/code/projects/{id}/revisions`、`/revisions/{rev}/download|/report`、`/revisions/{rev}/findings/{fid}/{report|download}`；新增 `policyguard_agent/local_workflow.py`，vendored `code_workflow.set_data_dir()` 将 `scans/`、`projects/` 固定到引擎数据目录；`local_api` 支持重复字段 multipart 与 Content-Disposition 附件头；新增 `tests/test_local_code_workflow.py`（4 项）；版本 0.6.0；Agent 全量 pytest **264 passed, 3 skipped**。

补充（同日八轮）：为 `pg-agent serve` 增加 HTTP 层安全——Bearer 鉴权（`--api-token`/`PG_AGENT_SERVE_TOKEN`，除 `/healthz` 外校验 `Authorization: Bearer`，常量时间比较，401+`WWW-Authenticate`）、HTTP 全局限速（默认 600 次/60s，`--http-rate-limit`/`--http-rate-window`）与路由桶限速（`--http-route-limits`，桶 run/scan/generate/task/tools/read，429+`Retry-After`）、TLS（`--tls-cert`/`--tls-key` 启用 HTTPS）；新增 `policyguard_agent/serve_guard.py` 与 `tests/test_serve_guard.py`（9 项）；`pg_monitor` 新增 `servePolicy` 快照；版本 0.7.0；Agent 全量 pytest **273 passed, 3 skipped**。

补充（同日九轮·清理优化）：抽取共享 `policyguard_agent/multipart.py`（`iter_parts`/`parse_multipart`/`parse_multipart_lists`），`local_api.py` 与 `stub.py` 复用同一实现（删除两份重复的 multipart 解析）；`cli.py` 抽取 `_task_options()` 去重 `run/resume` 与 `serve` 的重复选项；删除未使用的 `policyguard_engine/exporters/`（docx 导出仅保留给测试/脚本，引擎模块 38 → 36）及未用的 `import re`；`local_workflow.py` 去掉未用的 `REPORT_FILENAME` 再导出，`local_api.py` 直连 `patch_reports`；`tools.validator_path` 改为私有 `_valid_route_path`；修复 `_get_code` 死分支。版本 0.7.1；Agent 全量 pytest 仍 **273 passed, 3 skipped**。

补充（同日十轮·错误处理与日志规范）：新增 `policyguard_agent/logging_setup.py`（`configure_logging`：`PG_AGENT_LOG_LEVEL` 默认 WARNING、`PG_AGENT_LOG_FILE`、`PG_AGENT_LOG_FORMAT=text|json`；`_RedactingFilter` 对 `PG_AGENT_TOKEN/PG_PROXY_TOKEN/PG_AGENT_LLM_API_KEY/PG_AGENT_SERVE_TOKEN` 值与 `Bearer <token>` 脱敏；幂等 handler 替换）；`cli.main` 重构为 `_dispatch` + 统一错误处理（`错误：...` 无 traceback；退出码 0/1/2/130；`PG_AGENT_DEBUG=1` 重抛；`PG_AGENT_LOG_LEVEL=DEBUG` 记录堆栈）；`PackageError` 归为 `ValueError` 子类；orchestrator/local_engine/local_api/gateway/mcp_server/brain 接入 `logging.getLogger(__name__)`（run 生命周期、重试、401/429、未预期异常、上游错误、MCP 内部错误、LLM 审核失败）；新增 `tests/test_logging_errors.py`（10 项）；版本 0.8.0；Agent 全量 pytest **283 passed, 3 skipped**。

补充（同日十一轮·类型检查）：为 `policyguard_agent/` 补全全部 type hints 并开启 **mypy strict**——新增 `policyguard_agent/type_aliases.py`（`JsonDict = dict[str, Any]`），为 26 个模块补齐函数/方法/回调参数与返回值注解（`client/local_engine/local_workflow/monitor/mcp_server/models/orchestrator/local_api/gateway/stub/tools/tool_policy/serve_guard/logging_setup/brain/config/errors/ledger/package/report/scan/multipart/demo` 等），修复 `self.server.state`/`_ledger` 可空、字节 host 插值、`body` 重定义、`no-any-return` 等问题；`pyproject.toml` 新增 `[tool.mypy]`（`strict = true`、`files = ["policyguard_agent"]`、`ignore_missing_imports = true`，`[[tool.mypy.overrides]] policyguard_engine.*` 设 `follow_imports = "skip"`），`dev` 依赖加入 `mypy>=1.10`；CI Linux 任务新增 `python -m mypy` 步骤；`.venv/bin/python -m mypy` **Success: no issues found in 26 source files**（mypy 2.5.0）；版本 0.9.0；Agent 全量 pytest 仍 **283 passed, 3 skipped**。

补充（同日十二轮·运维自检）：新增 `pg-agent doctor`（只读环境自检）——检查 Python ≥ 3.11、vendored 引擎规则文件 `scanning.yml`、`semgrep-core` 可用性（缺失为 warn，不影响已确认缺陷的 `run`）、`local` 模式引擎数据目录可写性与 `integration.sqlite3` 只读可打开、输出目录可写性、服务探活（`--no-service` 跳过；`local` 模式直接 ok）；报告含 `agentVersion/engineVersion/engine/ok/summary/checks/toolPolicy/servePolicy`，支持 `--json` 与文本输出，存在 `fail` 时退出码 1；新增 `policyguard_agent/doctor.py` 与 `tests/test_doctor.py`（9 项）；CI 三平台离线包冒烟新增 `run.sh/run.cmd doctor --engine local --no-service`；版本 0.10.0；Agent 全量 pytest **292 passed, 3 skipped**；mypy strict 27 个源文件 0 错误。

补充（同日十二轮补丁）：修复 `pg-agent serve` 在拒绝未读取请求体的 POST（例如错误 Content-Type）时的连接关闭逻辑——请求体 ≤ 1MB 时先排空再返回 400/401 等并带 `Connection: close`，避免 Windows 客户端读取响应时出现 `httpx.ReadError: [WinError 10053]`（v0.10.0 Windows CI 偶发失败）；版本 0.10.1；Agent 全量 pytest 仍 **292 passed, 3 skipped**；CI（Linux/Windows/macOS）恢复全绿。

补充（同日十三轮·运维 CLI）：新增 `pg-agent runs`（只读运行历史，按时间倒序、`--project-id` 过滤、`--limit`、`--json` 与文本输出）、`pg-agent report`（单次运行报告：`--run-dir`/`--run-id`、`--no-markdown`、`--markdown-out` 导出 Markdown、`--json` 或文本摘要，复用 `monitor.run_report`）、`pg-agent prune`（默认预演不删除；仅扫描含 `run_summary.json` 的非符号链接目录，保留最近 `--keep N` 个，可按 `--older-than N` 天过滤，加 `--apply` 才真正 `rmtree`；返回候选/已删/释放字节/错误，删除失败退出码 1；不触碰 `api/` 等其他目录）；新增 `policyguard_agent/ops.py` 与 `tests/test_ops.py`（8 项）；CI 三平台离线包冒烟新增 `run.sh/run.cmd runs`；版本 0.11.0；Agent 全量 pytest **300 passed, 3 skipped**；mypy strict 28 个源文件 0 错误。

补充（同日十四轮·扩样回归）：三条冻结链路扩样并复验——`samples/scanning_cases` 278 → **298**（新增 `expansion_2026_12_18` 20 例：Python/Java/JavaScript/TypeScript/PHP 各 2 正例 + 2 安全对照，标签在观察当前引擎前按声明规则/sanitizer 面编写）；`samples/vulns` 119 → **131**（新增 `VULN-2026-0120`~`0131`，含必需/禁止策略类型与 Host/路径期望）；`samples/policy_cases` 101 → **113**（新增 `expansion_case_01`~`12`，显式完整性问题/冲突期望）；样本同步到 `policyguard-agent/tests/engine/data/samples/`，新增 `tests/engine/test_expansion_samples.py`（4 项）。0.5.7 引擎复跑：`run_scan_eval.py` **298/298 完成、0 引擎错误、298/298 精确一致**（支持面 269：166 TP/0 FP/0 FN/131 TN；全部 298：182 TP/0 FP/0 FN/144 TN，精确率/召回率/一致率 100%；新增 split 20/20；50 份说明 25 识别/25 佐证/0 新增）；`run_eval.py` 生成 **131/131**、校验 **113/113**、类型 8/8；历史 0.3.0 报告（170 TP/1 FP/2 FN）原样保留且未改历史标签；系统 pytest **205 passed, 2 warnings**，Agent pytest **304 passed, 3 skipped**，mypy strict 28 文件 0 错误。新增报告 `reports/scanning-acceptance-0.5.7-expansion-2026-12-18.json`、`reports/evaluation-0.5.7-expansion-2026-12-18.json` 与 `policyguard-agent/docs/agent_expanded_samples_2026-12-18.md`；旧 `run_workflow_eval.py`（0.3.0 契约）未适配 0.5.7，未计入通过项。版本 0.12.0。

补充（同日十五轮·工作流评估适配 0.5.7）：将 `eval/run_workflow_eval.py` 与 `samples/workflow_cases/manifest.json` 从 0.3.0 契约适配到 0.5.7——源码上传附代码说明文件（说明位置线索产生 1 条 description 来源候选）、显式 `auto_generate=false` 修订流程、缺路由先生成带 pending 路由的 TEMPLATE 修订再覆盖、含凭据/路径的非法目标回退占位目标（`https://unbound.invalid`）、同路由同方法多候选组合校验 `REDUNDANT` 且不提供合并包下载、包内校验改为 0.5.7 中文清单/策略文件名，并保留历史 15 场景、新增第 16 个场景 `expansion_python_ssrf_update`；`run_workflow_eval.py` **16/16 通过**（报告 `policy-guard-0.5.7/reports/workflow-acceptance-0.5.7-expansion-2026-12-18.json`）；manifest 同步到 Agent 测试数据并加入 `test_expansion_samples.py` 断言；版本 0.13.0。

补充（同日十六轮·真实源码子集抽测）：对 `vuln_sources_300`（15 类 × 20 个真实 CVE/OSS-Fuzz 源码快照，300/300 清单状态 ok，9,296.8 MB / 669,392 文件）做全量盘点与确定性 32 例子集抽测：269/300（89.7%）含至少 1 个受支持扩展名文件（受支持文件 245,454 个 / 1,805.3 MB），31/300 无受支持文件；受支持文件数 ≥100 的样本 144 个（48%）；至少含 1 个受支持文件的样本语言分布 JS 175 / Java 98 / Python 95 / C 50 / TS 42 / PHP 10。子集 = 15 类最小非零样本 + 14 个 medium（20–80 文件最小；类别 01 最小非零即 43 文件无重复 medium）+ 3 个规模探针（83/150/329 文件），共 32 例 / 1,163 受支持文件；用 vendored 0.5.7 `scan_directory` source-only（semgrep-core 1.182.1，无说明提示、不执行源码、60 s 预算）实测：**completed 24（75%）、partial 5、error 3（均 `scan_timeout`，0 崩溃）**，耗时合计 414 s / 中位 4.15 s；候选发现 7 条 / 2 样本（`use_after_free` 6：01-008 libjpeg-turbo `tjbench.c`/`tjunittest.c`；`sensitive_data_exposure` 1：14-017 backintime `common/sshtools.py:272`；全部 `bounded-category-semantics`，Semgrep taint 0 命中），0/7 落在修复提交改动文件（`git diff parent..fix` 弱启发式，非准确率评估）；超时样本 03-017 totaljs/framework（58 JS）、15-017 lodash（26 JS）、13-018 parse-server（329 JS），partial 原因含 per-file Semgrep Timeout/Too many matches/Python 语法解析提示；新增 `scripts/sample_vuln_sources.py` 与 `docs/agent_vuln_sources_300_subset_2026-12-18.md`(+`.json`)，并同步修正 Windows 离线包脚本文档滞后说明；版本 0.14.0。

补充（同日十七轮·mypy strict 扩展到 vendored engine）：移除 `pyproject.toml` 中 `[[tool.mypy.overrides]] policyguard_engine.* follow_imports = "skip"`，`[tool.mypy] files` 扩展为 `["policyguard_agent", "policyguard_engine"]`；新增 `policyguard_engine/type_aliases.py`（`JsonDict`），为 vendored engine 39 个源文件补齐类型（integration_store/integration_results/integration_projects/defect_adapter/finding_labels/finding_generation/generator/validator/integrity/conflict/code_workflow/patch_reports/deployment_instructions/upload_contract/http_scope/target_binding/models.integration/renderers/scanning.*）；修复真实类型边界（validator 缺失 value 时覆盖判断返回 None、CIDR 网段 IPv4/IPv6 收窄与缺失值、`ast.AnnAssign` 无值跳过、`ast.Dict` 过滤 None key、description hints/扫描日志类型、`protection_history` 生成时间回退等）；`policyguard_agent/tools.py` 移除因 engine 变具体类型而冗余的 cast；`.venv/bin/python -m mypy` **Success: no issues found in 67 source files**（agent 28 + engine 39）；Agent 全量 pytest **304 passed, 3 skipped**；版本 0.15.0。


补充（同日十八轮·扫描器批量化与复测）：`policyguard_engine/scanning/scanner.py` 与系统 `app/scanning/scanner.py` 同步改造——把全部受支持文件按语言构造为 semgrep-core Targets JSON（`["Targets", [["CodeTarget", {path:{fpath,ppath}, analyzer:language, products:["sast"]}], ...]]`），单次 `-targets` 调用替代逐文件 `-lang` 启动，`-j = min(4, CPU 数)`，移除 `_batches`；新增混合语言项目单次调用回归测试（Agent 305 passed/3 skipped，系统 206 passed/1 warning）；mypy strict 67 源文件 0 错误；评估报告重新生成（扫描仍 298/298 精确一致），298 例扫描评估耗时约 8 分钟→约 78 秒；`vuln_sources_300` 32 例子集复测 completed 24 / partial 8 / error 0（原 24 / 5 / 3 scan_timeout），耗时 414.0s→166.8s、中位 4.15s→0.43s，候选仍 7 条/2 样本，更新 `docs/agent_vuln_sources_300_subset_2026-12-18.md`(json)；版本 0.16.0。

补充（同日十九轮·Go 规则补强与真实源码评估基线）：`rules/scanning.yml`（系统与 vendored `assets/rules/scanning.yml` 同步）新增 5 条 Go taint 规则（`policy-guard.go.sql_injection/rce/ssrf/path_traversal/xss`，规则 23→28）：source 覆盖 net/http（`r.URL.Query().Get`/`FormValue`/`PostFormValue`/`Header.Get`/`PathValue`）与 Gin/Echo 常见调用（`c.Query`/`PostForm`/`QueryParam`/`Param`/`FormValue`/`GetHeader`/`DefaultQuery`，receiver 正则 `c|ctx|e|context`）；sink 覆盖 database/sql/GORM（Query/QueryContext/QueryRow*/Exec*/Raw/Where，$DB 正则含 db/tx/conn/stmt/database/repo/store）、exec.Command/CommandContext/syscall.Exec、http.Get/Post/Head/NewRequest*/NewRequestWithContext、os.Open/OpenFile/ReadFile/Create/ioutil.*/http.ServeFile、fmt.Fprintf/Fprint/io.WriteString/ResponseWriter.Write；sanitizer 含 filepath.Base/path.Base/html.EscapeString/template.HTMLEscapeString/JSEscapeString/URLQueryEscaper；扫描器/上传契约/说明正则/静态页 accept 扩展名新增 `.go`；新增 `go_support_2026_12_18` 12 个 Go 扫描案例（6 正例+6 安全对照，manifest 298→310 例、支持面 269→281），同步 agent 测试数据并新增 Go frozen-label 测试；系统/agent 混合语言单次调用测试加入 Go；0.5.7 复跑扫描 310/310 精确一致（支持面 281 例 172 TP/0 FP/0 FN/137 TN，全部 310 例 188 TP/0 FP/0 FN/150 TN，Go split 12/12），生成 131/131、校验 113/113、工作流 16/16；`vuln_sources_300` 支持文件覆盖 269/300→295/300（含 Go 64 例）；`scripts/sample_vuln_sources.py` 增加 `.go`、`--ref parent`（临时 git worktree 扫修复前快照）与 fix-diff 文件/旧行/±3 行命中指标；真实源码评估基线（32 例含 7 Go 样本）：completed 28 / partial 4 / error 0，耗时合计 63.9s、中位 0.51s，9 条候选（use_after_free 6、xss 2[Go, oauth2-proxy 测试文件]、sensitive_data_exposure 1），修复改动文件命中 1/32、旧行精确/±3 行命中 0/9（弱启发式非准确率），报告 `docs/agent_real_source_baseline_2026-12-18.md`(+json)；Agent pytest 306 passed/3 skipped、系统 pytest 206 passed/1 warning、mypy 67 文件 0 错误；版本 0.17.0。

补充（同日二十轮·扫描预算可配置与 partial 诊断）：`policyguard_engine/scanning/scanner.py` 与系统 `app/scanning/scanner.py` 同步新增 `scan_budget()` 与 `ScanBudget` 预算（`timeout_seconds`/`rule_timeout_seconds`/`max_file_bytes`/`max_findings`/`jobs`/`memory_mb`/`max_match_per_file`），支持 per-call `budget` 覆盖与环境变量 `POLICY_GUARD_SCAN_TIMEOUT`/`RULE_TIMEOUT`/`MAX_FILE_BYTES`/`JOBS`/`MEMORY_MB`/`MAX_MATCH_PER_FILE`/`MAX_FINDINGS`（兼容 `PG_AGENT_SCAN_*` 别名）；扫描结果新增 `diagnostics`（`partial`、`issue_counts`、`issues`≤100、`issues_truncated`、`budget`），细分 `skipped_large_file`/`skipped_unreadable`/`python_parse_error`/`semgrep_timeout`/`semgrep_too_many_matches`/`semgrep_out_of_memory`/`semgrep_parse_error`/`semgrep_error`/`findings_truncated`/`analysis_matches_truncated`/`description_hints_truncated`，状态 partial 由诊断问题驱动；`policyguard_agent/scan.py` 透传 budget；`pg-agent scan` 新增 `--scan-timeout`/`--scan-rule-timeout`/`--scan-max-file-mb`/`--scan-jobs`/`--scan-max-findings`/`--scan-memory-mb` 并在文本输出显示部分完成诊断；MCP `pg_scan_source` 新增预算参数并返回 `diagnostics`；`POST /api/v1/scan` 支持 `scan_timeout`/`scan_rule_timeout`/`scan_max_file_bytes`/`scan_jobs`/`scan_max_findings`/`scan_memory_mb` 表单字段；`scanning/__init__.py` 导出 `scan_budget`；新增 12 项测试（预算 env/override、`skipped_large_file`、`findings_truncated`、错误分类、CLI/MCP/本地 API 透传）；系统 pytest 210 passed/1 warning、Agent pytest 314 passed/3 skipped、mypy 67 文件 0 错误；310 例扫描评估仍 310/310 精确一致、工作流 16/16；版本 0.18.0。

补充（同日二十一轮·评估与策略类型接口迁移）：将原系统 `/api/v1/evaluate` 与 `/api/v1/strategy-types` 迁移到 Agent——vendored 引擎新增 `policyguard_engine/core/evaluator.py`（`evaluate_generation`/`evaluate_checks`/`run_evaluation`，与原系统同口径）；原系统固化样本（`samples/vulns` 131 条 + `samples/policy_cases` 113 个 JSON，共 244 文件）随 wheel 打包到 `policyguard_engine/assets/samples/`（`pyproject.toml` package-data 增补，可用 `POLICY_GUARD_EVAL_SAMPLES`/`PG_AGENT_EVAL_SAMPLES` 覆盖目录）；新增 `policyguard_agent/evaluation.py`（`strategy_types`/`evaluate_samples(summary_only)`）；本地 HTTP API 新增 `GET /api/v1/strategy-types`（read 桶）与 `POST /api/v1/evaluate`（generate 桶）；MCP 新增 `pg_strategy_types`/`pg_evaluate`（scope `read`，工具共 **19** 个）；CLI 新增 `pg-agent strategy-types` 与 `pg-agent evaluate [--summary-only] [--json]`（文本输出策略生成率/校验准确率/类型覆盖）；新增 `tests/test_evaluation.py`（7 项：汇总 131/131 生成率 1.0、113/113 校验准确率 1.0、类型覆盖 8/8、完整 details、缺失样本报错、HTTP 路由与限速桶、MCP 工具、CLI）；CI 三平台与 Release 离线包冒烟新增死代理环境 `evaluate --summary-only --json` 与 `strategy-types` 校验；本机 wheel 构建检查确认包含 244 个样本文件；系统 pytest 210 passed/1 warning、Agent pytest 321 passed/3 skipped、mypy strict 69 文件 0 错误；版本 0.19.0。

补充（同日二十二轮·策略 Word 导出迁移）：将原系统 `POST /api/v1/policies/export` 迁移到 Agent——vendored 引擎恢复 `policyguard_engine/exporters/`（`docx.py` 按 0.5.7 结构生成五章报告：漏洞信息、临时防护策略建议、防护配置建议、完整性检查结果、冲突检查结果；宋体/Consolas 字体、表格与代码块，mypy strict 类型化）；新增 `policyguard_agent/policies.py`（`build_policy_docx`/`export_policy`：校验 `targets`（默认 `abstract`，`all` 展开四类）与 `existing_rules`，生成策略+校验+渲染并返回 `policyId/filename/mediaType/targets/ruleCount/integrityPassed/conflictFree/sizeBytes/sha256` 元数据）；本地 HTTP 新增 `POST /api/v1/policies/export`（与 0.5.7 相同请求体与响应头：`application/vnd.openxmlformats-officedocument.wordprocessingml.document`、`Content-Disposition: attachment; filename="report.docx"; filename*=UTF-8''POL-<vuln_id>-防护策略与校验报告.docx`，非法请求 422，限速桶 `generate`）；MCP 新增 `pg_export_policy`（scope `read`，可 `out_path` 或默认工作目录 `exports/`，`include_base64` 可选，工具共 **20** 个）；CLI 新增 `pg-agent export-docx --vuln <json> [--out FILE] [--targets all|abstract,...] [--existing-rules FILE] [--json]`；`python-docx>=1.1` 升为运行时依赖并加入 `build_offline_bundle.sh/.ps1` 依赖下载（含 lxml 传递依赖）；新增 `tests/test_policy_export.py`（6 项：默认/all 目标 docx 内容与元数据、非法载荷、写文件与 base64、本地 API 路由/响应头/422、MCP 工具、CLI）；CI 三平台与 Release 离线包冒烟新增死代理环境 `export-docx --targets all --json` 校验；系统 pytest 210 passed/1 warning（系统未改动）、Agent pytest 327 passed/3 skipped、mypy strict 72 文件 0 错误；版本 0.20.0。

补充（同日二十三轮·策略生成与校验端点迁移）：将原系统 `POST /api/v1/policies/generate` 与 `POST /api/v1/policies/validate` 迁移到本地 HTTP API——`policyguard_agent/policies.py` 新增 `generate_policy_document`（`GenerateRequest` → `{policy, validation, rendered}`，`targets` 默认 `["abstract"]`、`all` 展开四类、支持 `existing_rules`）与 `validate_policy_document`（`ValidateRequest` → `ValidationReport`，`vuln` 可选、支持 `existing_rules`），复用 vuln/targets/existing_rules 解析；`POST /api/v1/policies/generate` 与 `POST /api/v1/policies/validate` 非法请求 422、限速桶 `generate`；与系统同输入端点输出对比一致（generate 默认/all 与 validate 干净策略/case02/case06 仅生成时间/到期时间戳不同）；新增 `tests/test_policies_endpoints.py`（4 项：默认/all/子集目标生成与渲染内容、参数校验 422、金标准 TTL_MISSING/CONTRADICT 校验与干净策略回环、限速桶）；MCP `pg_generate_policy`/`pg_validate_policy` 与 `/api/v1/tools/*` 保持可用；至此 0.5.7 除登录/管理后台/静态 UI 外的 `/api/v1` 路由全部迁移到 Agent；系统 pytest 210 passed/1 warning（系统未改动）、Agent pytest 331 passed/3 skipped、mypy strict 72 文件 0 错误；版本 0.21.0。

补充（同日二十四轮·真实源码泛化增强）：为提升真实源码泛化，扫描器新增 C++（`.cpp/.cc/.cxx/.hpp/.hh/.h`→`cpp`）、Rust（`.rs`→`rust`）、C#（`.cs`→`csharp`）语言支持，并同步 `code_workflow.SOURCE_EXTENSIONS`、上传契约/说明位置正则、系统静态页 accept 与 `scripts/sample_vuln_sources.py`；规则 28→**40**（系统与 vendored `rules/scanning.yml` 同步新增 12 条 taint 规则：C++ sql/rce/path_traversal，Rust sql/rce/path_traversal/ssrf，C# sql/rce/path_traversal/ssrf/xss，全部为有界候选规则）；新增扫描默认排除测试目录/测试文件（`test/tests/__tests__/spec/specs/testdata/test_data/fixtures/autotests` 与 `test_*`、`*_test.go`、`*.test.js`、`*Test.java`、`conftest.py` 等），并有 `include_tests` 预算开关（`POLICY_GUARD_SCAN_INCLUDE_TESTS`/`PG_AGENT_SCAN_INCLUDE_TESTS`、CLI `--include-tests`、MCP `pg_scan_source.include_tests`、HTTP `scan_include_tests`）；`max_match_per_file` 默认 100→**1000**；类别语义补强 Go `InsecureSkipVerify`→`insecure_tls`、PHP 直接 `unserialize($_GET/...)`→`deserialization`/`CURLOPT_SSL_VERIFYPEER|VERIFYHOST` 关闭→`insecure_tls`/敏感函数内 `rand/mt_rand`→`weak_randomness`、JS/TS `rejectUnauthorized: false`/`NODE_TLS_REJECT_UNAUTHORIZED=0`→`insecure_tls`；C++ 不启用 C 线性 free 后使用分析（真实 C++ 分支误报高）。全语料 `vuln_sources_300` 覆盖 295/300→**300/300**（313,169 受支持文件 / 2,573.2 MB，支持 10 类语言）；`sample_vuln_sources.py` 新增 `--select-from`（复用既有样本队列与角色）与 `--sample-ids`；同 32 例队列 parent 快照复测 completed **31/32**（旧 28/32）、partial 1（harfbuzz C++ 头文件 PartialParsing）、error 0，耗时 54.8s，11 条候选（`use_after_free` 6、`insecure_tls` 4[Go oauth2-proxy，2 条位于修复改动文件]、`sensitive_data_exposure` 1），旧行命中 0（弱启发式非准确率）；5 例原零支持样本（KDE C++、3 Rust、1 C#）探针 4 completed / 1 partial（>2 MiB 文件跳过）；310 例冻结合成样本仍 **310/310 精确一致**；新增 3 项引擎测试与 2 项本地扫描切换测试（`tests/engine/test_scanning.py`、`tests/test_scanning.py`、`tests/test_local_scan.py`）；报告 `docs/agent_real_source_baseline_expanded_2026-12-18.md`(+`.json`)、`docs/agent_real_source_language_probe_2026-12-19.json`；系统 pytest 213 passed/1 warning、Agent pytest 336 passed/3 skipped、mypy strict 72 文件 0 错误；版本 0.22.0。

补充（同日二十五轮·统一策略能力面）：将策略生成/校验/渲染统一到 `policyguard_agent/policies.py` 共享实现——`generate_policy_document(payload, ttl_hours=None)`（0.5.7 `/api/v1/policies/generate` 契约，`targets` 默认 `["abstract"]`、`all` 展开四类、支持 `existing_rules`；`ttl_hours` 为 MCP/CLI 扩展，在校验与渲染前生效，HTTP 契约不变）、`validate_policy_document`、`render_policy_document`；本地 HTTP `/api/v1/policies/generate|validate` 与 MCP `pg_generate_policy`/`pg_validate_policy`/`pg_render_policy`、CLI 共用同一实现。MCP `pg_generate_policy` 新增 `targets`/`existing_rules` 与 `ttl_hours`（默认 `targets=["all"]` 与返回字段 `policy/validation/integrityPassed/conflictFree/rendered` 保持向后兼容），`pg_validate_policy` 新增 `vuln_path` 与 `existing_rules`。CLI 新增 `pg-agent generate --vuln <json> [--targets all|abstract,...] [--existing-rules FILE] [--ttl-hours N] [--out FILE] [--policy-out FILE] [--json]`（`--out` 写完整 `{policy, validation, rendered}` 文档，`--policy-out` 写 Policy IR 可直接链入 validate/render）、`pg-agent validate --policy <json> [--vuln <json>] [--existing-rules FILE] [--json]`（完整性或冲突问题存在时退出码 1）、`pg-agent render --policy <json> --target abstract|modsecurity|openrasp|apisix [--out FILE] [--json]`；新增 `tests/test_policy_cli.py`（4 项：默认/子集目标与错误码、validate 退出码与金标准案例、render 四类目标输出、MCP 与 CLI 共享文档一致）并扩展 `tests/test_mcp_policy_tools.py`（7 项）；CI 三平台与 Release 离线包冒烟新增死代理环境 `generate/validate/render` 链路校验；根 README、Agent README 与 `docs/本地引擎与离线部署.md` 同步更新；系统未改动，系统 pytest 213 passed/1 warning、Agent pytest 341 passed/3 skipped、mypy strict 72 文件 0 错误；版本 0.23.0。

补充（同日二十六轮·系统保留前后端、核心算法替换为智能体第一增量）：按“系统保留后端与前端，仅核心算法替换为智能体”的边界落地第一增量（v0.24.0）。系统侧新增 `app/core/agent_core.py`：`POLICY_GUARD_CORE_BACKEND=agent`（默认 `builtin` 不变）+ `POLICY_GUARD_AGENT_URL`（可选 `POLICY_GUARD_AGENT_TOKEN`/`POLICY_GUARD_AGENT_ANALYZE_PATH`/`POLICY_GUARD_AGENT_TIMEOUT_SECONDS`/`POLICY_GUARD_AGENT_FALLBACK=builtin|none`）时，`app/core/finding_generation.py`（源码/JSON 上传修订与集成任务）与 `app/api/routes_generate.py`（`POST /api/v1/policies/generate`）把策略生成核心委托给 Agent 的 `POST /api/v1/analyze/policy`；系统仅采用返回 Policy 的 `rules`，强制覆盖身份/作用域/每条规则 TTL 并按路由重限定条件，之后照常做完整性/冲突校验、渲染、打包、报告与审批（前端与全部路由契约不变）；Agent 不可达/返回无效/未通过系统校验时按 `builtin` 回退内置算法或按 `none` 显式失败，条目 `strategy_analysis` 记录 `used/mode/model/rounds/agreement/explanation/error`。Agent 侧新增 `policyguard_agent/analysis.py` 与本地 HTTP `POST /api/v1/analyze/policy`（计入 `generate` 限速桶；参数/引擎错误 422 附 `code`）：每轮先建 0.5.7 引擎基线，`PG_AGENT_ANALYSIS_MODE=auto|engine|llm` 控制可选 OpenAI 兼容 LLM（`PG_AGENT_LLM_BASE_URL`/`PG_AGENT_LLM_MODEL`/`PG_AGENT_LLM_API_KEY`，本地 Ollama 或内网 API）策略提案与中文解释，`PG_AGENT_ANALYSIS_ROUNDS`/请求 `rounds`（1–5）按规则指纹多数表决（`agreement`/`stable`），提案须通过结构校验、基线路由重限定与 `validate_policy`（含已确认漏洞 PoC 覆盖度），否则丢弃；无有效提案但有解释时 `mode=llm-explanation` 沿用基线，全部失败 `mode=engine-fallback`（`fallback_reason`/`round_errors`）。新增 `tests/test_analysis.py`（11 项：引擎 parity、参数/引擎错误码、LLM 多数与围栏 JSON、校验门拒绝、解释-only、无效/HTTP 失败回退、mode/rounds 环境变量、API Key 透传、限速桶）、`tests/test_analysis_api.py`（3 项：本地 API、422/错误码、鉴权/限速桶）与系统 `tests/test_agent_core_backend.py`（8 项：默认 builtin 不变、Agent 策略采用、身份/作用域/TTL 强制对齐、不可达/无效/拒检的回退与严格失败、`/api/v1/policies/generate` 与 `create_revision` 端到端），真实跨进程联调 `pg-agent serve --engine local` ← 系统 `generate_finding` 通过（`strategy_analysis.used=true`、`mode=engine`、`policy_id=POL-VULN-2026-0001`）；新增文档 `policyguard-agent/docs/系统智能体核心算法对接.md`，根/Agent/系统 README、`docs/本地引擎与离线部署.md` 与 `验收说明.md`（保 CRLF）同步；系统 pytest 221 passed/1 warning、Agent pytest 355 passed/3 skipped、mypy strict 73 文件 0 错误；版本 0.24.0。

补充（同日二十七轮·前端展示智能体标记与 strategy_analysis）：系统前端 `app/static/app.js`、`index.html`、`app.css` 在不改变页面结构、路由与接口契约的前提下展示策略分析来源：发现列表（步骤 2）每条发现下加来源徽标（`内置规则引擎` / `智能体 · LLM 提案` / `智能体 · LLM 解释` / `智能体 · 规则基线` / `智能体 · 回退基线` / `智能体回退 · 内置`，随 `generation.policies` 与重新生成的 `policies` 同步）；结果页（步骤 3）新增 `#engine-summary`（`renderEngineSummary`）汇总“智能体分析 N 项 / 智能体回退 M 项 / 内置规则引擎 K 项”与 LLM 参与项数，并在逐条交付行显示徽标；策略详情卡片新增 `strategy-analysis` 区块（`analysisBlock`）展示分析模式、策略来源（`0.5.7 规则引擎基线` / `LLM 提案` / `LLM 多轮多数`）、模型、多轮结果（轮数/有效/一致/是否稳定）、回退原因、回退错误、逐轮问题与策略解释（`explanation`，全部 textContent 安全渲染）。新增系统 `tests/test_frontend_analysis.py`（4 项：`#engine-summary` 容器、渲染函数与标签、后端 mode/fallback 覆盖、CSS 选择器）；用真实系统 + `pg-agent serve --engine local` + 假 OpenAI 兼容 LLM（2 轮多数）在浏览器实测：正常态页面显示“智能体分析 1 项”“策略来源：智能体分析 1 项（LLM 参与 1 项）”“智能体 · LLM 提案”“2 轮 · 有效 2 · 一致 2 · 稳定”及策略解释（针对代码块 app.py:11、接口 GET /demo/run），停掉 Agent 后回退态显示“智能体回退 1 项”“智能体回退 · 内置”“回退错误 AGENT_UNAVAILABLE：无法连接智能体核心算法服务…”，控制台无错误；边界：`防护报告.md` 与历史记录列表暂不含 `strategy_analysis`（ZIP 内 `防护策略.json` 随条目包含）。系统 pytest 225 passed/1 warning、Agent pytest 355 passed/3 skipped、mypy strict 73 文件 0 错误；版本 0.25.0。

补充（同日二十八轮·报告与历史记录写入 strategy_analysis）：系统与 vendored 引擎同步扩展 `patch_reports.markdown_report`——条目含 `strategy_analysis` 时在“完整性和冲突校验”前追加 `### 策略分析` 段（分析来源、分析模式、策略来源、模型、多轮结果 `N 轮 / 有效 X 轮 / 一致 Y 轮 / 稳定|未达严格过半`、回退原因、回退错误、逐轮问题、策略解释；覆盖单条缺陷、批次合并、修订报告、ZIP 内 `防护报告.md` 与集成任务报告）；`code_workflow.protection_history` 记录新增 `strategy_analysis` 字段（无则 `None`/`null`，`revisions` API `records` 携带）；前端历史表新增“分析来源”列（`historyAnalysisCell`/`analysisSummaryText`：徽标 + 模型/多轮/回退摘要 + 解释截断 60 字与 `title` 全文），`buildMarkdownReport` 客户端兜底预览同步输出“策略分析”小节；无 `strategy_analysis` 的内置结果报告与历史输出保持不变。新增系统 `tests/test_strategy_analysis_report.py`（5 项）与 Agent `tests/engine/test_strategy_analysis_report.py`（5 项）；浏览器实测（真实系统 + `pg-agent serve --engine local` + 假 OpenAI 兼容 LLM 2 轮多数）：服务端防护报告预览出现“策略分析”小节（`智能体 · LLM 提案（engine=agent）`、`LLM 多轮多数（llm-majority）`、`demo-llm`、`2 轮 / 有效 2 轮 / 一致 2 轮 / 稳定`、策略解释），历史表“分析来源”列显示“智能体 · LLM 提案”“demo-llm · 2 轮 / 一致 2（稳定）”“解释：智能体分析：针对代码块 app.py:11（接口 GET /demo/run…”，控制台无错误。系统 pytest 230 passed/1 warning、Agent pytest 360 passed/3 skipped、mypy strict 73 文件 0 错误；版本 0.26.0。

补充（同日二十九轮·真实本地模型多轮稳定性复验）：修复 `policyguard_agent/analysis.py::_extract_json`（单对象解析失败后用 `json.JSONDecoder.raw_decode` 顺序扫描并合并相邻 `{"explanation":...}`/`{"policy":...}` 对象），新增 `tests/test_analysis.py::test_llm_split_json_objects_are_merged`（`tests/test_analysis.py` 共 12 项）；新增 `scripts/verify_analysis_stability.py` 与复验报告 `docs/agent_local_llm_stability_2026-12-21.md`(+`.json`)。在 Apple Silicon 上用 `mlx-lm 0.32.2` + `mlx_lm.server` 本地运行 `Qwen2.5-3B-Instruct-4bit`（1,666.9 MB，temperature=0、max_tokens=1024、无出网）与 `Qwen2.5-0.5B-Instruct-4bit`（283.0 MB）：3B 6 用例（5 确认 + 1 演示草稿）× rounds=3 共 18 轮、469.77s（26.10s/轮）→ 有效提案轮 3/18，`llm` 1（`sql_injection_query` 3/3 `llm-majority`、规则 2→2 仅 `rasp_hook` 变化）、`llm-explanation` 3、`engine-fallback` 2，逐轮问题 `empty-response` 6/`invalid-policy` 3；对 `sql_injection_query` 追加 rounds=3（77.74s）与 rounds=5（128.23s），3 次独立调用（11 轮）规则指纹（`8b35c932118344ab`）与解释文本完全一致；0.5B rounds=3 三轮全 `empty-response` 回退（25.58s、8.53s/轮）。结论：对有效提案多轮/跨调用稳定性 100%，但 3B-4bit 提案覆盖率仅 1/6，其余由 0.5.7 规则引擎基线兜底；模型权重未入库，不构成生产质量承诺。系统 pytest 230 passed/1 warning、Agent pytest 361 passed/3 skipped、mypy strict 73 文件 0 错误；版本 0.27.0。

补充（同日三十轮·7B 本地模型复验与 LLM 超时可配置）：新增 `PG_AGENT_LLM_TIMEOUT_SECONDS`（默认 60，非法/≤0 按 60；7B 单轮约 57.79s，复验设 240）及 `tests/test_analysis.py::test_llm_timeout_env_default_and_override`（`tests/test_analysis.py` 共 13 项）。`mlx-community/Qwen2.5-7B-Instruct-4bit`（4,096.9 MB，下载 330.3s，temperature=0、max_tokens=1024）6 用例（5 确认 + 1 演示草稿）× rounds=3 共 18 轮、1,040.24s（57.79s/轮）→ 有效提案轮 **9/18（50%）**、提案覆盖率 **3/6（50%）**（3B 1/6、0.5B 0/6）；`llm` 3（`xss_reflected`/`rce_command`/`draft_demo_sql_injection` 各 3/3 `llm-majority`、`stable=true`）、`llm-explanation` 3（`sql_injection_query`/`ssrf_localhost`/`path_traversal` 各 3 轮 `invalid-policy` 沿用基线）、`engine-fallback` 0；`sql_injection_query` 在 3B 上通过校验而 7B 未通过。草稿用例追加 rounds=3（96.72s）与 rounds=5（218.04s）：每次调用内部 3/3、5/5 全一致，但 3 次独立调用规则指纹不同（`1bacb243a09ae34d`/`795667c45641817f`/`9d11ecda82d92422`，rounds=5 等于基线），解释有细微差异——单次调用内多轮一致≠跨调用稳定，校验门与基线兜底必须保留。报告 `docs/agent_local_llm_stability_2026-12-21.md`(+`.json`) §7；系统 pytest 230 passed/1 warning、Agent pytest 362 passed/3 skipped、mypy strict 73 文件 0 错误；版本 0.28.0。

补充（同日三十一轮·源码片段上下文增强）：系统新增 `app/core/source_context.py`（`POLICY_GUARD_SOURCE_CONTEXT=auto|on|off`，默认 auto 跟随 `POLICY_GUARD_CORE_BACKEND=agent`；命中行前后各 3 行、单行 ≤240 字、总计 ≤1200 字并带行号；校验相对路径/≤2 MiB/UTF-8，超界跳过）与 `tests/test_source_context.py`（5 项）；`/api/v1/code/scan` 在临时扫描目录内为源码 finding 附加 `source_context`，`defect_adapter.adapt_defect`（集成任务）同样按需附加；`finding_generation.generate_finding`/`agent_core.propose_finding_policy` 将 `source_context` 顶层随分析请求发送并随扫描记录/修订持久化（仅开启时，默认 builtin 不保留）。Agent `analysis.py` 接受 `source_context`（字符串或含 `code/file/line/start_line/end_line` 对象，code 截断 1600 字；兼容 finding 内 `source_context`/`code_context`），把 `related_locations`（≤6）与 `summary_trace`（≤8）写入提示词事实；提示词要求解释优先引用源码上下文行号与关键代码、说明规则针对的代码块/效果与验证边界，不编造未提供信息（说明由 220 字调整到 260 字）。新增 Agent `tests/test_analysis.py` 2 项（提示词含源码/调用链、finding 内上下文与非法值校验，共 15 项）；系统 pytest 235 passed/1 warning、Agent pytest 364 passed/3 skipped、mypy strict 73 文件 0 错误；版本 0.29.0。

补充（同日三十二轮·Windows 离线包 README 更新）：重写 `scripts/build_offline_bundle.ps1` 生成的 Windows 包内 `README_离线使用.md`（10 节：Windows 10/11 x64 与 64 位 Python 3.12/cp312 wheels 要求、离线 `install.ps1` 安装与 `health/doctor` 自检、常用命令与退出码、`serve` 本地 HTTP API（`--host/--api-token/--tls-cert/--tls-key`、`/api/v1/analyze/policy` 等端点）、MCP stdio、本地/内网 LLM（`PG_AGENT_ANALYSIS_MODE/ROUNDS`、`PG_AGENT_LLM_BASE_URL/MODEL/API_KEY/TIMEOUT_SECONDS`）、与 PolicyGuard 系统集成（`POLICY_GUARD_CORE_BACKEND=agent`/`POLICY_GUARD_AGENT_URL/TOKEN/FALLBACK/TIMEOUT_SECONDS/SOURCE_CONTEXT` 与跨机防火墙/TLS 提示）、数据目录/绑定/审批边界与 `source_context`、故障排查、离线包约束与 `-WithSemgrep [-PythonRuntime]` 重新构建）；`scripts/build_offline_bundle.sh` 生成的 Unix 包 README 增加“Windows 离线包部署”指引；修正 `docs/本地引擎与离线部署.md` 中 Windows 脚本“尚未实机验证”的过时说明（CI `windows-latest` 已验证）；同时修复模板中重复 here-string 终止符并校验 6 组 here-string 配对。代码未改，系统 pytest 235 passed/1 warning、Agent pytest 364 passed/3 skipped、mypy strict 73 文件 0 错误；版本 0.29.1。

补充（同日三十三轮·静态分析 vs 智能体对比脚本）：新增 `policyguard_agent/compare.py` 与 `scripts/compare_static_vs_agent.py`——同一输入分别跑 0.5.7 规则引擎基线（`generate_finding`）与 Agent `analyze_policy`（可选 LLM 提案/解释/校验门/多轮多数/回退），输出 JSON + Markdown 对比表（总览：耗时/耗时倍数/生成校验通过/与基线不同策略/模式与来源分布/stable/有效提案轮/解释/源码片段；逐例：静态规则数/校验/耗时 vs 智能体 mode/source/有效总轮/agreement/stable/规则数/校验/与基线相同/`changed_rule_ids`/耗时/`source_context`；策略解释摘录与自动结论）；支持默认 5 个内置确认样例、`--include-draft`（带合成 `source_context` 的演示草稿）、`--source-zip` 项目模式（内置扫描器扫描真实项目，逐 finding 生成 payload 并从 zip 安全提取 ±3 行/≤1200 字 `source_context`，`--target-base-url` 可配）；`--rounds 1-5`、`--base-url/--model`、未配置 LLM 时警告并仅走 engine 基线、空扫描仍输出合法报告。新增 `tests/test_compare.py`（4 项：假 LLM 双跑与 Markdown、静态基线确定性、zip 源码片段/项目 payload、空用例与非法 rounds）；CLI 冒烟（无 LLM 内置 3 例与 `--source-zip examples/demo_project/source.zip` 1 finding 带 source_context）通过；系统 pytest 235 passed/1 warning、Agent pytest 368 passed/3 skipped、mypy strict 74 文件 0 错误（Agent 32 + engine 42）；版本 0.30.0。

补充（同日三十四轮·对比脚本双真实样本）：`scripts/compare_static_vs_agent.py` 默认从内置样例切换为 `examples/compare_samples/samples.json` 的两个真实样本（取自 `vuln_sources_300` 修复前 parent 快照；固定时间戳/排序/0644 确定性 ZIP，记录 `archive_bytes`/`archive_sha256`，`examples/compare_samples/README.md` 说明来源、提交、构成、用法与告警）：`complex` = Apache Arrow OSS-Fuzz-28750（数据集 02-010，非 CVE；5,216 文件、9 种受支持语言 C++1,319/Java 691/Rust 286/Go 236/C# 232/Python 173/TypeScript 152/C 31/JavaScript 27、96 种扩展名、13 类格式；扫描 21 条候选→4 条 `path_traversal` 参与对比、17 条 `integer_overflow` 跳过；约 4–10 s，含 C++ `PartialParsing` 告警）；`concurrency` = Apache Tomcat CVE-2018-8037（数据集 14-002，类别“并发、时序与原子性”，高并发 Java 应用服务器，修复提交为 NioEndpoint/Nio2Endpoint 连接关闭跟踪与并发可见性修复；3,422 文件、Java 2,341、54 种扩展名、10 类格式；扫描 12 条候选→6 条 `xss` 参与对比、6 条 `integer_overflow` 跳过；约 17–28 s，含 6 条 `Timeout` 告警）。`project_cases` 仅将 0.5.7 `VULN_STRATEGY_MAP` 支持的发现纳入对比并记录 `findings_total`/`findings`/`findings_skipped_unsupported`/`skipped_types`；新增 `load_sample_manifest`/`select_samples`/`compare_project_samples`/`render_multi_markdown`（总体对比 + 每样本总体/逐例/解释/结论，含修复摘要、构成、跳过统计）；CLI 新增 `--sample all|complex|concurrency`、`--compare-samples-dir`；未配置 LLM 的 engine 模式不计 LLM 轮次；保留 `--cases`/`--include-draft`/`--source-zip` 兼容。`tests/test_compare.py` 扩至 8 项（清单加载/选择、未映射发现过滤、多样本聚合与多子图 Markdown、真实样本清单/SHA-256 校验 + 原 4 项）；CLI 冒烟：默认双样本无 LLM 10/10 静态与智能体基线校验通过、`source_context` 10/10，`--sample complex` 4 例，`--cases` 兼容正常；Agent pytest 372 passed/3 skipped，mypy strict 74 文件 0 错误；版本 0.31.0。

补充（同日三十五轮·无映射 finding 通用 draft 基线 + LLM）：Agent `analysis.py` 在 LLM 激活（`PG_AGENT_ANALYSIS_MODE=auto|llm` 且配置 `PG_AGENT_LLM_BASE_URL`/`PG_AGENT_LLM_MODEL`）时，对 `generate_finding` 返回 `UNSUPPORTED_VULNERABILITY` 的候选 finding（无 `VULN_STRATEGY_MAP` 映射，如 `integer_overflow`/`insecure_tls`）用 `make_draft_policy` + `scoped_conditions` + `validate_policy` 构造通用 draft 基线（`block_uri` 路由隔离 + `rasp_hook` 运行时检测点）后再交给 LLM 提案/解释/多轮多数/回退；提示词 facts 增加 `baseline_kind=generic-draft`/`baseline_note` 要求说明“通用缓解/隔离、非类型专用防护”；`analysis` 新增 `generic_baseline=true`，系统/引擎 `patch_reports.strategy_analysis_lines` 增加“基线类型：通用 draft…”行，前端策略分析区块/历史摘要/客户端 Markdown 预览同步显示“通用 draft（无专门映射）”；未配置 LLM、`PG_AGENT_ANALYSIS_MODE=engine`、已确认漏洞、无效 route/method 保持原错误码（`UNSUPPORTED_VULNERABILITY`/`INVALID_ROUTE`）。系统 `app/core/finding_generation.py` 在 `POLICY_GUARD_CORE_BACKEND=agent` 时放行无映射候选 finding 委托 Agent（builtin 后端行为不变；Agent 未启用 LLM/不可达/无效策略时失败 `UNSUPPORTED_VULNERABILITY`/`AGENT_INVALID_POLICY`，不回退内置通用策略，`strategy_analysis.used=false`/`fallback=none` 保留错误）。对比脚本 `project_cases`/`compare_project_samples` 新增 `include_unsupported`、CLI 新增 `--include-unmapped`（需 LLM；静态侧对无映射类型仍失败，Agent 侧走通用 draft 基线 + LLM，汇总新增 `generic_baseline_cases` 与 Markdown “通用 draft 基线（无策略映射）”行；默认仍只对比映射支持的发现：Arrow 4 例 / Tomcat 6 例）。新增测试：Agent `test_analysis.py` 3 项 + `test_analysis_api.py` 1 项 + `test_compare.py` 1 项（另扩展过滤测试）+ `tests/engine/test_strategy_analysis_report.py` 1 项；系统 `test_agent_core_backend.py` 3 项 + `test_strategy_analysis_report.py` 1 项；跨进程联调（假 LLM → `pg-agent serve --engine local` → 系统 `generate_finding`，`integer_overflow` finding）返回 success、`mode=llm-explanation`、`generic_baseline=true`、规则 `block_uri`+`rasp_hook`、校验通过，LLM 调用 2 次。Agent pytest 378 passed/3 skipped、系统 0.5.7 pytest 239 passed/1 warning、mypy strict 74 文件 0 错误；版本 0.32.0。

补充（同日三十六轮·Agent 并发扫描效率优化）：新增 `policyguard_agent/scan_scheduler.py`（进程级有界扫描调度器）并接入 `pg-agent serve` 的 `/api/v1/scan` 与 `/api/v1/code/scan`：默认最大并行扫描 `max(1, min(4, CPU//4))`（10 核=2），超出请求 FIFO 排队（默认 300s 超时，返回 503 `scan_queue_timeout`）；未显式配置 jobs 时自动 `CPU//max_concurrency`（≤4，10 核/2 并发=4），显式 `scan_jobs`/`POLICY_GUARD_SCAN_JOBS`/`PG_AGENT_SCAN_JOBS` 优先；新增 `PG_AGENT_SCAN_MAX_CONCURRENCY`/`PG_AGENT_SCAN_QUEUE_TIMEOUT` 与 CLI `--scan-max-concurrency/--scan-queue-timeout`，`GET /healthz` 增加 `scanScheduler` 快照（maxConcurrency/autoJobs/queueTimeoutSeconds/active/waiting/completed），`local_workflow.scan_code` 支持 `budget` 透传；优化 `category_analysis._python_findings` 热路径（延迟计算 `_request_names`/`_validated_names`、仅 `pickle.load(s)`/`re.*`/资金类调用做 request 参数污点遍历、预编译敏感日志正则），Arrow/Tomcat 发现与基线逐条一致（21/12），单次扫描 Arrow jobs=4 3.97s（前 4.06s）/jobs=1 6.07s（前 6.24s）、Tomcat jobs=4 16.75s（前 16.73s）/jobs=1 41.01s（前 40.55s）；8 并发默认调度器实测（无额外调参）Arrow 8 请求 39.35s / 8 成功有效 / jobs=4 / 峰值进程树 RSS 640.3MB（前默认 jobs=4 无调度 60.51s / 2104.8MB，jobs=1 44.31s），Tomcat 8 请求 123.41s / 8 成功有效 / 默认 60s 预算 / jobs=4 / 峰值 703.2MB（前默认 jobs=4 4 并发 0/4 超时、jobs=1 默认 0/8 超时；仅 jobs=1+timeout=240 时 116.54s 成功）；新增 `tests/test_scan_scheduler.py` 5 项并扩展 `tests/test_local_api.py` healthz `scanScheduler` 断言；Agent pytest 383 passed/3 skipped、mypy strict 75 文件 0 错误（Agent 33 + engine 42）；版本 0.33.0。

补充（同日三十七轮·DSH 调度层与 Agent 调度增强）：新增 `policyguard_agent/dsh.py`、`policyguard_agent/dsh_api.py` 与 CLI `pg-agent dsh`（HTTP 控制面 127.0.0.1:27090：`GET /healthz`、`/api/v1/dsh/tools|workers|tasks[/{id}]`、`POST /api/v1/dsh/tasks`（wait/idempotency_key/priority/timeout_seconds/wait_seconds）、`POST /api/v1/dsh/tasks/{id}/cancel`（已完成 409）、`POST /api/v1/analyze/policy` 原样透传代理）；SQLite 任务库（PENDING/RUNNING/SUCCESS/FAILED/CANCELED），`--max-tasks` 线程池（默认 4），按 worker `/healthz` 的 `scanScheduler.active+waiting` 最少负载健康路由，瞬时错误（429/5xx/传输/RateLimited/scan_timeout/scan_queue_timeout）重试并换 worker（默认 `--retries 2`）、终态不重试，`idempotency_key` 幂等，取消 PENDING/RUNNING（运行中尽力而为，条件更新保留 CANCELED），重启恢复 RUNNING→FAILED `DSH_RESTARTED`/PENDING 重新入队，`--api-token`/`--worker-token` Bearer；`pg-agent dsh-mcp` stdio MCP 代理 20 工具（每个 `tools/call` 独立线程提交并轮询，返回格式同 Agent MCP）。环境变量 `PG_AGENT_DSH_WORKERS/DB/MAX_TASKS/TASK_TIMEOUT/RETRIES/WORKER_TOKEN/API_TOKEN/ANALYSIS_TIMEOUT`、`PG_AGENT_DSH_URL/CLIENT_TIMEOUT`。Agent 侧增强：`PG_AGENT_INSTANCE_ID`/`--instance-id` → `/healthz.instanceId`；`X-Request-Id`/`X-DSH-Task-Id` 响应回显与透传；`PG_AGENT_LLM_PROFILES`（JSON 白名单 base_url/model/api_key/api_key_env）+ 请求 `llm_profile` 按任务选模型（未知 profile 422/ValueError，未指定沿用默认 env）。新增 `tests/test_dsh.py` 7 项、`test_analysis.py` +2（profile 路由/校验）、`test_local_api.py` +2（request-id 回显/instance-id env）；真实联调 2 个 Agent worker（agent-a/agent-b）→ DSH → `pg_strategy_types` 任务 SUCCESS、`pg_scan_source` Arrow 任务 SUCCESS（21 findings/2497 filesScanned）、幂等同 taskId、已完成 cancel 409、`/api/v1/analyze/policy` 代理 200（mode=engine、2 rules）、`dsh-mcp` initialize/tools/list/tools/call 正常（20 工具）；Agent pytest 394 passed/3 skipped、mypy strict 77 文件 0 错误（Agent 35 + engine 42）；文档 `docs/DSH调度层.md`；版本 0.34.0。

补充（同日三十八轮·新增 `pg_analyze_policy` MCP 工具）：`tools.py` 新增第 21 个 MCP 工具 `pg_analyze_policy`（`SCOPE_BY_TOOL` 为 `llm`；对应 `/api/v1/analyze/policy` 与 `analysis.analyze_policy`），参数可选 `kind`（finding/vulnerability，未提供按 finding/vuln 推断）、`scan`/`finding`/`vuln`/`override`/`ttl_hours`/`source_context`/`rounds`/`llm_profile`，返回 `{policy, analysis}`（0.5.7 基线 + 可选 LLM 提案/解释/多轮多数/回退；无映射 finding 在 LLM 激活时通用 draft 基线；未知 `llm_profile` 报错）；`ToolRegistry.call` 的 `ValueError` 错误保留 `AnalysisFailure.code`（如 `UNSUPPORTED_VULNERABILITY`）。`pg-agent mcp`（tools/list 21 个）、本地 HTTP `POST /api/v1/tools/pg_analyze_policy`、DSH `POST /api/v1/dsh/tasks`（tool=pg_analyze_policy）与 `pg-agent dsh-mcp` 自动暴露/转发。测试：`tests/test_tools.py` +2（finding→engine 2 规则/ttl48、vulnerability→`POL-VULN-2026-0001`、未知 profile、无映射 `UNSUPPORTED_VULNERABILITY` code；`llm_profile` 路由模型并返回 llm-explanation），`tests/test_mcp.py`/`tests/test_tool_policy.py`/`tests/test_dsh.py` 断言含新工具（21 项）。真实联调 `pg-agent serve --engine local` → `pg-agent dsh` → `pg-agent dsh-mcp`：tools/list 21 且含 `pg_analyze_policy`，DSH HTTP 任务与 MCP `tools/call` 均成功（mode=engine、rules block_uri+rasp_hook）。Agent pytest 396 passed/3 skipped、mypy strict 77 文件 0 错误；系统 0.5.7 239 passed/1 warning 不变；版本 0.35.0。

补充（同日三十九轮·环境配置文件自动加载）：新增 `policyguard_agent/env_file.py` 并在 `cli.main()` 启动时加载——`PG_AGENT_ENV_FILE` 指定或默认 `$XDG_CONFIG_HOME/policyguard/agent.env`（或 `~/.config/policyguard/agent.env`；Windows `%APPDATA%\PolicyGuard\agent.env`）；解析 `KEY=VALUE`（注释/export /单双引号），仅加载 `PG_AGENT_*`/`POLICY_GUARD_*`/`NO_PROXY/HTTP_PROXY/HTTPS_PROXY`（含小写），不覆盖已有进程环境变量；POSIX 权限含 group/other 位时警告 `chmod 600`；指定文件不存在警告跳过，格式错误退出码 2。固定 LLM 配置（如 `PG_AGENT_LLM_BASE_URL=https://api.deepseek.com/v1`、`PG_AGENT_LLM_MODEL=deepseek-flash`、`PG_AGENT_LLM_API_KEY`、`PG_AGENT_ANALYSIS_MODE/ROUNDS`、`NO_PROXY`、可选 `HTTPS_PROXY`）写入该文件一次后，`pg-agent serve/mcp/dsh/dsh-mcp` 等所有命令与 harness MCP 启动自动生效，无需反复输入 Key；新增 `examples/agent.env.example` 模板与 `tests/test_env_file.py` 6 项（解析/引号/注释/忽略非白名单/不覆盖已有 env、缺失或禁用文件、非法行/变量名、开放权限警告、cli.main 自动加载、XDG 默认路径）；Agent pytest 402 passed/3 skipped、mypy strict 78 文件 0 错误（Agent 36 + engine 42）；系统 0.5.7 239 passed/1 warning 不变；版本 0.36.0。

补充（同日四十轮·策略类型白名单与未知 rule.type 拦截）：Agent `analysis.py::_build_prompt` 要求 1 显式限定 `rule.type` 仅限内置 8 类策略类型（`block_ip`/`block_uri`/`param_validate`/`header_validate`/`rate_limit`/`rasp_hook`/`response_filter`/`allowlist`，动态取自 `STRATEGY_TYPES`，不得自造或使用未列出类型名），要求 3 说明未知 `rule.type` 会被校验门拒绝；Agent 与系统 0.5.7 的 `validator/integrity.py` `_check_rule_fields` 新增类型白名单校验（`rule.type not in STRATEGY_TYPES` → `SYNTAX_ERROR` `未知策略类型: <type>`，`validate_policy.integrity_passed=false`），`analysis._proposal_valid` 据此将 LLM 该轮记为 `invalid-policy` 并回退基线/仅解释，系统委托校验与 `pg_validate_policy` 同步拦截。新增测试：Agent `tests/test_analysis.py` 1 项（LLM 返回 `xss_param_sanitize` 提案被拒 → `llm-explanation`、`valid_rounds=0`、`round_errors=['invalid-policy']`、保留基线，提示词含 `rule.type 仅限内置策略类型` 与 8 类类型名）、Agent `tests/engine/test_acceptance.py` 1 项与系统 `tests/test_acceptance.py` 1 项（未知类型 → `SYNTAX_ERROR`）。真实 `deepseek-flash` 复验（env 文件配置）：XSS 1 轮 `param_validate`+`rasp_hook`（43.05s，valid 1/1）、3 轮 `param_validate`+`rasp_hook`（86.23s，valid 3/3，agreement 1，stable=false），无映射 `integer_overflow` 1 轮 `block_uri`+`rasp_hook`（5.94s，`generic_baseline=true`），均只含合法类型且通过校验；Agent pytest 404 passed/3 skipped、mypy strict 78 源文件 0 错误、系统 0.5.7 240 passed/1 warning；版本 0.37.0。

补充（同日四十一轮·LLM 配置自检命令 `pg-agent verify-llm`）：新增 `policyguard_agent/verify_llm.py` 与 CLI 子命令 `verify-llm [--rounds 1-5] [--case all|supported_xss|unmapped_integer_overflow] [--out FILE] [--json]`，把真实 DeepSeek 复验固化为官方能力：内置有映射 XSS（CookieExample.java:111）与无映射 `integer_overflow`（XByteBuffer.java:288）两个 finding，调用 `analyze_policy` 并断言 LLM 实际响应（`mode` 为 `llm`/`llm-explanation`，`engine-fallback` 记为 `llm-fallback` 失败）、全部策略 `rule.type` 属于 `STRATEGY_TYPES` 白名单（否则 `unknown-rule-type`）、无映射用例 `generic_baseline=true`（否则 `missing-generic-baseline`）；未配置 `PG_AGENT_LLM_BASE_URL/MODEL` 或 `PG_AGENT_ANALYSIS_MODE=engine` 直接报错；输出 JSON 报告（逐例耗时/mode/source/valid_rounds/stable/round_errors/rule_types/explanation，不含 API Key）与中文摘要，全部通过退出码 0、否则 1。新增 `tests/test_verify_llm.py` 6 项（假 OpenAI 兼容端点验证提示词 8 类类型名与 Authorization 透传、未知 `rule.type` 被校验门拒绝后仅解释回退基线、HTTP 500 回退 engine-fallback 判失败、返回策略含未知类型判失败、配置/rounds/case 校验、CLI 文本/JSON/--out/退出码）。真实 `deepseek-flash` 实测 `verify-llm --rounds 1 --json` 退出码 0：supported_xss 20.0s mode=llm `param_validate`+`rasp_hook` valid 1/1；unmapped_integer_overflow 2.0s mode=llm-explanation `block_uri`+`rasp_hook` generic_baseline=true valid 0/1。Agent pytest 410 passed/3 skipped、mypy strict 79 源文件 0 错误（Agent 37 + engine 42）、系统 0.5.7 240 passed/1 warning 不变；版本 0.38.0。

补充（同日四十二轮·harness/MCP 路径沙箱）：新增 `policyguard_agent/path_guard.py`（`parse_allowed_roots`/`PathGuard`/`PathNotAllowed`）与 `AgentConfig.allowed_roots`（读取 `PG_AGENT_ALLOWED_ROOTS`，os.pathsep 分隔多个根目录；`pg-agent mcp/serve --allowed-roots` 覆盖）。`ToolRegistry.call` 在调用工具前校验路径参数（`zip_path`/`source_path`/`vuln_path`/`defects_path`/`description_path`/`package_dir`/`run_dir`/`output_dir`/`dest_dir`/`out_path`/`defects_out`）以及隐式默认目录（`work_dir/packages`、`bindings_fragment.json`、`exports`、`config.output_dir`），`~`/相对路径/`..`/符号链接均先 `resolve` 再判定是否位于允许根目录内，越界返回 `PathNotAllowed`（`code=PATH_NOT_ALLOWED`）；未配置时保持原不受限行为。`pg_monitor`/`pg-agent doctor`/`/healthz` 增加 `pathSandbox: {enabled, allowedRoots}`；`examples/agent.env.example` 增加注释示例。新增 `tests/test_path_guard.py` 5 项（解析/前缀与 `..` 绕过拒绝/相对路径、`PG_AGENT_ALLOWED_ROOTS` 与 CLI 参数、允许与越界写、越界读/默认输出/zip 目录、未配置保持原行为）。Agent pytest 415 passed/3 skipped、mypy strict 80 源文件 0 错误（Agent 38 + engine 42）、系统 0.5.7 240 passed/1 warning 不变；版本 0.39.0。

补充（同日四十三轮·MCP HTTP 端点 `POST /mcp`）：`pg-agent serve` 新增无状态 HTTP MCP JSON-RPC 2.0 端点 `POST /mcp`（别名 `POST /api/v1/mcp`）：`mcp_server.process_message(registry, message)` 复用 `McpServer.handle`；请求体支持单条或批量数组，响应 initialize/ping/tools/list/tools/call（21 工具，content/structuredContent/isError 同 stdio 契约）/resources/list/prompts/list；通知消息返回 HTTP 202 空响应；`GET /mcp` 返回 405（Allow: POST）；`route_bucket` 将 `/mcp`、`/api/v1/mcp` 归入 `tools` 限速桶，继承 serve Bearer 鉴权、HTTP 路由限速、工具权限/限速与路径沙箱（越界 PATH_NOT_ALLOWED）。新增 `tests/test_mcp_http.py` 4 项（initialize/tools/list/tools/call/notification 202/别名/缺工具名 -32602/非法 JSON 400；批量含通知与空批量/非对象/未知方法 -32601/非法请求 -32600/GET 405；route_bucket+Bearer 401/200+tools=1 限速 429；pg_plan_binding 越界 PATH_NOT_ALLOWED）。Agent pytest 419 passed/3 skipped、mypy strict 80 源文件 0 错误（Agent 38 + engine 42）、系统 0.5.7 240 passed/1 warning 不变；版本 0.40.0。

补充（同日四十四轮·引擎/系统漂移检查与系统 validator 同步）：新增 `policyguard_agent/engine_drift.py` 与 `scripts/check_engine_drift.py`（`--json`/`--engine-root`/`--app-root`）——系统 `policy-guard-0.5.7/app/` 与 vendored `policyguard_engine/` 漂移检查：`registry.py`、`rules/scanning.yml`、244 个固化样本 SHA-256 一致；`core`/`models`/`renderers`/`scanning`/`exporters` 共享模块 AST 归一化（忽略导入/类型注解/文档字符串/无值注解）按顶层组件语义对比，`INTENTIONAL_DRIFT` 登记 37 项有意差异（本地 API 数据目录覆盖、内置样本/规则路径、系统 Agent 委托、引擎热路径优化等），未登记漂移退出码 1；CI Linux job 在 mypy 后新增 `Engine drift check` 步骤。同步系统 validator 漂移到引擎版本：`app/core/validator/integrity.py::_condition_holds` 新增空值保护与 text 归一化，`conflict.py::_condition_relation` 新增 CIDR None 值与 IPv4/IPv6 分支，避免空值覆盖检查/CIDR 冲突检查崩溃；系统 `tests/test_acceptance.py` +2（空值条件不崩溃、CIDR None 不崩溃）。新增 `tests/test_engine_drift.py` 3 项（真实仓库通过、归一化忽略导入/注解/文档字符串、合成资产与未登记语义漂移可检出）。Agent pytest 422 passed/3 skipped、mypy strict 81 源文件 0 错误（Agent 39 + engine 42）、系统 0.5.7 242 passed/1 warning；版本 0.41.0。

补充（同日四十五轮·MCP HTTP SSE 响应与 MCP 接入文档刷新）：`POST /mcp`（含 `/api/v1/mcp` 别名）在 `Accept` 仅含 `text/event-stream`（不含 `application/json`）时返回 `text/event-stream; charset=utf-8` SSE 响应（每条 JSON-RPC 响应一个 `event: message` / `data: <json>` 事件，`Cache-Control: no-cache`，写完即关闭）；`Accept` 同时含 `application/json` 时仍返回 JSON；通知消息仍返回 202 空响应；`GET /mcp` 仍 405。新增 `tests/test_mcp_http.py` 1 项（SSE 单条 ping、批量 2 事件、JSON 优先协商、通知 202、tools/call SSE 结果）。刷新过时文档：重写 `docs/mcp-setup.md` 为当前 0.42.0 口径（21 工具、stdio 本地引擎/远程、Qoder/Codex 配置、`agent.env`+`verify-llm`、HTTP `/mcp` JSON/SSE、DSH、验证命令与排错）；更新 `docs/qoder_policyguard_agent.md` 与 `docs/codex_policyguard_agent.md`（21 工具清单、`pg_run` 批量、`pg_scan_source` 候选、`pg_analyze_policy`/`pg_advise`、路径沙箱、`--engine local` 配置）；修正 `scripts/build_offline_bundle.ps1` 模板 20→21 工具。Agent pytest 423 passed/3 skipped、mypy strict 81 源文件 0 错误（Agent 39 + engine 42）、系统 0.5.7 242 passed/1 warning 不变；版本 0.42.0。

补充（同日四十六轮·真实 LLM 对比演示固化与多轮解释配对修复）：`scripts/compare_static_vs_agent.py` 启动调用 `load_env_file()`（自动读取 `PG_AGENT_ENV_FILE`/默认 `~/.config/policyguard/agent.env`，不覆盖已有 env）；修复 `analysis._llm_result`：存在有效提案时，解释优先取与最终多数/唯一提案同轮次的解释（按规则指纹配对，`proposal_explanations`），无有效提案仍按全部解释多数。测试：`tests/test_analysis.py` +1（22 项：1 轮提案+2 轮 explanation-only 选提案轮解释）、`tests/test_compare.py` +1（10 项：子进程验证对比脚本自动加载 agent.env）。真实 `deepseek-flash` 对比演示（rounds=3，Arrow 4 + Tomcat 6 = 10 用例 × 3 轮 = 30 次调用，总耗时 148.9s）：静态 10/10 校验通过（8.447ms），Agent 10/10 校验通过、模式 llm 1 + llm-explanation 9、有效提案轮 1/30、stable 0/10、source_context 10/10、解释 10/10、与基线不同 0/10；同日修复前另一次运行 2 个有效提案/2 个不同策略（体现远程波动）。固化报告 `docs/agent_compare_demo_2026-12-22.{md,json}` 与 `docs/对比演示操作清单.md`（复现命令/讲解流程/验收断言/排错/边界）。Agent pytest 425 passed/3 skipped、mypy strict 81 源文件 0 错误（Agent 39 + engine 42）、系统 0.5.7 242 passed/1 warning 不变；版本 0.43.0。

补充（同日四十七轮·智能体思考过程与 PPT 风格可视化报告，v0.44.0）：Agent `analysis.py` 新增 `analysis["thinking"]` 思考过程轨迹（≤24 步；`actor`=harness/agent、`stage`=input/facts/baseline/prompt/round/validate/decide、`title`/`detail`/`status`=ok/warn/error/info、可选 `round`/`model`/`duration_ms`/`error`、`output`≤400 字符、`reasoning`≤1200 字符；`_llm_chat` 返回 `(content, reasoning)` 读取 `reasoning_content`/`reasoning`；`ROUND_ERROR_DETAILS` 映射 `llm-error`/`invalid-json`/`empty-response`/`invalid-policy`），`strategy_analysis` 随结果透传 `thinking`。系统/引擎 `patch_reports.py` Markdown 报告新增 `#### 思考过程（Harness 编排 + 智能体推理）`（节选裁剪 320 字符），`write_archive` 增加 `防护报告.html`；新增系统 `app/core/visual_report.py` 与引擎 `policyguard_engine/core/visual_report.py`（字节一致、纯标准库）生成仿 PPT 的自包含可打印 HTML 幻灯（每 finding 一页 `.slide`：源码节选与命中行/汇聚点标注、综合分析结果与思考过程、问题传播路径与 PoC、WAF·ModSecurity / API 网关·APISIX / RASP·OpenRASP 三产品卡、`防护策略（Policy IR）` 表（优先级列不换行）、规则引擎基线 vs 智能体分析对比卡；`@page{size:A4 landscape;margin:9mm}` 与 `page-break-after:always`；页面按钮 `打印 / 导出 PDF` 调 `window.print()` 由浏览器另存为 PDF；所有外部字段 `html.escape`）。`write_revision_files` 落盘 `{revision}.html` 与 `{revision}/{finding_id}.html` 并写 `visual_report_url`，`protection_history` 记录 `visual_report_url`；新增端点 `GET /api/v1/code/projects/{project_id}/revisions/{revision}/visual-report` 与 `.../findings/{finding_id}/visual-report`（系统 `routes_code.py` 与 Agent `local_workflow.py`/`local_api.py` 同步；`text/html; charset=utf-8`、`Content-Disposition: inline` RFC 5987 中文文件名；旧修订缺 `.html` 时按 `{revision}.json` 即时渲染；未知产物/记录 404、非法 revision/finding id 422）。系统网页端（`app/static/{index.html,app.js,app.css}`）策略详情新增思考过程轨迹（`.thinking-trace`：Harness/智能体分组计数、步骤状态、输出节选、`模型推理节选` 折叠）与 `可视化防护报告（PPT 风格 · 可打印为 PDF）` 区块（iframe `srcdoc` 预览、下载 `.html`、打印/导出 PDF 按钮、竞态保护），历史记录新增 `思考过程：Harness N 步 · 智能体 M 步` 摘要与“可视化报告”链接，客户端 Markdown 预览同步渲染思考过程。测试：Agent `tests/test_analysis.py` +6、`tests/test_analysis_api.py` 断言 `thinking` 阶段、`tests/engine/test_strategy_analysis_report.py` +7、`tests/test_local_code_workflow.py` +1；系统 `tests/test_strategy_analysis_report.py` +7、`tests/test_code_workflow.py` +1、`tests/test_frontend_analysis.py` +4。假 OpenAI 兼容 LLM 2 轮（含 `reasoning_content`）联调与前端浏览器实测通过（思考过程 9 步 = 7 Harness + 2 智能体、历史单元格思考摘要、可视化 iframe 26,193 字符、ZIP 含 `防护报告.html`、QuickLook 版面核对并修复优先级列换行）。Agent pytest 439 passed / 3 skipped、mypy strict 82 源文件 0 错误（Agent 39 + engine 43）、引擎漂移 0 未登记、系统 0.5.7 254 passed / 1 warning；版本 0.44.0。

补充（同日四十八轮·Agent 侧思考过程与可视化结果，v0.45.0）：Agent 自身的每条使用路径现在都能体现思考过程并给出可视化结果——新增 `policyguard_agent/analysis_report.py`（任意 `analyze_policy` 结果 → PPT 风格单页 HTML + 终端 `思考过程（Harness 编排 N 步 · 智能体推理 M 步）` 摘要）；CLI 新增 `pg-agent analyze --input/--vuln [--source-context] [--rounds] [--ttl-hours] [--llm-profile] [--out] [--visual-report-out] [--no-visual-report] [--json]`（终端打印思考过程，默认写 `exports/防护报告.html` 或 `--out` 同名 `.html`）；本地 HTTP 新增 `POST /api/v1/analyze/policy/visual-report`（`text/html; charset=utf-8` inline、RFC 5987 中文名、`generate` 限速桶）；MCP `pg_analyze_policy` 新增 `visual_report_out`（路径沙箱 + `visualReport`）；本地代码工作流（scan/patches/run）修订每条策略带 `strategy_analysis.thinking`，修订/单条可视化 HTML 与 ZIP 内 `防护报告.html`/`.md` 含思考过程；本地引擎/离线交付包 `防护报告.html`/`.md` 含思考过程，`inspect_package` 返回 `visualReportPath`、`run_summary.md` 产物注明“可视化报告”、`TaskOutcome.visualReportPath`；`pg-agent demo` stub 包写入 `防护报告.html`；引擎 `code_workflow.create_revision(finalize=)` 与 `integration_results.execute_task(prepare=)` 钩子（系统 `policy-guard-0.5.7/app/` 副本同步，漂移 0）；`tests/conftest.py` 新增 autouse `_isolate_agent_env` 隔离本机 `~/.config/policyguard/agent.env`/LLM 配置；新增 `tests/test_analysis_report.py` 9 项及 `test_analysis_api.py` +2、`test_tools.py` +1、`test_path_guard.py` 扩展、`test_local_code_workflow.py` +2、`test_local_engine.py` +1、`test_package.py` +1、`test_cli.py` +1。Agent pytest 456 passed / 3 skipped、mypy strict 83 源文件 0 错误（Agent 40 + engine 43）、引擎漂移 0 未登记、系统 0.5.7 254 passed / 1 warning 不变；版本 0.45.0。

补充（同日四十九轮·Agent 原生 PDF 与 harness 内打开/下载，v0.46.0）：Agent 现在自己生成真正的 PDF（不再依赖浏览器打印 HTML 导出），并在 harness（MCP/本地 HTTP/CLI/工作流/交付包）内提供打开与下载接口——新增 `policyguard_agent/report_pdf.py`（reportlab A4 横向，懒加载）：封面发现总览 + 每条发现一页（源码节选、综合分析结果与思考过程、传播路径与 PoC、三产品卡片、Policy IR 规则表、基线对比），自动发现平台 CJK 字体（macOS `STHeiti SC`、Windows `msyh`、Linux `DroidSansFallback`/WenQuanYi，另尝试 `fc-match`），可用 `PG_AGENT_PDF_FONT`/`PG_AGENT_PDF_FONT_BOLD`（`path#ttcIndex`）覆盖，找不到时回落内置 `STSong-Light` CID 字体。接入点：① CLI `pg-agent analyze --pdf-report-out FILE`（默认在 `--out` 同目录生成同名 `.pdf` 或 `exports/防护报告.pdf`；`--no-pdf-report` 关闭 PDF、`--no-visual-report` 关闭 HTML；JSON 字段 `visualReportPdfPath`，非 JSON 输出打印 `PDF 报告：<path>（Agent 原生生成，可在 harness 内直接打开/下载）`，HTML 行改为 `（PPT 风格单页 HTML）`）；② 本地 HTTP 新增 `POST /api/v1/analyze/policy/visual-report.pdf`（默认 `inline` 打开，`?download=1` 为 `attachment` 下载；`filename="visual-report.pdf"` + `filename*=UTF-8''防护报告.pdf`），修订 `GET /api/v1/code/projects/{projectId}/revisions/{revision}/visual-report.pdf` 与单条 `.../findings/{findingId}/visual-report.pdf` 按需生成并落 `generation` 桶（修订/单条返回新增 `visual_report_pdf_url`，旧版按需/404/422 语义保留）；③ MCP `pg_analyze_policy` 新增 `pdf_report_out`（受路径沙箱约束；返回 `visualReportPdf {path, bytes, filename, mediaType}`）；④ `pg_download_package`/`GET /api/v1/task/{taskId}/package`/`download_package` 自动为引擎交付 ZIP 补齐 `防护报告.pdf`（`package.augment_package_zip`/`write_package_pdf`，幂等跳过已有 PDF 与 stub/不兼容包；`inspect_package` 返回 `visualReportPdfPath`，`summary_text`/`run_summary.md` 显示 `PDF 报告`/`原生 PDF 报告`，`TaskOutcome.visualReportPdfPath` 进入 `run_summary.json`）；⑤ 本地代码工作流修订/单条产物、`pg-agent demo` stub 包同步含 `防护报告.pdf`；⑥ 离线包构建脚本（sh/ps1）把 `reportlab>=4.2` 纳入 wheel 下载并在 README 增加 `analyze` 原生 PDF 用法；`ci.yml`/`release.yml` 三平台离线包新增 `analyze --pdf-report-out`（校验 `visualReportPdfPath` 与 `%PDF-`）与交付包 `防护报告.pdf` 存在性冒烟；文档（README、`docs/本地引擎与离线部署.md`、`docs/系统智能体核心算法对接.md`、`docs/mcp-setup.md`、Qoder/Codex 角色文档）同步说明 harness 内打开/下载。测试与验收：新增 `tests/test_report_pdf.py` 4 项，`test_analysis_report.py` +2、`test_package.py` +2、`test_analysis_api.py` +1、`test_local_code_workflow.py` +1、`test_tools.py` +1，`test_cli.py`/`test_local_engine.py`/`test_path_guard.py` 扩展。Agent pytest 467 passed / 3 skipped、mypy strict 84 源文件 0 错误（Agent 41 + engine 43）、引擎漂移 0 未登记（40 文件/37 已登记/244 样本一致）、系统 0.5.7 254 passed（并行偶发第 2 条线程告警）；真实 `pg-agent serve` + curl 验证 `POST /api/v1/analyze/policy/visual-report.pdf`（inline 200 / `?download=1` attachment 200，`application/pdf`，207,999/208,000 B，`%PDF-`…`%%EOF`；缺 `kind` 返回 422）；离线包死代理实测 `run.sh analyze` 生成 5 页 PDF（242,712 B，含 `visualReportPdfPath`）且 `run.sh run` 交付包内含 `防护报告.pdf`（234,062/236,172 B），PyMuPDF 渲染封面/发现页/规则表/对比页目检中文无乱码；版本 0.46.0。

补充（同日五十轮·扩展规则与扫描准确度/效率优化，v0.47.0）：新增 `policyguard_agent/assets/rules/extension.yml` 28 条污点规则（Python/Java/JavaScript·TypeScript/PHP/Go，新增 10 类可检测漏洞 ssti/xxe/deserialization/open_redirect/xpath_injection/ldap_injection/file_upload/nosql_injection/prototype_pollution/crlf_injection，19 类策略映射可检测覆盖 8/19→17/19，`PG_AGENT_EXTENSION_RULES=0` 可关闭），`merge_rules` 合并基础 40 条与扩展规则且不改动基础规则资产；10 条扩展规则与 11 条基础规则叠加已审核净化函数（`HTMLFilter.filter`/`DOMPurify.sanitize`/`os.path.basename` 等），`java.file_upload` 仅匹配 `javax.servlet.http.Part.write` 类型化 sink；类别分析单遍掩码花括号配对（忽略字符串/注释中的花括号）、Java 整数溢出忽略字面量操作数；扫描器规则 JSON 优先加载、Python AST 共享缓存、摘要/类别分析与 semgrep-core 并发、`os.walk` 剪枝排除目录并跳过软链、源码行缓存；310 例固化扫描评估 TP 188/FP 0/FN 0/TN 150（FP 1→0），Tomcat/Arrow 真实源码复测无新增误报（Tomcat 20→12、Arrow 21→9）；新增 `tests/test_scan_rules.py` 12 项 + `tests/engine/test_scanner_optimizations.py` 11 项；Agent pytest 490 passed/3 skipped、mypy strict 85 文件 0 错误、漂移检查通过（40 文件/49 已登记/0 未登记/244 样本一致）；版本 0.47.0。

补充（同日五十一轮·无映射漏洞类型补全映射与可检测范围扩大，v0.48.0）：此前 10 类无映射漏洞（`integer_overflow`/`use_after_free`/`session_fixation`/`sensitive_data_exposure`/`weak_randomness`/`postmessage_origin`/`insecure_tls`/`business_logic`/`race_condition`/`redos`）全部补全策略映射。`registry.py`（引擎与系统副本字节一致）：`VULN_STRATEGY_MAP` 19→29 类（`integer_overflow`/`business_logic`/`redos` 生成 `param_validate`，全部含 `block_ip`/`block_uri`/`rasp_hook`/`rate_limit`），`RASP_HOOK_MAP` +10 钩子（`sensitive_data_exposure→sensitive_data_leak`、`insecure_tls→tls_verification`、`redos→regex_dos` 等）。`extractor.py` `ATTACK_PATTERNS` +5（`integer_overflow`、`session_fixation`、`sensitive_data_exposure`、`insecure_tls`、`redos` 嵌套量词正则，`(a+)+` 命中而 `a+1` 不命中）。`defect_adapter.py` `CWE_TYPES` +15（CWE-190/191→integer_overflow、416→use_after_free、384→session_fixation、532→sensitive_data_exposure、338/330→weak_randomness、346→postmessage_origin、295/297→insecure_tls、840/841→business_logic、367/362→race_condition、1333→redos；`buffer_overflow` 的 CWE-125/787/457/119 保持无映射）。`upload_contract.py` `DESCRIPTION_ALIASES` 新增 10 类中英文别名；`finding_labels.py`/`visual_report.py` 新增对应中文名称（系统 `policy-guard-0.5.7/app/` 副本同步，漂移 0）。类别语义 `category_analysis.py` 扩语言检测：Python 敏感命名函数内 `random.*` 弱随机数与 `os.path.exists/isfile/isdir`→`open(w/a/x/+)`/`os.remove/rename` TOCTOU 竞态；JavaScript `console`/`logger` 敏感字段日志泄露与 `new RegExp(req…)` ReDoS；Java 敏感命名方法 `new Random()`/`Math.random()` 弱随机数、`System.out`/`log` 敏感字段日志泄露、`Pattern.compile(request.getParameter…)` ReDoS；Go `log.Printf`、PHP `error_log` 拼接口令/令牌日志泄露；安全对照（`secrets.token_hex`、`ThreadLocalRandom`、静态正则、`log("token ok")`）0 误报。`assets/rules/extension.yml` 追加 6 条配置/搜索规则（Python/Java 关闭 CSRF 防护、Python/Java/JavaScript/PHP 关闭点击劫持防护，`severity: ERROR`，CWE-352/CWE-1021），扩展规则共 34 条=28 污点+6 配置，29 类映射漏洞全部具备检测覆盖。`pg-agent verify-llm` 无映射演示用例切换为 `unmapped_buffer_overflow`（`buffer_overflow`）；漏洞数据集（2250 条）CWE 映射覆盖率 628→991（44.0%）。测试：新增 `tests/engine/test_category_expansion.py` 7 项 + `tests/test_unmapped_expansion.py` 3 项，`test_scan_rules.py` 扩展为 34 条规则与 8 处配置命中（关闭扩展 0 命中），acceptance/analysis/compare/tools/verify-llm 及系统 `test_agent_core_backend.py` 同步。验收：Agent pytest 500 passed/3 skipped（另 1 项 `test_walk_prunes_excluded_dirs_and_skips_symlinks` 仅因 Windows 无符号链接特权环境失败，属环境限制）、mypy strict 85 源文件 0 错误、引擎漂移检查通过（40 文件/52 已登记/0 未登记/244 样本一致）、系统 0.5.7 pytest 208 passed/46 skipped/1 warning；版本 0.48.0。
