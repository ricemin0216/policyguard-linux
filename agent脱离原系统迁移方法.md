# 将 PolicyGuard 系统功能迁移到 Agent，使 Agent 脱离原系统独立使用的方法

日期：2026-12-17  
适用源码：`agent/linux/policyguard-agent`（Agent）与 `agent/linux/policy-guard-0.5.7`（系统，0.5.7）

---

## 0. 目标与判定标准

现在 Agent 是 PolicyGuard 服务的**编排客户端**：上传源码、建单、轮询、取包都靠 HTTP 调系统的五个对接接口，
真正的“扫描 → 策略生成 → 校验 → 渲染 → 打包”能力全部在系统里。  
“Agent 脱离原系统”指：**本机只装 Agent，不部署、不启动 PolicyGuard 服务，也不需要网关/Token**，
Agent 仍能对一条缺陷（源码 ZIP + 缺陷清单）产出与 0.5.7 服务端一致的中文配置包
（`配置包清单.json`、`防护策略.json`、`防护报告.md`、`临时防护配置使用说明.txt`、`waf/ gateway/ rasp/` 等）。

验收标准（建议写进迁移完成的 Definition of Done）：

1. 断网/卸载系统后，`pg-agent run --engine local …` 与 MCP 工具 `pg_run_local`（或原 9 工具）可完成完整流程。
2. 同一源码 ZIP + 缺陷清单，本地引擎产出的 `generationStatus`、`deployable`、`missingFields`、`validation`、
   `products`、各产品渲染文件与 0.5.7 服务端**语义一致**（渲染文件逐字节一致，报告/清单忽略时间戳/任务 ID）。
3. 系统原有检测/策略单元测试在引擎包上全绿；Agent 原有 106 项测试不回归。
4. `AWAITING_APPROVAL` 人工审批门、`TEMPLATE` 不伪造、失败分类重试等既有边界不变。

---

## 1. 现状：五个接口与系统内部模块的对应关系

| 对接接口（Agent 调用） | 系统入口 | 内部实现 | 迁移后的本地等价 |
| --- | --- | --- | --- |
| `POST /api/v1/project/upload` | `routes_integration.upload` → `integration_projects.upload_project` | 存临时文件 → `validate_zip`（防 Zip Slip/符号链接/大小上限）→ `commit_project` 以 sha256 为 revision 存 `sources/<rev>/source.zip` → `Store.register_project` | 直接对本地 ZIP 调 `validate_zip` + `commit_project`（同步，不需要 UploadFile） |
| `POST /api/v1/task/{projectId}/create` | `routes_integration.create` → `Store.create_task` + `Coordinator.notify` | 写 `tasks` 表（PENDING），由 `integration_worker.Coordinator` 用 multiprocessing 子进程取任务 | `Store.create_task` → 本地线程/进程直接执行（去掉 HTTP 与 coordinator 的 IPC） |
| 任务执行（worker 内） | `integration_worker.run_child` → `integration_results.execute_task` | `adapt_defect` → `generate_finding` → `patch_reports.write_archive`/`markdown_report` → `Store.publish` | **原样复用**，见 §2.2 |
| `GET /api/v1/task/{id}/status` | `routes_integration.status` → `Store.status` | 返回 `{status, message, data}`，`data` 由 `public_result` 生成 | 复用 `Store.status` |
| `GET /api/v1/task/{id}/package` | `routes_integration.package` → `Store.package` | 返回 `tasks/<id>/published/package.zip` | 复制该文件到 Agent 运行目录 |
| `POST /api/v1/task/{id}/cancel` | `routes_integration.cancel` → `Store.cancel` | 置 CANCELED；worker 轮询到后 `terminate` 子进程 | 复用 `Store.cancel`（本地执行在任务前后检查状态） |

Agent 侧只依赖 `PolicyGuardClient` 的 6 个方法：`health / upload_project / create_task / task_status /
download_package / cancel_task`（`policyguard_agent/client.py`）。`Orchestrator`、`Ledger`、`brain`、
`tools`、`mcp_server` 都只通过这个对象交互——**这就是迁移的接缝**：只需换一个同接口的“本地引擎客户端”，
其余编排、幂等账本、审批门、MCP 工具全部不动。

---

## 2. 推荐路线：把“引擎”搬进 Agent 进程（in-process）

### 2.1 选址：以 vendor 包形式引入

在 `policyguard-agent/` 内新增一个独立包 `policyguard_engine/`（或 `policyguard_agent/engine/`）：

- 源码从 `policy-guard-0.5.7/app/` 的 `models/ renderers/ exporters/ scanning/ core/` **照搬**，只把
  `from app.` / `import app.` 改为 `policyguard_engine.`，并删除 FastAPI 相关（`api/`、`main.py`、`auth.py`、`launcher.py`、`static/`）。
- 保留 1:1 的模块名与行级内容，便于将来 0.5.x 升级时 `diff` 回灌；版本号写在 `policyguard_engine/__init__.py`（如 `ENGINE_VERSION = "0.5.7"`）。
- 资源随包：`policyguard_engine/assets/rules/scanning.yml`（原 `rules/scanning.yml`，1,890 行）、
  `policyguard_engine/assets/bin/semgrep-core`（按平台，见 §2.7）。

> 不推荐把 `app/` 原目录用 `sys.path` 挂进来：那仍然依赖系统源码目录，不算脱离。

### 2.2 引擎最小闭包（照搬清单 + 依赖说明）

| 模块（原 `app/` 相对路径） | 作用 | 迁移必需 |
| --- | --- | --- |
| `models/{policy,vuln,report,integration}.py` | Pydantic 模型（Policy/VulnRecord/ValidationReport/Defect/IntegrationError） | 是 |
| `core/registry.py` | 漏洞类型 → 策略模板映射 `VULN_STRATEGY_MAP` | 是 |
| `core/extractor.py`、`core/http_body.py` | 从 PoC 提取特征、form 参数 | 是 |
| `core/generator.py` | 由 `VulnRecord` 生成 `Policy` | 是 |
| `core/target_binding.py`、`core/http_scope.py` | 目标地址/路由绑定与作用域条件 | 是 |
| `core/finding_generation.py` | `generate_finding(scan, finding, override, ttl)：生成 + 校验 + 渲染 + 产品状态` | 是 |
| `core/finding_labels.py` | 中文漏洞类型/严重等级标签 | 是 |
| `core/validator/{__init__,integrity,conflict}.py` | 完整性/冲突校验（101 例金标准） | 是 |
| `core/defect_adapter.py` | `adapt_defect(store, task)`：路径/行号/语言/CWE→类型/路由提示/bindings | 是（需改为本地 `snapshot`） |
| `core/integration_results.py` | `execute_task(store, task_id, token)` + `public_result(item)` | 是 |
| `core/integration_projects.py` | `validate_zip`、`commit_project` | 是 |
| `core/integration_store.py` | `Store`：SQLite 项目/任务表 + 发布目录 | 是（或自写精简版） |
| `core/patch_reports.py` | `write_archive`/`markdown_report`/`write_revision_files`（配置包内容） | 是 |
| `core/deployment_instructions.py` | 配置包内 WAF/RASP/网关加载·撤回步骤 | 是 |
| `core/upload_contract.py` | 代码说明文本中的漏洞类型识别（`_description_vuln_type`） | 是 |
| `core/code_workflow.py` | `make_draft_policy`、`route_pattern`、`parse_description`、`parse_vulnerability_json`、`vulnerability_json_scan`、`unpack_sources`、`data_dir`；以及批量/修订逻辑（只读接口用） | 部分必须（`make_draft_policy`/`route_pattern`/解析函数）；`data_dir` 改为可配置 |
| `core/paths.py` | `project_root()`（PyInstaller `_MEIPASS` 兼容） | 改为 `engine_root()` |
| `scanning/scanner.py` | `scan_directory`（Semgrep 调用 + `discover_core` + `EXTENSIONS` + `_route_hint`） | 是（`discover_core` 增设引擎内路径） |
| `scanning/{category_analysis,helper_summary,python_summary,java_response}.py` | 语义补充分析（AST/摘要） | 是 |
| `renderers/{__init__,abstract,modsecurity,openrasp,apisix}.py` | 三个产品渲染器 `render_policy` | 是 |
| `exporters/docx.py` | Word 报告导出（可选） | 仅保留网页/导出功能时需要 |
| `core/evaluator.py` | 固化样本评估（`/api/v1/evaluate`） | 可选 |
| `app/__init__.py`（`__version__`） | 版本号 | 是（改名 `ENGINE_VERSION`） |
| **不需要**：`api/*`、`main.py`、`launcher.py`、`core/auth.py`、`static/*`、`core/integration_worker.py`、`core/code_workflow.py` 中的 `save_scan/revisions/protection_history/create_revision/revision_archive`（网页上传流程） | FastAPI 路由/登录/Coordinator 子进程管理/网页持久化 | 否 |

**第三方依赖**：`pydantic>=2.7`、`pyyaml>=6.0`（读取 `scanning.yml`）、`python-docx>=1.1`（仅 docx）；
**不需要** `fastapi`、`uvicorn`、`python-multipart`。外部二进制：`semgrep-core`（1.182.1，与 0.5.7 相同版本，
Linux/macOS/Windows 分平台，约 30–60 MB，许可与 NOTICE 见原系统 `packaging/third-party/`）。
`httpx` 只保留给远程模式与可选 `pg_advise`。

### 2.3 抽取步骤（0.5–1 天）

1. 复制：
   `cp -r policy-guard-0.5.7/app/{models,renderers,exporters,scanning} policy-guard-0.5.7/app/core policyguard-agent/policyguard_engine/`
   （`core/` 内删掉 `deployment` 无关项按上表取舍；保留 `__init__.py` 内容改为 `ENGINE_VERSION`）。
2. 重写 import（一次性脚本）：
   `grep -rl "from app\.\|import app\." policyguard_engine | xargs sed -i 's/from app\./from policyguard_engine./g; s/import app\./import policyguard_engine./g'`。
   注意 `finding_generation.py` 里有函数内 `from app.core.code_workflow import make_draft_policy, route_pattern`，同样会被替换。
3. 路径资源化：把 `app/core/paths.py::project_root()` 改为：
   ```python
   def engine_root() -> Path:
       if getattr(sys, "frozen", False):
           return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
       return Path(__file__).resolve().parent
   ```
   `scanner.scan_directory` 默认规则路径改为 `engine_root() / "assets" / "rules" / "scanning.yml"`；
   `discover_core()` 候选顺序改为 `POLICY_GUARD_SEMGREP_CORE` → `PG_AGENT_SEMGREP_CORE` →
   `engine_root()/assets/bin/semgrep-core` → `PATH`。
4. `data_dir()` 不再落到 `~/.local/share/policy-guard`：由 Agent 的 `PG_AGENT_ENGINE_DATA`
   （默认 `pg_agent_runs/engine_data` 或 `~/.local/share/policyguard-agent/engine`）传入；`Store(root)` 用这个目录。
5. 执行任务时 `execute_task` 里 `store.publish`/`store.fail`/`Store.snapshot` 全部走本地 SQLite，无需改动。
6. 测试迁移：把系统 `tests/` 中不依赖 FastAPI 的用例（`test_scanning.py`、`test_acceptance.py`、
   `test_correctness_055.py`、`test_chinese_package.py`、`test_deployment_instructions.py`、`test_patch_scope.py`、
   `test_scanner_boundary_fixes.py`）拷到 `policyguard-agent/tests/engine/` 并把 `from app.` 改成
   `from policyguard_engine.`；目标：这些用例在 agent venv 下全绿（≈ 100+ 项）。
   需要 `lab/policy-inputs`（已在本 Linux 源码副本人为补入）与 `samples/`。

### 2.4 本地后端适配器（`local_engine.py`，约 120 行）

`PolicyGuardClient` 的接口面只有 6 个方法，写一个同签名的 `LocalEngineClient`：

```python
# policyguard-agent/policyguard_agent/local_engine.py（骨架）
from __future__ import annotations
import hashlib, shutil, threading
from pathlib import Path

from policyguard_engine.core.integration_projects import commit_project
from policyguard_engine.core.integration_results import execute_task
from policyguard_engine.core.integration_store import Store
from policyguard_engine.models.integration import IntegrationError
from .errors import PolicyGuardError


class LocalEngineClient:
    """与 PolicyGuardClient 同接口；扫描/生成/校验/渲染/打包全部进程内完成。"""

    def __init__(self, config):
        self.config = config
        self.root = Path(config.engine_data_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self.store = Store(self.root)
        self.store.recover()
        self._lock = threading.Lock()

    def close(self): pass
    def __enter__(self): return self
    def __exit__(self, *exc): self.close()

    def health(self):
        return {"alive": True, "baseUrl": "local://engine", "probeStatus": 200}

    def upload_project(self, project_id, zip_path):
        source = Path(zip_path)
        if not source.is_file():
            raise FileNotFoundError(f"source ZIP not found: {source}")
        revision = hashlib.sha256(source.read_bytes()).hexdigest()
        uploads = self.root / "uploads"; uploads.mkdir(exist_ok=True)
        tmp = uploads / f"{revision}.tmp"
        shutil.copyfile(source, tmp)
        try:
            with self._lock:
                commit_project(self.store, project_id, tmp, revision)  # validate_zip + register
        finally:
            tmp.unlink(missing_ok=True)
        return {"projectId": project_id}

    def create_task(self, project_id, defect_payload):
        with self._lock:
            task_id = self.store.create_task(project_id, defect_payload)
        threading.Thread(target=self._run, args=(task_id,), daemon=True).start()
        return {"taskId": task_id, "status": "PENDING"}

    def _run(self, task_id):
        with self._lock:
            claimed = self.store.claim()            # 串行 claim，保证 task_id 对应
            if claimed is None or claimed[0] != task_id:
                return
        try:
            execute_task(self.store, *claimed)      # = adapt_defect → generate_finding → write_archive → publish
        except Exception as exc:                     # execute_task 自身已处理 TaskFailure
            self.store.fail(task_id, f"EXECUTION_ERROR: {exc}", claimed[1])

    def task_status(self, task_id):
        try:
            return self.store.status(task_id)
        except IntegrationError as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc

    def download_package(self, task_id, dest_path):
        try:
            source = self.store.package(task_id)
        except IntegrationError as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc
        dest = Path(dest_path); dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        shutil.copyfile(source, tmp); tmp.replace(dest)
        return dest

    def cancel_task(self, task_id):
        try:
            self.store.cancel(task_id)
        except IntegrationError as exc:
            raise PolicyGuardError(exc.http_status, exc.message) from exc
        return {"taskId": task_id, "status": "CANCELED"}
```

要点与坑：

- **状态机不变**：`Store.status` 返回 `{status: PENDING|RUNNING|SUCCESS|FAILED|CANCELED, message, data}`；
  `data` 仍是 `public_result(item)` 的 `generationStatus / deployable / missingFields / validation / products`，
  `Orchestrator._collect` 的 `TEMPLATE`→`TEMPLATE`、`deployable`→`AWAITING_APPROVAL` 判定完全复用。
- **失败消息前缀**（`UNSUPPORTED_DEFECT_TYPE:`、`SOURCE_FILE_NOT_FOUND:`、`EXECUTION_TIMEOUT:` …）与
  `errors.classify_failure` 一一对应，不需要改重试策略。
- **并发**：原系统用 `Coordinator` 的 `POLICY_GUARD_TASK_WORKERS` 子进程；本地版可以用
  `ThreadPoolExecutor` 或对 `execute_task` 加全局锁串行（单机 semgrep 子进程本身是瓶颈）。若要多 worker，
  把 `_run` 里的 lock 去掉，改为每个 worker 线程循环 `claim()`→`execute_task(store, task_id, token)`
  （`Store.claim` 用 SQLite `BEGIN IMMEDIATE`，本来支持多消费者）。
- **取消**：`cancel_task` 只把状态置 CANCELED；长扫描中的任务在 `execute_task` 结束 `publish` 时被
  `Store.publish` 的状态事务仲裁丢弃结果（原系统同款语义）。若要在扫描中途真正中断，
  在 `scanner.scan_directory` 增加一个 `cancel_event` 参数或 `ProcessPoolExecutor` 杀进程。
- **bindings.json**：`adapt_defect` 读 `store.root / 'bindings.json'`（`{projectId: {targetBaseUrl, routes: {"file:line": {path, method}}}}`）。
  本地引擎时这个文件在 `engine_data_dir` 下；`tools.pg_plan_binding` 的提示文案要从“合并到服务端”改成
  “写入 `<engine_data_dir>/bindings.json`”，或直接落盘到 `out_path` 让用户合并。
- **`upload_project` 的散列**：原系统 revision 由上传字节 sha256 计算（`hashlib.sha256` 一边读一边更新），
  源码这里用 `read_bytes` 简化；大文件 (>25 MiB) 按 `MAX_UPLOAD` 拒绝，与契约一致。

### 2.5 接入 Agent（约 0.5 天，改动很小）

1. `config.py`：`AgentConfig` 增加
   `engine: str = "remote"`（`"remote" | "local"`）、`engine_data_dir: Path | None = None`、
   `engine_rules: Path | None = None`、`semgrep_core: Path | None = None`；
   `from_env` 读 `PG_AGENT_ENGINE`、`PG_AGENT_ENGINE_DATA`、`PG_AGENT_ENGINE_RULES`、
   `PG_AGENT_SEMGREP_CORE`（或 `POLICY_GUARD_SEMGREP_CORE`）；`__post_init__` 校验取值。
2. 工厂函数（新文件或 `client.py` 末尾）：
   ```python
   def build_client(config):
       if config.engine == "local":
           from .local_engine import LocalEngineClient
           return LocalEngineClient(config)
       return PolicyGuardClient(config)
   ```
3. `cli.py`：`health` / `_run_batch` 两处 `PolicyGuardClient(config)` 换成 `build_client(config)`；
   `run`/`resume` 增加 `--engine {remote,local}`、`--engine-data DIR`；help 文本补充。
4. `tools.py`：`ToolRegistry.__init__` 的 `self.client = PolicyGuardClient(config)` 换成 `build_client(config)`；
   `pg_plan_binding` 的 note 按 `config.engine` 分支（local 时可写入 engine 数据目录）。
5. `mcp_server.run_stdio` 不变（`ToolRegistry(config)` 内部自动选本地/远程）。
6. `orchestrator.py` **完全不用改**（`client` 可通过构造参数注入，`_run_one` 只调 6 个方法）。
7. `gateway.py`、`deploy/*` 在 local 模式下不再需要；`pg-agent health` 在 local 下返回 `alive:true, probeStatus:200`。

### 2.6 验证与验收（约 1 天）

| 验证 | 做法 | 通过标准 |
| --- | --- | --- |
| 引擎单元测试 | 迁移系统 `tests/` 非 HTTP 用例（见 §2.3 第 6 步） | 全绿（约 100+ 项） |
| 策略金标准 | 系统 `eval/run_eval.py`（101 个 `samples/policy_cases`）改为导入引擎包运行 | 101/101 与既有 `reports/evaluation-*.json` 一致 |
| 扫描验收 | `eval/run_scan_eval.py`（278 个扫描案例，需要 semgrep-core） | 与 0.5.7 基线一致（249 支持面 156 TP/0 FP/0 FN） |
| **双跑一致性（golden parity）** | 同一 source.zip + defects.json 分别跑 0.5.7 服务端（或已保存的 `runs/` 产物）与 `--engine local`：比较 `run_summary.json` 的 `generationStatus/deployable/missingFields/validation/products`；比较解压包内 `waf/ gateway/ rasp/` 渲染文件逐字节；`配置包清单.json`/`防护策略.json` 去掉 taskId/时间戳后逐字段比较 | 全部一致；差异仅限时间戳/版本号/任务 ID |
| Agent 端到端 | `pg-agent run --engine local --project-id local-e2e --source examples/demo_project/source.zip --defects examples/demo_project/defects_real.json --out runs --workers 2` | 退出码 0；`TEMPLATE=2`（demo 未给 targetBaseUrl）；包可 `pg-agent inspect` |
| 审批门回归 | 配置 `bindings.json` 指向测试域名跑一条 | `AWAITING_APPROVAL=1`，Agent 不自动部署 |
| MCP stdio | `initialize / tools/list / tools/call pg_health / pg_download_package` | 9 工具可用；本地模式无网络依赖 |
| 失败矩阵 | 构造不支持类型、不存在路径、越界行号 | 分别 `UNSUPPORTED_DEFECT_TYPE`/`SOURCE_FILE_NOT_FOUND`/`SOURCE_LINE_OUT_OF_RANGE`，永久失败不重试 |
| 断网验证 | 拔网/停掉系统与网关后重跑 | 结果与联网一致 |

### 2.7 打包交付（约 0.5 天）

- 目录：
  ```
  policyguard-agent/
    policyguard_agent/
      engine/                 # §2.2 照搬的引擎代码（policyguard_engine 包）
      local_engine.py
    assets/rules/scanning.yml
    assets/bin/<platform>/semgrep-core   # 或安装时由 pip 的 semgrep==1.182.1 提供
  ```
- `pyproject.toml`：`dependencies = ["httpx>=0.27", "pydantic>=2.7", "pyyaml>=6.0"]`（`python-docx` 仅在启用 docx 导出时加入）。
  `[tool.setuptools.package-data]` 包含 `assets/rules/*.yml`；`semgrep-core` 随 wheel/压缩包按平台分发
  （Linux x86_64/aarch64、macOS arm64、Windows x64 各自构建），保留 `packaging/third-party/NOTICE.txt` 与
  `certifi-LICENSE.txt`、`semgrep-LICENSE.txt` 的副本。
- 单机使用：`python -m venv .venv && .venv/bin/pip install -e .` → `pg-agent run --engine local …`；
  不需要 `PG_AGENT_BASE_URL`、`PG_AGENT_TOKEN`、网关、Docker。
- 若同时还要 Web 页面/登录/管理后台：那部分仍留在系统里（或另立前端），**Scan/Generate/Validate/Render/Package
  的核心链路完全在 Agent 内**；`POST /api/v1/policies/generate` 等网页 API 对应 `generate_policy` +
  `validate_policy` + `render_policy` 的直接函数调用（引擎包内已具备）。

---

## 3. 备选路线（按成本从低到高）

### 3.1 路线 B：Agent 托管系统为本地子进程（零改动过渡，0.5 天）

不改任何业务逻辑：Agent 启动时若本机存在系统源码/venv，自动以随机回环端口拉起
`uvicorn app.main:app --host 127.0.0.1 --port <free>`（子进程/线程），把 `base_url` 指到它，退出时回收。
- 优点：改动最小、行为 100% 一致、可立即“单命令自包含”；
- 缺点：仍要带系统源码与依赖（fastapi/uvicorn/multiprocessing 子进程），不算真正脱离原系统，
  只适合作为过渡/兜底。
- 实现点：`AgentConfig(engine="embedded")` → `cli.main` 里 `subprocess.Popen` + 等 `/healthz` +
  `try/finally terminate`；或直接在进程内 `uvicorn.Server(Config(app.main:app)).run_in_thread()`。

### 3.2 路线 A（本文 §2）是真正脱离：引擎进 Agent 进程，无 HTTP 服务、无网关、无 token。

### 3.3 路线 C：只把系统 Docker 镜像瘦身随 Agent 分发 —— 仍是“两套系统”，不推荐。

---

## 4. 工作量、风险与回滚

| 项 | 估计 | 说明 |
| --- | --- | --- |
| 引擎抽取 + import/资源/测试迁移 | 0.5–1 天 | 机械改动，风险低（模块 1:1） |
| LocalEngineClient + config/cli/tools 接线 | 0.5 天 | 约 150 行新代码 |
| parity/golden + 回归 | 1 天 | 需要 0.5.7 服务端跑一遍产物作基线（已可在本机用 `agent/linux` 跑） |
| 打包与文档 | 0.5 天 | 平台二进制/许可/README |

主要风险：

1. **semgrep-core 分发**：每个目标平台需要对应二进制（pip 安装 `semgrep==1.182.1` 自动带）；离线机需随包。
   许可为 Semgrep CE（LGPL/第三方声明已放在 `packaging/third-party/`，随包复制）。
2. **路径/冻结路径**：`project_root()`/`data_dir()` 的假设（`_MEIPASS`、`rules/` 相对位置）必须按 §2.3 改成
   `engine_root()` 与 `PG_AGENT_ENGINE_DATA`，否则打包后找不到 `scanning.yml`。
3. **并发与取消语义**：原系统 `Coordinator` 的 killpg 超时（默认 60 s，`POLICY_GUARD_TASK_TIMEOUT_SECONDS`）在本地版要
   自己实现（线程无法强杀 `subprocess.run` 时可用 `subprocess` 超时或 `ProcessPoolExecutor`）。
4. **版本漂移**：引擎是 0.5.7 的 vendor 副本；系统升级 0.5.x 时需同步 diff 引擎并重跑金标准/parity。
5. **安全边界**：上传 ZIP 仍要经过 `validate_zip`（Zip Slip/符号链接/解压炸弹已在引擎内）；
   bindings 里只放测试域名；本地模式无需 token，但本地数据目录权限要收紧（700）。
6. **回滚**：`PG_AGENT_ENGINE=remote`（默认）立即回到原 HTTP 客户端模式；两种模式共用 Orchestrator/账本/报告。

---

## 5. 检查清单

- [ ] `policyguard_engine/` 包照搬完成，`from app.` 全部改名，FastAPI/静态资源剔除
- [ ] `engine_root()`/规则/`semgrep-core` 查找/`data_dir` 三处路径改造完成
- [ ] 原系统非 HTTP 单测在新包上全绿（101 策略金标准 + 扫描验收一致）
- [ ] `LocalEngineClient` 6 个方法签名与 `PolicyGuardClient` 完全相同（可用 `inspect.signature` 做契约测试）
- [ ] `pg-agent run --engine local` 端到端成功，`run_summary.json` 与 0.5.7 服务端 golden parity 一致
- [ ] `TEMPLATE` / `AWAITING_APPROVAL` / 永久失败不重试 / 输入类失败提示保持不变
- [ ] MCP `pg_health`（local）、`pg_create_task`、`pg_download_package`、`pg_inspect_package` 在本地模式可用
- [ ] 断网（停掉 PolicyGuard 与网关）后仍能完成完整流程
- [ ] 打包物含 `assets/rules/scanning.yml` + 平台 `semgrep-core` + third-party NOTICE
- [ ] `PG_AGENT_ENGINE=remote` 回退到原远程模式验证通过

---

## 6. 实施状态（2026-12-17 已落地）

§2 推荐路线已在该仓库实现并验证：

- `policy-guard-0.5.7` 系统无需改动；`policyguard-agent/policyguard_engine/` 为 vendored 0.5.7 引擎（38 模块 + assets）。
- `policyguard-agent/policyguard_agent/local_engine.py`：`LocalEngineClient`（同 `PolicyGuardClient` 6 方法）。
- 接线：`config.py`（`PG_AGENT_ENGINE` / `PG_AGENT_ENGINE_DATA`）、`client.build_client`、`orchestrator` 默认工厂、`cli.py`（`--engine`、`--engine-data`、`serve`）、`tools.py`。
- `policyguard-agent/policyguard_agent/local_api.py` + `pg-agent serve`：本地 HTTP API（5 对接契约接口 + `/healthz` + `/api/v1/run` + `/api/v1/tools`）。
- `policyguard-agent/scripts/build_offline_bundle.sh`：离线包构建（wheels + semgrep-core(+libs) + install.sh/run.sh + examples）。
- 详细命令、API 与验证记录见 `policyguard-agent/docs/本地引擎与离线部署.md`；阶段说明见 `LINUX化说明.md` §7。

实测结果：Agent 全量 pytest **231 passed, 3 skipped**；真实 0.5.7 服务端与本引擎 golden parity 一致（未绑定与已绑定两种场景）；离线包在死代理环境完成 `run` / `inspect` / `serve` 与内置 semgrep-core 扫描。未做项：`pg-agent serve` 的跨机鉴权/TLS（应置于反代后）、Windows 离线包实测、0.5.x 后续版本的引擎回灌。
