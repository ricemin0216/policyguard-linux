# SBOM 采集 CI

## 自动触发

- **每日定时**：GitHub Actions `cron: 0 1 * * *`（UTC，约北京时间 09:00），GitLab 需在 UI 建 daily schedule。
- **代码变更**：push/PR 修改 `remediation/asset_inventory/sbom_collection/**` 或 `tests/test_sbom_collection.py`。
- **手动**：workflow_dispatch / GitLab Run pipeline。

CI 执行 `run_ci_gate.py --check-submissions`：

1. 重新生成 7 组 dry-run，断言 6 已校验 / 1 需补充 / 83 待采集；
2. 如果 `submissions/` 里有真实 JSON，运行 `validate_sbom_submissions.py`；
3. 任一已提交文件解析失败或组件未匹配 → 任务失败；
4. 输出 `ci_summary.md/json`、回填工作簿和报告作为 artifact。

## 文件

- 仓库根 `.github/workflows/sbom-collection.yml`：GitHub Actions。
- `gitlab-ci.yml`：复制到 GitLab 仓库根为 `.gitlab-ci.yml`。
- `run_ci_gate.py`：本地/CI 共用门禁，可手工执行。

## 本地运行

```powershell
cd remediation\asset_inventory\sbom_collection
python ci\run_ci_gate.py                    # 只跑 dry-run
python ci\run_ci_gate.py --check-submissions # 同时校验真实 submissions/
```

严格模式测试（合成数据，预期失败）：

```powershell
python ci\run_ci_gate.py --check-submissions --submissions testdata\submissions
# exit 1，PG-002 组件未找到
```

## 边界

- 定时任务不会凭空生成 SBOM；真实 SBOM 仍由业务按模板生成并提交到 `submissions/`。
- 已提交但组件未匹配会阻断 CI；这是提醒补全数据，不代表漏洞已修复。
- 不打印/上传 token；SBOM 中也不应包含凭据。
- CI 只读仓库，不自动提交回填结果；结果作为 artifact 下载后由 owner 复核。


## 生产资产门禁

`production_gate.py` 校验 `submissions/` 中的真实生产资产：

- 必须同时提交 `*.cdx.json` 和同名 `*.meta.json`；
- 元数据要求 `environment=production`、资产单元、部署方式、采集时间、提交人、工具、证据和 SBOM SHA256；
- 拒绝带 `policyguard.reference=true` 或 `policyguard.dry_run=true` 的参考基线；
- 组件未匹配、meta 缺失或哈希不一致都会失败；
- 输出 `ci/production/production_filled.xlsx`、`production_report.csv` 和 summary。

本地运行：

```powershell
cd remediationsset_inventory\sbom_collection
python ci\production_gate.py
```

GitHub workflow 增加独立的 `production-gate` job；没有生产提交时状态为 `empty`，不误报失败。


## 单元测试 job

workflow 新增 `unit-tests`：安装 `.[dev] openpyxl pyyaml` 后运行全量 `pytest`。触发路径包含 `policyguard_agent/**`、`tests/**`、`pyproject.toml` 和 SBOM 目录。

- production-gate 在真实 submissions 校验前，先跑 `examples/production_submission` 烟雾门禁，确保示例链路在 CI 中可复现。
