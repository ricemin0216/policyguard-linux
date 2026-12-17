# SBOM 采集 dry-run

对 7 个模板组跑了一次完整链路：

```
合成 CycloneDX → validate_sbom_submissions.py → 回填工作簿 + 报告
```

- `submissions/`：7 个组的合成 SBOM，文件名带 `__dryrun`，**不是真实资产数据**。
- `sbom_collection_90_dryrun.xlsx`：90 行模板的回填结果，只有 7 行被处理。
- `dry_run_report.csv`：校验明细。
- [SUMMARY.md](SUMMARY.md)：结果与边界。
- `make_dry_run.py`：生成样例、运行校验并断言预期结论；重跑可直接执行。

结果：6 组已校验，1 组（组件未找到）需补充，其余 83 组保持待采集。dry-run 不写回生产 `submissions/`，也不更新生产模板。

要跑真实采集，把业务 SBOM 放进上一级 `submissions/`，再执行：

```powershell
cd ..
python validate_sbom_submissions.py
```
