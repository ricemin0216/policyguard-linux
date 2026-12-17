# 业务方 SBOM 提交材料

- `业务方SBOM提交指南_2026-12-13.docx`：Word 版操作手册 + Checklist，适合直接分发。
- `业务方SBOM提交指南_2026-12-13.md`：同内容 Markdown，便于工单/知识库引用。
- `SBOM提交Checklist_90组.xlsx`：90 组认领/提交清单、提交前 Checklist、常见失败、汇总。
- `make_business_package.py`：重新生成上述文件（数据源 `sbom_collection_90.csv`）。

覆盖范围：90 个升级采集组、7 个负责团队；不含 23 个内部补丁组和 3 个应用组。

重新生成：

```bash
python make_business_package.py
```

注意：指南中的示例命令以 `D:\monitor\policyguard-agent` 为仓库根；分发时可改为团队实际路径。
