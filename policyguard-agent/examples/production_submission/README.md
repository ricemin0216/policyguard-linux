# 示例生产 SBOM 提交

> **这是流程示例，不是真实生产资产，不能直接复制到 `submissions/` 作为生产记录。**

## 文件

- `PG-001_apache__tika.cdx.json`：真实 cdxgen 生成的 tika-core 3.2.0 CycloneDX SBOM（取自 real_pilot）。
- `PG-001_apache__tika.meta.json`：按生产提交模板填写的元数据；`asset_unit`、`submitter`、`evidence` 都标为 example。

## 验证

```powershell
cd D:\monitor\policyguard-agent\remediation\asset_inventory\sbom_collection
python ci\production_gate.py `
  --submissions ..\..\..\examples\production_submission `
  --output-dir ci\production_example
```

预期：

- gate 通过；
- 检查文件 1；
- 覆盖率 1/90；
- PG-001：tika-core 3.2.0，目标 3.3.2，结论“受影响”，状态“已校验”。

CI 的生产目录仍是 `submissions/`，本示例放在 `examples/`，不会进入生产门禁。
