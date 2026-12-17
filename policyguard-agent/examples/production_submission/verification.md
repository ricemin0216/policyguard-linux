# 示例提交验证记录

日期：2026-12-13

```powershell
cd remediation\asset_inventory\sbom_collection
python ci\production_gate.py `
  --submissions ..\..\..\examples\production_submission `
  --output-dir ci\production_example
```

结果：

- `status=passed`
- `checked_files=1`
- `coverage=1/90`
- `errors=0`
- PG-001：tika-core 3.2.0，目标 3.3.2，精确匹配，结论“受影响”，状态“已校验”

该示例不会被 `submissions/` 的生产 gate 自动读取。
