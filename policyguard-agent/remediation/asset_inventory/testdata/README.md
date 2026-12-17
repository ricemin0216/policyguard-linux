# 合成样例（仅用于回归）

- `sbom_sample.json`：CycloneDX 1.5，6 个组件，覆盖精确匹配、家族匹配、未匹配。
- `packages_sample.csv`：5 行包清单，覆盖 name/group/version 组合。
- `asset_inventory_filled_*.xlsx`：用上述样例跑 `collector.py` 的产物，**不是真实资产数据**。

重跑：

```bash
python collector.py --cyclonedx testdata/sbom_sample.json --output testdata/asset_inventory_filled_sbom.xlsx
python collector.py --csv testdata/packages_sample.csv --output testdata/asset_inventory_filled_csv.xlsx
python -m pytest -q tests/test_asset_collector.py
```
