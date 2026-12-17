# 合成 SBOM 回归样例

仅用于验证 `validate_sbom_submissions.py`，**不是真实资产**：

- PG-001：tika-core 3.2.0，目标 3.3.2 → 受影响。
- PG-008：apache-airflow 2.9.3，目标 2.9.3 → 可能已修复。
- PG-009：camel-core 4.22.0（家族匹配），目标 4.22.0 → 可能已修复。
- PG-017：mongoose 8.7.0，目标 8.8.3 → 受影响。
- PG-002：只有无关组件 → 未匹配/需补充。

重新生成：

```bash
python validate_sbom_submissions.py --submissions testdata/submissions \
  --output testdata/sbom_collection_90_filled_test.xlsx \
  --report testdata/validation_report_test.csv
```
