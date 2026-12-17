---
name: expand-samples
description: Policy Guard 0.3.0 固化样本扩充、精确金标准、三链路评估和跨平台交付回归。适用于扩样、重新验收、引擎或规则变更后的复验。
---

# 扩充样本与验收回归

更新日期：2026-10-26。工作目录以当前项目为准，路径和端口不硬编码为 Windows 历史环境。

## 标注纪律

1. 根据输入和源码语义先编写期望，再观察程序输出。不得将生成器/校验器输出直接复制为金标准。
2. 保留失败、误报、漏报和能力缺口。修实现后重跑，标签变更须说明独立语义理由并保留历史。
3. 样本属于内部合成回归集，不声称第三方独立评测或真实漏洞动态确认。

## 三条验收链路

- 确认记录：`samples/vulns/*.json`，当前104条、19类。新增时优先标注所需/禁止策略类型、Host/路径、载荷字段、IP范围等，避免任意规则即成功。
- 策略检查：`samples/policy_cases/*.json`，当前86例。必须写 `expected_integrity_issues` 的规则ID/代码/严重度多重集合，并写冲突规则对/代码。空列表也要显式标注，次数必须比较。
- 代码与上传：`samples/scanning_cases/` 63例及 `samples/workflow_cases/manifest.json` 14场景。源码检测的precision/recall/一致率单独统计，不借用策略生成的90%指标。

## 复验命令

macOS当前环境：

```sh
.venv-macos/bin/python eval/run_eval.py --output reports/evaluation-0.3.0.json
.venv-macos/bin/python eval/run_scan_eval.py
.venv-macos/bin/python eval/run_workflow_eval.py
POLICY_GUARD_NODE=/path/to/node .venv-macos/bin/python eval/run_rasp_eval.py
POLICY_GUARD_NODE=/path/to/node .venv-macos/bin/python -m pytest -q --junitxml reports/test-results-0.3.0.xml
.venv-macos/bin/python packaging/build.py --onefile
.venv-macos/bin/python packaging/smoke_onefile.py --output reports/onefile-smoke-0.3.0.json
.venv-macos/bin/python packaging/make_zip.py --source
```

Windows使用本机 `.venv\Scripts\python.exe`，并安装本机Semgrep core后执行同样脚本。不得将macOS原生包等同于Windows已验收。

## 发布检查

- 原指标：≥7种建议、确认记录生成率≥90%、策略案例精确一致率≥90%。同时报告实际分母、问题实例FP/FN。
- 扫描指标：报告60主样本及全部63例，保留3项能力缺口。没有新增扫描90%合同时不虚构门槛，更不能把实际78.33%写成100%。
- 上传14场景为当前内部工作流回归门，失败则处理或明确未通过。
- 缺引擎、超时、解析失败要明确记录，不能按无漏洞计成功。
- 样本和实现变动后重建原生包，核对包内样本与源码一致，保存二进制/规则/样本哈希与修复前报告。
- 更新 `验收说明.md`、`验收口径与边界.md` 和README。真实产品加载、拦截、合法流量、Windows实测与设备自动下发按实际状态记录。

## Resources

- `references/coverage-semantics.md`：当前输入与检查语义
- `references/payload-corpus.md`：历史语料参考来源，未作为运行时Skills集成
