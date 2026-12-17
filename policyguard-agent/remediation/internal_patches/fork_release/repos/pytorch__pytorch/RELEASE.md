# Internal fork backport: pytorch/pytorch

- 漏洞：CVE-2026-24747 / CWE-502 / 样本 10-141
- 上游修复提交（数据集）：`167ad09be5af`
- 补丁来源提交：`167ad09be5af5c52666759412a3804068c6955d1`
- 父提交（base）：`bcbb45b74647c698db1f3a0cde6ebd6009afe59b`
- 提交日期：2025-09-17T18:17:26.000Z
- 分支：`policyguard/CVE-2026-24747-167ad09b`
- 建议 tag：`policyguard-CVE-2026-24747-167ad09b`
- 补丁：`167ad09b.patch`（SHA256 `d54dba705a40665d949c1e2059c36f4a714bd0395cf96737af022becdb426d36`）

## 变更文件

- `test/optim/test_lrscheduler.py`
- `torch/optim/swa_utils.py`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin bcbb45b74647c698db1f3a0cde6ebd6009afe59b   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2026-24747-167ad09b FETCH_HEAD
git am --3way 167ad09b.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2026-24747-167ad09b
git tag policyguard-CVE-2026-24747-167ad09b && git push origin policyguard-CVE-2026-24747-167ad09b
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：2 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
