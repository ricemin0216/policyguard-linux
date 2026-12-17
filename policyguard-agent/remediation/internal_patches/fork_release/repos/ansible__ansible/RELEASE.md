# Internal fork backport: ansible/ansible

- 漏洞：CVE-2021-3583 / CWE-94 / 样本 03-034
- 上游修复提交（数据集）：`8aa850e3573e`
- 补丁来源提交：`8aa850e3573e48c9a2f12aef84e8a3a6f5ba4847`
- 父提交（base）：`67d2d139975eed0b0c38ce3e0255d5ad06716d47`
- 提交日期：2021-06-11T16:43:22.000-05:00
- 分支：`policyguard/CVE-2021-3583-8aa850e3`
- 建议 tag：`policyguard-CVE-2021-3583-8aa850e3`
- 补丁：`8aa850e3.patch`（SHA256 `64b64c5cc814328c9d4267dce4aac748af6a1c11b1e34bacfceedf306be2c1a9`）

## 变更文件

- `changelogs/fragments/fix_unsafe_newline.yml`
- `lib/ansible/template/__init__.py`
- `test/integration/targets/template/runme.sh`
- `test/integration/targets/template/unsafe.yml`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 67d2d139975eed0b0c38ce3e0255d5ad06716d47   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2021-3583-8aa850e3 FETCH_HEAD
git am --3way 8aa850e3.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2021-3583-8aa850e3
git tag policyguard-CVE-2021-3583-8aa850e3 && git push origin policyguard-CVE-2021-3583-8aa850e3
```

## 本地产物校验

- 父快照应用：通过（4 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
