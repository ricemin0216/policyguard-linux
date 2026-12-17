# Internal fork backport: KyleRoss/windows-cpu

- 漏洞：CVE-2017-1000219 / CWE-78 / 样本 03-101
- 上游修复提交（数据集）：`b75e19aa2f74`
- 补丁来源提交：`b75e19aa2f7459a9506bceb577ba2341fe273117`
- 父提交（base）：`da656c1a9d5edbf4e8bf0640f349aeb714a4f1a0`
- 提交日期：2017-04-13T00:32:09.000-04:00
- 分支：`policyguard/CVE-2017-1000219-b75e19aa`
- 建议 tag：`policyguard-CVE-2017-1000219-b75e19aa`
- 补丁：`b75e19aa.patch`（SHA256 `2b9f9c03abaf629f322d82729c863292e59af465641d2d8f1ff823ca0de55bdb`）

## 变更文件

- `index.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin da656c1a9d5edbf4e8bf0640f349aeb714a4f1a0   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2017-1000219-b75e19aa FETCH_HEAD
git am --3way b75e19aa.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2017-1000219-b75e19aa
git tag policyguard-CVE-2017-1000219-b75e19aa && git push origin policyguard-CVE-2017-1000219-b75e19aa
```

## 本地产物校验

- 父快照应用：通过（1 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
