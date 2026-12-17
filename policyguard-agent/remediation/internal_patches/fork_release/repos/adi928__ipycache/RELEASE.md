# Internal fork backport: adi928/ipycache

- 漏洞：CVE-2019-7539 / CWE-94 / 样本 03-013
- 上游修复提交（数据集）：`c73a726744c9`
- 补丁来源提交：`c73a726744c90cc2cb200b159edbaf5deddcb753`
- 父提交（base）：`2c334c5885b9136ade0010770e3c895aa9075e80`
- 提交日期：2020-02-03T21:27:30.000-05:00
- 分支：`policyguard/CVE-2019-7539-c73a7267`
- 建议 tag：`policyguard-CVE-2019-7539-c73a7267`
- 补丁：`c73a7267.patch`（SHA256 `89b1694f131ceba6c283ef687f04c4d6645d46eb492413491a5307cd1d74f75e`）

## 变更文件

- `ipycache.py`
- `test_ipycache.py`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 2c334c5885b9136ade0010770e3c895aa9075e80   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2019-7539-c73a7267 FETCH_HEAD
git am --3way c73a7267.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2019-7539-c73a7267
git tag policyguard-CVE-2019-7539-c73a7267 && git push origin policyguard-CVE-2019-7539-c73a7267
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：2 个文件

## Backport 修正

- 补丁回归：use restricted_loads result when loading cached variables
- 修正提交：`afa551c8eb345ca13022330935aaa1c386ce8bee`（fix backport: use restricted_loads result when loading cached variables）
- 分支/tag 已快进/更新到该提交；`verify_published.py` 校验通过（patch-id 与补丁一致）。

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
