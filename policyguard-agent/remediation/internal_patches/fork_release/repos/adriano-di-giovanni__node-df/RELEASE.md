# Internal fork backport: adriano-di-giovanni/node-df

- 漏洞：CVE-2019-15597 / CWE-94 / 样本 03-012
- 上游修复提交（数据集）：`72bcceab653b`
- 补丁来源提交：`72bcceab653bc064583d438072eb20f2d73654be`
- 父提交（base）：`c0b554a9ed73eef970ce5d72cf3ec2d89c542a5d`
- 提交日期：2020-02-22T16:56:01.000+05:30
- 分支：`policyguard/CVE-2019-15597-72bcceab`
- 建议 tag：`policyguard-CVE-2019-15597-72bcceab`
- 补丁：`72bcceab.patch`（SHA256 `7527de1bb93fdac953e27e10e34e0486905ddb5b28a961035397029c756ffcc5`）

## 变更文件

- `lib/index.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin c0b554a9ed73eef970ce5d72cf3ec2d89c542a5d   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2019-15597-72bcceab FETCH_HEAD
git am --3way 72bcceab.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2019-15597-72bcceab
git tag policyguard-CVE-2019-15597-72bcceab && git push origin policyguard-CVE-2019-15597-72bcceab
```

## 本地产物校验

- 父快照应用：通过（1 个文件）
- 语法检查：1 个文件

## Backport 修正

- 补丁回归：invoke df via execFile to avoid shell escaping regression
- 修正提交：`78e00bd1315bac66b847f1ea3c35bce5d5ea8003`（fix backport: invoke df via execFile to avoid shell escaping regression）
- 分支/tag 已快进/更新到该提交；`verify_published.py` 校验通过（patch-id 与补丁一致）。

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
