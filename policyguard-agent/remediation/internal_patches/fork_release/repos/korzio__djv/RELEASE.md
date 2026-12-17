# Internal fork backport: korzio/djv

- 漏洞：CVE-2020-28464 / CWE-94 / 样本 03-126
- 上游修复提交（数据集）：`c2a5adef47a5`
- 补丁来源提交：`48fe9544e1497653d4089209b01e55f3255586eb`
- 父提交（base）：`5227a0637abff6654c60bdf7cf94881260a35c76`
- 提交日期：2020-12-04T11:55:55.000+01:00
- 分支：`policyguard/CVE-2020-28464-c2a5adef`
- 建议 tag：`policyguard-CVE-2020-28464-c2a5adef`
- 补丁：`c2a5adef.patch`（SHA256 `216daa68d88b1a993fa0c4f74b238d1430e07c24eb17cdeed5f0c36c54881c5c`）

## 变更文件

- `lib/djv.js`
- `lib/utils/template.js`
- `test/issues/vulnerability-exec-file-from-schema.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 5227a0637abff6654c60bdf7cf94881260a35c76   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2020-28464-c2a5adef FETCH_HEAD
git am --3way c2a5adef.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2020-28464-c2a5adef
git tag policyguard-CVE-2020-28464-c2a5adef && git push origin policyguard-CVE-2020-28464-c2a5adef
```

## 本地产物校验

- 父快照应用：通过（3 个文件）
- 语法检查：3 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
