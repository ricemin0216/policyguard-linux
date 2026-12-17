# Internal fork backport: garimpeiro-it/node-key-sender

- 漏洞：CVE-2020-7627 / CWE-94 / 样本 03-019
- 上游修复提交（数据集）：`bea7d317576e`
- 补丁来源提交：`07f00574fa453cf84d37ea907ccf28d54b1ca439`
- 父提交（base）：`795eafea5f136c555fa247b5ed3be5bcd42046a8`
- 提交日期：2020-08-24T23:43:51.000+05:30
- 分支：`policyguard/CVE-2020-7627-bea7d317`
- 建议 tag：`policyguard-CVE-2020-7627-bea7d317`
- 补丁：`bea7d317.patch`（SHA256 `a2add757526dac4c27feb9c6e1c06ed98ddde2fc2aa0b5cfc75a9cdace126b42`）

## 变更文件

- `key-sender.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 795eafea5f136c555fa247b5ed3be5bcd42046a8   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2020-7627-bea7d317 FETCH_HEAD
git am --3way bea7d317.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2020-7627-bea7d317
git tag policyguard-CVE-2020-7627-bea7d317 && git push origin policyguard-CVE-2020-7627-bea7d317
```

## 本地产物校验

- 父快照应用：通过（1 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
