# Internal fork backport: michaelschwarz/Ajax.NET-Professional

- 漏洞：CVE-2021-43853 / CWE-502 / 样本 10-092
- 上游修复提交（数据集）：`c89e39b9679f`
- 补丁来源提交：`c89e39b9679fcb8ab6644fe21cc7e652cb615e2b`
- 父提交（base）：`aa9b7a3766b02e116dd8bb534173233c6d383bd7`
- 提交日期：2021-12-22T09:24:12.000+01:00
- 分支：`policyguard/CVE-2021-43853-c89e39b9`
- 建议 tag：`policyguard-CVE-2021-43853-c89e39b9`
- 补丁：`c89e39b9.patch`（SHA256 `c53115d64699a82e9b013ffdc449481877bb627247a72c0573c259c0f02a6af2`）

## 变更文件

- `AjaxPro/Utilities/Constant.cs`
- `AjaxPro/core.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin aa9b7a3766b02e116dd8bb534173233c6d383bd7   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2021-43853-c89e39b9 FETCH_HEAD
git am --3way c89e39b9.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2021-43853-c89e39b9
git tag policyguard-CVE-2021-43853-c89e39b9 && git push origin policyguard-CVE-2021-43853-c89e39b9
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
