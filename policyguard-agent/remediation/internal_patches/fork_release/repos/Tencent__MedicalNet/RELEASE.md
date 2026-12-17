# Internal fork backport: Tencent/MedicalNet

- 漏洞：CVE-2025-13714 / CWE-502 / 样本 10-140
- 上游修复提交（数据集）：`1679f7ced8fd`
- 补丁来源提交：`1679f7ced8fd3e9ce1acc3b86cd840b5abdaa836`
- 父提交（base）：`18c8bb6cd564eb1b964bffef1f4c2283f1ae6e7b`
- 提交日期：2025-11-27T14:39:55.000+08:00
- 分支：`policyguard/CVE-2025-13714-1679f7ce`
- 建议 tag：`policyguard-CVE-2025-13714-1679f7ce`
- 补丁：`1679f7ce.patch`（SHA256 `a5c41489a86668d65e1b8c8aede5d13d4740f5d717b9253f25f52c3b29d24314`）

## 变更文件

- `model.py`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 18c8bb6cd564eb1b964bffef1f4c2283f1ae6e7b   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2025-13714-1679f7ce FETCH_HEAD
git am --3way 1679f7ce.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2025-13714-1679f7ce
git tag policyguard-CVE-2025-13714-1679f7ce && git push origin policyguard-CVE-2025-13714-1679f7ce
```

## 本地产物校验

- 父快照应用：通过（1 个文件）
- 语法检查：1 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
