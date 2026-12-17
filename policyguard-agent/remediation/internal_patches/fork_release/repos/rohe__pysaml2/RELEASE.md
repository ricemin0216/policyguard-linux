# Internal fork backport: rohe/pysaml2

- 漏洞：CVE-2016-10149 / CWE-611 / 样本 10-068
- 上游修复提交（数据集）：`6e09a25d9b4b`
- 补丁来源提交：`6e09a25d9b4b7aa7a506853210a9a14100b8bc9b`
- 父提交（base）：`78261b9ae13c3855b33009cb1c5abc2c45839828`
- 提交日期：2016-10-31T11:56:48.000+11:00
- 分支：`policyguard/CVE-2016-10149-6e09a25d`
- 建议 tag：`policyguard-CVE-2016-10149-6e09a25d`
- 补丁：`6e09a25d.patch`（SHA256 `d88e609de31abd0b93fc130f6b3a6ec4a588db3383770f44379350ba4f8a4f02`）

## 变更文件

- `setup.py`
- `src/saml2/__init__.py`
- `src/saml2/pack.py`
- `src/saml2/soap.py`
- `tests/test_03_saml2.py`
- `tests/test_43_soap.py`
- `tests/test_51_client.py`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 78261b9ae13c3855b33009cb1c5abc2c45839828   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2016-10149-6e09a25d FETCH_HEAD
git am --3way 6e09a25d.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2016-10149-6e09a25d
git tag policyguard-CVE-2016-10149-6e09a25d && git push origin policyguard-CVE-2016-10149-6e09a25d
```

## 本地产物校验

- 父快照应用：通过（7 个文件）
- 语法检查：7 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
