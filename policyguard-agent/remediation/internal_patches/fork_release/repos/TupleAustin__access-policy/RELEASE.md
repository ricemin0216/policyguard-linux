# Internal fork backport: TupleAustin/access-policy

- 漏洞：CVE-2020-7674 / CWE-94 / 样本 03-022
- 上游修复提交（数据集）：`b5b12e22887a`
- 补丁来源提交：`9f6301fd29400e7b64b181c2a51dc11a3a24590a`
- 父提交（base）：`64d9bdbc32227b59560918d2771d0a446616de77`
- 提交日期：2020-08-06T16:54:45.000+05:30
- 分支：`policyguard/CVE-2020-7674-b5b12e22`
- 建议 tag：`policyguard-CVE-2020-7674-b5b12e22`
- 补丁：`b5b12e22.patch`（SHA256 `b0f02bd1bbca4271b55be69edf1e27c93d10ca2747aa851b325553ef801eae8b`）

## 变更文件

- `lib/encode.js`
- `lib/encode.js`
- `lib/encode.js`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 64d9bdbc32227b59560918d2771d0a446616de77   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2020-7674-b5b12e22 FETCH_HEAD
git am --3way b5b12e22.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2020-7674-b5b12e22
git tag policyguard-CVE-2020-7674-b5b12e22 && git push origin policyguard-CVE-2020-7674-b5b12e22
```

## 本地产物校验

- 父快照应用：通过（3 个文件）
- 语法检查：3 个文件

## Backport 修正

- 补丁回归：replace eval-based template with safe property-path lookup
- 修正提交：`86ad3a0a6ea11427d2ca6d7946ce63177fce5fde`（fix backport: replace eval-based template with safe property-path lookup）
- 分支/tag 已快进/更新到该提交；`verify_published.py` 校验通过（patch-id 与补丁一致）。

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
