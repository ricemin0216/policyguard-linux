# Internal fork backport: tuhh-softsec/Vul4J

- 漏洞：CVE-2016-6798 / CWE-611 / 样本 10-004
- 上游修复提交（数据集）：`fb2719e8299f`
- 补丁来源提交：`fb2719e8299fadddae62245482de112052a0e08c`
- 父提交（base）：`2e8c7a1aeebacd275f21d88edede79117f84b4f7`
- 提交日期：2016-08-10T09:57:15.000Z
- 分支：`policyguard/CVE-2016-6798-fb2719e8`
- 建议 tag：`policyguard-CVE-2016-6798-fb2719e8`
- 补丁：`fb2719e8.patch`（SHA256 `bb2f63b0577985cf4b9783de2f7546139d6788e2624030177134a2895c7e12f7`）

## 变更文件

- `bundles/extensions/xss/src/main/java/org/apache/sling/xss/impl/XSSAPIImpl.java`
- `bundles/extensions/xss/src/test/java/org/apache/sling/xss/impl/XSSAPIImplTest.java`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 2e8c7a1aeebacd275f21d88edede79117f84b4f7   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2016-6798-fb2719e8 FETCH_HEAD
git am --3way fb2719e8.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2016-6798-fb2719e8
git tag policyguard-CVE-2016-6798-fb2719e8 && git push origin policyguard-CVE-2016-6798-fb2719e8
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：0 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
