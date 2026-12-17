# Internal fork backport: neo4j-contrib/neo4j-apoc-procedures

- 漏洞：CVE-2018-1000820 / CWE-611 / 样本 10-008
- 上游修复提交（数据集）：`45bc09c8bd7f`
- 补丁来源提交：`45bc09c8bd7f17283e2a7e85ce3f02cb4be4fd1a`
- 父提交（base）：`eceec75dcd360d5871306c6ab75ae615149e6d6f`
- 提交日期：2018-10-26T13:34:18.000+02:00
- 分支：`policyguard/CVE-2018-1000820-45bc09c8`
- 建议 tag：`policyguard-CVE-2018-1000820-45bc09c8`
- 补丁：`45bc09c8.patch`（SHA256 `0f04fc30c6acb2f034bf9a6d48861fc19952de2ec56029fb05a271ee9a775123`）

## 变更文件

- `src/main/java/apoc/load/Xml.java`
- `src/test/java/apoc/load/XmlTest.java`
- `src/test/resources/xml/xxe.xml`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin eceec75dcd360d5871306c6ab75ae615149e6d6f   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2018-1000820-45bc09c8 FETCH_HEAD
git am --3way 45bc09c8.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2018-1000820-45bc09c8
git tag policyguard-CVE-2018-1000820-45bc09c8 && git push origin policyguard-CVE-2018-1000820-45bc09c8
```

## 本地产物校验

- 父快照应用：通过（3 个文件）
- 语法检查：0 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
