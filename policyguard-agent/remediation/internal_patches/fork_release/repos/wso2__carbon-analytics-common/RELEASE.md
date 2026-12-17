# Internal fork backport: wso2/carbon-analytics-common

- 漏洞：CVE-2020-12719 / CWE-611 / 样本 10-024
- 上游修复提交（数据集）：`a519819c9a3a`
- 补丁来源提交：`a519819c9a3a9beed3721b043711bb1eb5c07897`
- 父提交（base）：`5618b8751f2ee9ca9a13d22ead9ee11a015d245d`
- 提交日期：2019-11-26T11:21:46.000+05:30
- 分支：`policyguard/CVE-2020-12719-a519819c`
- 建议 tag：`policyguard-CVE-2020-12719-a519819c`
- 补丁：`a519819c.patch`（SHA256 `fa2d912f558b10ac5ad41f47a65641bd443bcca5e768bd1c24807618e5108a3a`）

## 变更文件

- `components/event-publisher/org.wso2.carbon.event.publisher.core/src/main/java/org/wso2/carbon/event/publisher/core/internal/CarbonEventPublisherService.java`
- `components/event-publisher/org.wso2.carbon.event.publisher.core/src/main/java/org/wso2/carbon/event/publisher/core/internal/util/EventPublisherUtil.java`

## 应用与发布

```bash
git clone <internal-fork-url> repo
cd repo
git fetch origin 5618b8751f2ee9ca9a13d22ead9ee11a015d245d   # fork 必须已镜像该父提交
git checkout -B policyguard/CVE-2020-12719-a519819c FETCH_HEAD
git am --3way a519819c.patch
# 如果 git am 失败：git am --abort; git apply --index <patch>; git commit
# 运行该仓库单测/构建/恶意输入回归，生成 SBOM
git push -u origin policyguard/CVE-2020-12719-a519819c
git tag policyguard-CVE-2020-12719-a519819c && git push origin policyguard-CVE-2020-12719-a519819c
```

## 本地产物校验

- 父快照应用：通过（2 个文件）
- 语法检查：0 个文件

## 边界

- 这是内部 backport，不是上游发布；未运行完整构建和业务回归前，不得标记为“已修复”。
- 合并后保留上游作者信息；发布说明中注明上游修复提交。
- 后续上游发布包含修复后，应切回官方版本并删除内部分支/tag。
