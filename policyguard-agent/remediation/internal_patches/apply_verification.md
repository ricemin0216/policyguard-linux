# 28 个内部补丁应用校验

- 方法：`git fetch --depth=2 <fix>`，检出 `FETCH_HEAD^`，`git apply --check <patch>`。
- 可应用 = 补丁能干净打到修复提交父版本；冲突/不可应用 = 需要人工 rebase 或调整。

## 统计

- 可应用: 28

## 结果

| 仓库 | 补丁数 | 判定 | 错误摘要 |
| --- | ---: | --- | --- |
| adi928/ipycache | 1 | 可应用 |  |
| adriano-di-giovanni/node-df | 1 | 可应用 |  |
| ansible/ansible | 1 | 可应用 |  |
| apache/activemq-artemis | 1 | 可应用 |  |
| apache/inlong | 1 | 可应用 |  |
| cvandeplas/pystemon | 1 | 可应用 |  |
| eggjs/egg-scripts | 1 | 可应用 |  |
| garimpeiro-it/node-key-sender | 1 | 可应用 |  |
| gventuri/pandas-ai | 1 | 可应用 |  |
| jas-/node-libnmap | 1 | 可应用 |  |
| KBNLresearch/digger | 1 | 可应用 |  |
| korzio/djv | 1 | 可应用 |  |
| KyleRoss/windows-cpu | 1 | 可应用 |  |
| michaelschwarz/Ajax.NET-Professional | 1 | 可应用 |  |
| mikeerickson/cd-messenger | 1 | 可应用 |  |
| mooz/node-pdf-image | 1 | 可应用 |  |
| neo4j-contrib/neo4j-apoc-procedures | 1 | 可应用 |  |
| nuxeo/richfaces | 1 | 可应用 |  |
| pytorch/pytorch | 1 | 可应用 |  |
| rohe/pysaml2 | 1 | 可应用 |  |
| stevemao/git-dummy-commit | 1 | 可应用 |  |
| Tencent/MedicalNet | 1 | 可应用 |  |
| TRomesh/ffmpegdotjs | 1 | 可应用 |  |
| tuhh-softsec/Vul4J | 1 | 可应用 |  |
| TupleAustin/access-policy | 1 | 可应用 |  |
| UmbraEngineering/ps | 1 | 可应用 |  |
| Wechat-Group/WxJava | 1 | 可应用 |  |
| wso2/carbon-analytics-common | 1 | 可应用 |  |