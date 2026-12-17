# 79 个中置信度 tag：最小修复版核对结果

- 方法：GitHub compare API，`fix...tag` 返回 `ahead/identical` 视为包含修复；稳定 releases 按发布时间从旧到新，第一个包含修复的 tag 为最小修复版。
- 结果：31 组已证明最小，36 组实际最小更早已回写，12 组当前稳定 tag 不包含修复。

## 统计

- 已证明最小：31
- 非最小（已回写更早版本）：36
- 不包含修复：12
- 合计：79

## 不包含修复（12 组）

这些 tag 与修复提交 compare 为 behind/diverged，不能作为升级目标；tracker 已改为“需内部补丁/代码修复”。

| 仓库 | CWE | 当前 tag |
| --- | --- | --- |
| ansible/ansible | CWE-94 | 修复提交（当前稳定 tag 均不含修复） |
| apache/activemq-artemis | CWE-611 | 修复提交（当前稳定 tag 均不含修复） |
| eggjs/egg-scripts | CWE-78 | 修复提交（当前稳定 tag 均不含修复） |
| gventuri/pandas-ai | CWE-94 | 修复提交（当前稳定 tag 均不含修复） |
| jas-/node-libnmap | CWE-78 | 修复提交（当前稳定 tag 均不含修复） |
| KyleRoss/windows-cpu | CWE-78 | 修复提交（当前稳定 tag 均不含修复） |
| neo4j-contrib/neo4j-apoc-procedures | CWE-611 | 修复提交（当前稳定 tag 均不含修复） |
| nuxeo/richfaces | CWE-502 | 修复提交（当前稳定 tag 均不含修复） |
| rohe/pysaml2 | CWE-611 | 修复提交（当前稳定 tag 均不含修复） |
| UmbraEngineering/ps | CWE-78 | 修复提交（当前稳定 tag 均不含修复） |
| Wechat-Group/WxJava | CWE-611 | 修复提交（当前稳定 tag 均不含修复） |
| wso2/carbon-analytics-common | CWE-611 | 修复提交（当前稳定 tag 均不含修复） |

## 非最小示例（36 组已回写）

| 仓库 | CWE | 回写后的最小 tag |
| --- | --- | --- |
| apache/pinot | CWE-94 | release-0.11.0 |
| apache/tomee | CWE-502 | tomee-project-10.0.0 |
| browserify/static-eval | CWE-94 | v2.0.3 |
| codecov/codecov-node | CWE-78 | v3.8.0 |
| CycloneDX/cyclonedx-core-java | CWE-611 | cyclonedx-core-java-11.0.1 |
| dataease/dataease | CWE-502 | v2.3.0 |
| deepset-ai/haystack | CWE-1336 | v2.11.2 |
| dogtagpki/pki | CWE-611 | v11.4.3 |
| eXist-db/exist | CWE-611 | eXist-5.1.0 |
| facebookresearch/ParlAI | CWE-502 | v1.1.0 |
| feathersjs-ecosystem/feathers-sequelize | CWE-89 | v7.0.1 |
| geotools/geotools | CWE-94 | 32.0 |
| jenkinsci/jenkins | CWE-502 | jenkins-2.526 |
| jenkinsci/m2release-plugin | CWE-611 | m2release-0.16.4 |
| jenkinsci/script-security-plugin | CWE-78 | 1229.v4880b_b_e905a_6 |

## 已证明最小示例（31 组）

| 仓库 | CWE | tag |
| --- | --- | --- |
| apache/tika | CWE-611 | 3.3.2 |
| alanshaw/markdown-pdf | CWE-94 | v9.0.0 |
| apache/camel | CWE-611 | camel-4.22.0 |
| awspilot/cli-lambda-deploy | CWE-78 | v1.0.6 |
| BigBadaboom/androidsvg | CWE-611 | Release_1.3 |
| binary-husky/gpt_academic | CWE-502 | version3.74 |
| e-Contract/dssp | CWE-611 | dssp-1.3.3 |
| erelsgl/limdu | CWE-78 | v1.0.0 |
| expressjs/morgan | CWE-94 | 1.9.1 |
| fagbokforlaget/pdfinfojs | CWE-78 | v0.4.1 |
| FasterXML/jackson-databind | CWE-502 | jackson-databind-3.2.3 |
| FasterXML/jackson-dataformat-xml | CWE-611 | jackson-dataformat-xml-3.2.3 |
| FasterXML/woodstox | CWE-502 | woodstox-core-6.6.1 |
| folio-org/spring-module-core | CWE-89 | v1.1.3 |
| guybedford/devcert | CWE-78 | 0.4.7 |

## 全部 79 组

| 仓库 | CWE | 目标 tag | 判定 |
| --- | --- | --- | --- |
| apache/tika | CWE-611 | 3.3.2 | 已证明最小 |
| alanshaw/markdown-pdf | CWE-94 | v9.0.0 | 已证明最小 |
| ansible/ansible | CWE-94 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| apache/activemq-artemis | CWE-611 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| apache/camel | CWE-611 | camel-4.22.0 | 已证明最小 |
| apache/pinot | CWE-94 | release-0.11.0 | 非最小，最小为 release-0.11.0 |
| apache/tomee | CWE-502 | tomee-project-10.0.0 | 非最小，最小为 tomee-project-10.0.0 |
| awspilot/cli-lambda-deploy | CWE-78 | v1.0.6 | 已证明最小 |
| BigBadaboom/androidsvg | CWE-611 | Release_1.3 | 已证明最小 |
| binary-husky/gpt_academic | CWE-502 | version3.74 | 已证明最小 |
| browserify/static-eval | CWE-94 | v2.0.3 | 非最小，最小为 v2.0.3 |
| codecov/codecov-node | CWE-78 | v3.8.0 | 非最小，最小为 v3.8.0 |
| CycloneDX/cyclonedx-core-java | CWE-611 | cyclonedx-core-java-11.0.1 | 非最小，最小为 cyclonedx-core-java-11.0.1 |
| dataease/dataease | CWE-502 | v2.3.0 | 非最小，最小为 v2.3.0 |
| deepset-ai/haystack | CWE-1336 | v2.11.2 | 非最小，最小为 v2.11.2 |
| dogtagpki/pki | CWE-611 | v11.4.3 | 非最小，最小为 v11.4.3 |
| e-Contract/dssp | CWE-611 | dssp-1.3.3 | 已证明最小 |
| eggjs/egg-scripts | CWE-78 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| erelsgl/limdu | CWE-78 | v1.0.0 | 已证明最小 |
| eXist-db/exist | CWE-611 | eXist-5.1.0 | 非最小，最小为 eXist-5.1.0 |
| expressjs/morgan | CWE-94 | 1.9.1 | 已证明最小 |
| facebookresearch/ParlAI | CWE-502 | v1.1.0 | 非最小，最小为 v1.1.0 |
| fagbokforlaget/pdfinfojs | CWE-78 | v0.4.1 | 已证明最小 |
| FasterXML/jackson-databind | CWE-502 | jackson-databind-3.2.3 | 已证明最小 |
| FasterXML/jackson-dataformat-xml | CWE-611 | jackson-dataformat-xml-3.2.3 | 已证明最小 |
| FasterXML/woodstox | CWE-502 | woodstox-core-6.6.1 | 已证明最小 |
| feathersjs-ecosystem/feathers-sequelize | CWE-89 | v7.0.1 | 非最小，最小为 v7.0.1 |
| folio-org/spring-module-core | CWE-89 | v1.1.3 | 已证明最小 |
| geotools/geotools | CWE-94 | 32.0 | 非最小，最小为 32.0 |
| guybedford/devcert | CWE-78 | 0.4.7 | 已证明最小 |
| gventuri/pandas-ai | CWE-94 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| hydralabs/pyamf | CWE-611 | v0.8.0 | 已证明最小 |
| iterative/PyDrive2 | CWE-502 | 1.16.2 | 已证明最小 |
| iximiuz/node-diskusage-ng | CWE-78 | v1.0.0 | 已证明最小 |
| jas-/node-libnmap | CWE-78 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| jenkinsci/jenkins | CWE-502 | jenkins-2.526 | 非最小，最小为 jenkins-2.526 |
| jenkinsci/m2release-plugin | CWE-611 | m2release-0.16.4 | 非最小，最小为 m2release-0.16.4 |
| jenkinsci/nuget-plugin | CWE-611 | nuget-1.1 | 已证明最小 |
| jenkinsci/perfecto-plugin | CWE-78 | perfecto-1.20 | 已证明最小 |
| jenkinsci/script-security-plugin | CWE-78 | 1229.v4880b_b_e905a_6 | 非最小，最小为 1229.v4880b_b_e905a_6 |
| jmrozanec/cron-utils | CWE-94 | 9.1.6 | 已证明最小 |
| jmurty/java-xmlbuilder | CWE-611 | v1.2 | 已证明最小 |
| kovidgoyal/calibre | CWE-502 | v6.10.0 | 非最小，最小为 v6.10.0 |
| kylefarris/clamscan | CWE-94 | v1.3.1 | 非最小，最小为 v1.3.1 |
| KyleRoss/windows-cpu | CWE-78 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| mapfish/mapfish-print | CWE-611 | release/3.25.0 | 非最小，最小为 release/3.25.0 |
| melisplatform/melis-cms | CWE-502 | v5.0.1 | 非最小，最小为 v5.0.1 |
| melisplatform/melis-front | CWE-502 | v5.0.1 | 非最小，最小为 v5.0.1 |
| miltonio/milton2 | CWE-611 | 2.7.3.0 | 非最小，最小为 2.7.3.0 |
| MoOx/reduce-css-calc | CWE-94 | 1.2.5 | 非最小，最小为 1.2.5 |
| NationalSecurityAgency/emissary | CWE-502 | 6.6.0 | 非最小，最小为 6.6.0 |
| neo4j-contrib/neo4j-apoc-procedures | CWE-611 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| nuxeo/richfaces | CWE-502 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| NYUCCL/psiTurk | CWE-94 | v3.2.1 | 已证明最小 |
| OpenOLAT/OpenOLAT | CWE-611 | OpenOLAT_21.1.0 | 已证明最小 |
| OpenRefine/OpenRefine | CWE-611 | 3.2 | 非最小，最小为 3.2 |
| pikepdf/pikepdf | CWE-611 | v8.5.3 | 非最小，最小为 v8.5.3 |
| pydata/numexpr | CWE-94 | v2.8.5 | 非最小，最小为 v2.8.5 |
| Qiskit/qiskit-ibm-runtime | CWE-502 | 0.21.2 | 非最小，最小为 0.21.2 |
| redisson/redisson | CWE-502 | redisson-3.22.0 | 非最小，最小为 redisson-3.22.0 |
| rohe/pysaml2 | CWE-611 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| skoranga/node-dns-sync | CWE-94 | v0.1.3 | 已证明最小 |
| soyuka/pidusage | CWE-78 | v2.0.17 | 已证明最小 |
| spring-projects/spring-batch | CWE-502 | 4.2.4.RELEASE | 非最小，最小为 4.2.4.RELEASE |
| spring-projects/spring-integration | CWE-611 | v6.1.2 | 非最小，最小为 v6.1.2 |
| swagger-api/swagger-parser | CWE-502 | v1.0.47 | 非最小，最小为 v1.0.47 |
| tensorflow/tensorflow | CWE-502 | v2.7.0 | 非最小，最小为 v2.7.0 |
| tiaanduplessis/kill-port | CWE-78 | v1.3.2 | 已证明最小 |
| traccar/traccar | CWE-611 | v4.3 | 非最小，最小为 v4.3 |
| triplea-game/triplea | CWE-611 | 2026-09.16.15781 | 非最小，最小为 2026-09.16.15781 |
| UmbraEngineering/ps | CWE-78 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| vincentmorneau/apex-publish-static-files | CWE-78 | v2.0.2 | 非最小，最小为 v2.0.2 |
| vvakame/fs-git | CWE-78 | v1.0.2 | 已证明最小 |
| vvo/node-whereis | CWE-94 | v0.4.1 | 已证明最小 |
| Wechat-Group/WxJava | CWE-611 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| wso2/carbon-analytics-common | CWE-611 | 修复提交（当前稳定 tag 均不含修复） | 不包含修复 |
| zamotany/logkitty | CWE-78 | v0.7.1 | 已证明最小 |
| zmister2016/mrdoc | CWE-502 | v0.9.3 | 非最小，最小为 v0.9.3 |
| zwczou/weixin-python | CWE-611 | v0.5.5 | 已证明最小 |

> 中置信度 tag 已全部用 compare 核对；非最小项已回写更早的最小包含修复 tag；不包含修复项不能升级，需内部补丁或代码修复。