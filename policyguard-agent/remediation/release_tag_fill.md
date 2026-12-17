# 99 组 tag 待核对：GitHub Release 回查

- 方式：releases.atom + commit patch 日期；不占 GitHub API 配额。
- 高：release 内容命中 CVE/修复 SHA。
- 中：按修复提交日期选最新 feed 中的最早稳定 release；**是较新稳定版，不保证是最小修复版**。
- 低：feed 无稳定 release，保留修复提交/tag 待核对。

## 统计

- 目标版本已填（严重组）: 144
- 当前范围已填: 44
- Release 高: 4
- Release 中: 79
- Release 低: 16

## 结果

| 仓库 | CWE | CVE | 修复提交 | 目标 tag | 置信度 | 依据 |
| --- | --- | --- | --- | --- | --- | --- |
| apache/tika | CWE-611 | CVE-2018-11761, CVE-2025-54988 | 4e67928412ad56333d400f3728ecdb59d07d9d63 | 3.3.2 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| adi928/ipycache | CWE-94 | CVE-2019-7539 | c73a726744c90cc2cb200b159edbaf5deddcb753 | 修复提交 c73a7267（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| adriano-di-giovanni/node-df | CWE-94 | CVE-2019-15597 | 72bcceab653bc064583d438072eb20f2d73654be | 修复提交 72bcceab（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| alanshaw/markdown-pdf | CWE-94 | CVE-2018-3770 | 5a3d30d1b1ea26702be671e6cbce2dc093e8604f | v9.0.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| ansible/ansible | CWE-94 | CVE-2021-3583 | 8aa850e3573e48c9a2f12aef84e8a3a6f5ba4847 | v2.19.15 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| apache/activemq-artemis | CWE-611 | CVE-2015-3208 | 48d9951d879e0c8cbb59d4b64ab59d53ef88310d | 2.43.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| apache/camel | CWE-611 | CVE-2015-0263 | 7d19340bcdb42f7aae584d9c5003ac4f7ddaee36 | camel-4.22.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| apache/inlong | CWE-502 | CVE-2023-43668 | 46c4e96a84839bd540f47c659c9d8576e393da02 | 修复提交（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| apache/pinot | CWE-94 | CVE-2022-26112 | b672af1b9f2ffdea1312207f63b5f8b90bdd1b56 | release-1.1.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| apache/tomee | CWE-502 | CVE-2015-8581 | 58cdbbef9c77ab2b44870f9d606593b49cde76d9 | tomee-project-10.1.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| awspilot/cli-lambda-deploy | CWE-78 | CVE-2019-10777 | 0985a18bffb265817bc84836c9a65f2bb04a51ac | v1.0.6 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| BigBadaboom/androidsvg | CWE-611 | CVE-2017-1000498 | 44e4fbf1d0f6db295df34601972741d4cf706cbd | Release_1.3 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| binary-husky/gpt_academic | CWE-502 | CVE-2024-31224 | 8af6c0cab6d96f5c4520bec85b24802e6e823f35 | version3.74 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| bonitasoft/bonita-connector-webservice | CWE-611 | CVE-2020-36640 | a12ad691c05af19e9061d7949b6b828ce48815d5 | 1.3.1 | 高（Release 内容命中） | GitHub Release 内容命中 CVE/修复 SHA |
| browserify/static-eval | CWE-94 | CVE-2017-16226 | c06f1b8c0a0cd1cc989c025fbb4c5776fc661c2c | 2.0.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| codecentric/spring-boot-admin | CWE-94 | CVE-2022-46166 | c14c3ec12533f71f84de9ce3ce5ceb7991975f75 | 2.6.10; 2.7.8 | 高（Release 内容命中） | GitHub API Release 内容命中 CVE/修复 SHA |
| codecov/codecov-node | CWE-78 | CVE-2020-15123 | c0711c656686e902af2cd92d6aecc8074de4d83d | v3.7.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| cvandeplas/pystemon | CWE-502 | CVE-2021-27213 | dbeb87afefdb63de2f4cff69b6f10c5965d14b54 | 修复提交 dbeb87af（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| CycloneDX/cyclonedx-core-java | CWE-611 | CVE-2025-64518 | 731b8029ab917353e08d675973f5905644ab1826 | cyclonedx-core-java-12.0.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| dataease/dataease | CWE-502 | CVE-2024-23328 | 4128adf5fc4592b55fa1722a53b178967545d46a | v2.10.26 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| deepset-ai/haystack | CWE-1336 | CVE-2024-41950 | 3fed1366c448b02189851bf08166c1f6477a02b0 | v3.4.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| dogtagpki/pki | CWE-611 | CVE-2022-2414 | 4e893243d72ad766558c10c907841f5f9c047055 | v11.9.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| e-Contract/dssp | CWE-611 | CVE-2016-15011 | ec4238349691ec66dd30b416ec6eaab02d722302 | dssp-1.3.3 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| eggjs/egg-scripts | CWE-78 | CVE-2018-3786 | b98fd03d1e3aaed68004b881f0b3d42fe47341dd | 2.15.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| erelsgl/limdu | CWE-78 | CVE-2020-4066 | 03475a6a6bb253de6fad8f7f39cfb3504f11438d | v1.0.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| eXist-db/exist | CWE-611 | CVE-2018-1000823 | e78ae1a52dd1ad5db5b6ab68e628e18987062d6b | eXist-4.11.2 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| expressjs/morgan | CWE-94 | CVE-2019-5413 | e329663836809de4be557b200a5b983ab8b4e6c2 | 1.9.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| facebookresearch/ParlAI | CWE-502 | CVE-2021-39207 | 507d066ef432ea27d3e201da08009872a2f37725 | v1.2.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| fagbokforlaget/pdfinfojs | CWE-78 | CVE-2018-3746 | 5cc59cd8aa13ca8d16bb41da8affdfef370ad4fd | v0.4.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| FasterXML/jackson-databind | CWE-502 | CVE-2017-17485 | 2235894210c75f624a3d0cd60bfb0434a20a18bf | jackson-databind-3.2.3 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| FasterXML/jackson-dataformat-xml | CWE-611 | CVE-2016-3720 | f0f19a4c924d9db9a1e2830434061c8640092cc0 | jackson-dataformat-xml-3.2.3 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| FasterXML/woodstox | CWE-502 | CVE-2022-40151 | 7e93907e9c98270e76e20d55c4d35bd600edbb20 | woodstox-core-6.6.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| feathersjs-ecosystem/feathers-sequelize | CWE-89 | CVE-2022-29822 | 0f2d85f0b2d556f2b6c70423dcebdbd29d95e3dc | v7.0.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| ff4j/ff4j | CWE-94 | CVE-2022-44262 | 62d03140f3bfbd380d0f4b4e5a94dcb8baa9d9c6 | 1.9 | 高（Release 内容命中） | GitHub Release 内容命中 CVE/修复 SHA |
| folio-org/spring-module-core | CWE-89 | CVE-2022-4963 | d374a5f77e6b58e36f0e0e4419be18b95edcd7ff | v1.1.3 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| garimpeiro-it/node-key-sender | CWE-94 | CVE-2020-7627 | bea7d317576efa981536a6bf4dd3ff2f5660be44 | 修复提交 bea7d317（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| geotools/geotools | CWE-94 | CVE-2024-36401 | f0c9961dc4d40c5acfce2169fab92805738de5ea | 34.3 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| guybedford/devcert | CWE-78 | CVE-2019-10778 | 571f4e6d077f7f21c6aed655ae380d85a7a5d3b8 | 0.4.7 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| gventuri/pandas-ai | CWE-94 | CVE-2023-39660 | 3aac79be8fc1d18b53d66a566adddbbdd2b38ad5 | v3.0.0a14 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| hydralabs/pyamf | CWE-611 | CVE-2015-8549 | f081dbfed0d650d9e62eb482206e8269991a7b01 | v0.8.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| iterative/PyDrive2 | CWE-502 | CVE-2023-49297 | c57355dc2033ad90b7050d681b2c3ba548ff0004 | 1.16.2 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| iximiuz/node-diskusage-ng | CWE-78 | CVE-2020-7631 | 48e7e093486b528f0c81ec699573e0e4a431b8d3 | v1.0.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| jas-/node-libnmap | CWE-78 | CVE-2018-16461 | c235b24b0342e12a5dbf502f89daabe95883b6c8 | 0.4.18 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| jenkinsci/jenkins | CWE-502 | CVE-2017-1000355 | 701ea95a52afe53bee28f76a3f96eb0e578852e9 | jenkins-2.587 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| jenkinsci/m2release-plugin | CWE-611 | CVE-2019-16549 | 1e4d6fee2eab16e7a396b6d3d5f10a87e5c29cc2 | m2release-0.16.2 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| jenkinsci/nuget-plugin | CWE-611 | CVE-2021-21658 | 542bf38ac52f045741a5670e1644af351878f7e0 | nuget-1.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| jenkinsci/perfecto-plugin | CWE-78 | CVE-2020-2261 | 52c09ad2e26416211e4009b095c4f16508b27b8a | perfecto-1.20 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| jenkinsci/script-security-plugin | CWE-78 | CVE-2023-24422 | 4880bbe905a6783d80150c8b881d0127430d4a73 | 1399.ve6a_66547f6e1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| jmrozanec/cron-utils | CWE-94 | CVE-2021-41269 | d6707503ec2f20947f79e38f861dba93b39df9da | 9.1.6 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| jmurty/java-xmlbuilder | CWE-611 | CVE-2014-125087 | e6fddca201790abab4f2c274341c0bb8835c3e73 | v1.2 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| KBNLresearch/digger | CWE-611 | CVE-2021-44556 | 6697d1269d981e35e11f240725b16401b5ce3db5 | 修复提交 6697d126（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| korzio/djv | CWE-94 | CVE-2020-28464 | c2a5adef47a5b6cda3fb5c57b4e73311b89ed852 | 修复提交 c2a5adef（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| kovidgoyal/calibre | CWE-502 | CVE-2018-7889 | aeb5b036a0bf657951756688b3c72bd68b6e4a7d | v9.11.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| kylefarris/clamscan | CWE-94 | CVE-2020-7613 | 5f557c970817fe8c578ec3f7ad3bcbcef4cf5538 | v2.1.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| KyleRoss/windows-cpu | CWE-78 | CVE-2017-1000219 | b75e19aa2f7459a9506bceb577ba2341fe273117 | 0.1.5 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| mapfish/mapfish-print | CWE-611 | CVE-2020-15232 | 56665e13becfe7b74098f37086e87eb8311ca4f8 | 3.33.18 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| melisplatform/melis-cms | CWE-502 | CVE-2022-39297 | d124b2474699a679a24ec52620cadceb3d4cec11 | v6.0.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| melisplatform/melis-front | CWE-502 | CVE-2022-39298 | 89ae612d5f1f7aa2fb621ee8de27dffe1feb851e | v5.3.9 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| michaelschwarz/Ajax.NET-Professional | CWE-502 | CVE-2021-43853 | c89e39b9679fcb8ab6644fe21cc7e652cb615e2b | 修复提交 c89e39b9（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| mikeerickson/cd-messenger | CWE-94 | CVE-2020-7675 | cbdf7d8c06463388fd4f088bfbdc5eeaa65eba56 | 修复提交 cbdf7d8c（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| miltonio/milton2 | CWE-611 | CVE-2015-7326 | 5f81b0c48a817d4337d8b0e99ea0b4744ecd720b | 4.0.2.2101 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| MoOx/reduce-css-calc | CWE-94 | CVE-2016-10548 | aebe8f7adce937c0fec4c1315e4113ef74cadb6a | v2.0.5 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| mooz/node-pdf-image | CWE-94 | CVE-2020-8132 | 15c13846a966c8513e30aff58471163a872b3b6d | 修复提交 15c13846（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| NationalSecurityAgency/emissary | CWE-502 | CVE-2021-32634 | 40260b1ec1f76cc92361702cc14fa1e4388e19d7 | 8.45.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| neo4j-contrib/neo4j-apoc-procedures | CWE-611 | CVE-2018-1000820 | 45bc09c8bd7f17283e2a7e85ce3f02cb4be4fd1a | 2025.11.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| nuxeo/richfaces | CWE-502 | CVE-2013-4521 | 6cbad2a6dcb70d3e33a6ce5879b1a3ad79eb1aec | release-3.3.1.GA-NX10 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| NYUCCL/psiTurk | CWE-94 | CVE-2021-4315 | 47787e15cecd66f2aa87687bf852ae0194a4335f | v3.2.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| OpenOLAT/OpenOLAT | CWE-611 | CVE-2024-28198 | 23e6212e9412c3b099436159b8c8935321c91872 | OpenOLAT_21.1.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| OpenRefine/OpenRefine | CWE-611 | CVE-2018-20157 | 6a0d7d56e4ffb420316ce7849fde881344fbf881 | 3.9.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| pikepdf/pikepdf | CWE-611 | CVE-2021-29421 | 3f38f73218e5e782fe411ccbb3b44a793c0b343a | v10.13.0.post1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| pydata/numexpr | CWE-94 | CVE-2023-39631 | 4b2d89cf14e75030d27629925b9998e1e91d23c7 | v2.10.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| pytorch/pytorch | CWE-502 | CVE-2026-24747 | 167ad09be5af5c52666759412a3804068c6955d1 | 修复提交（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| Qiskit/qiskit-ibm-runtime | CWE-502 | CVE-2024-29032 | b78fca114133051805d00043a404b25a33835f4d | 0.47.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| redisson/redisson | CWE-502 | CVE-2023-42809 | fe6a2571801656ff1599ef87bdee20f519a5d1fe | redisson-4.1.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| rohe/pysaml2 | CWE-611 | CVE-2016-10149 | 6e09a25d9b4b7aa7a506853210a9a14100b8bc9b | v7.4.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| skoranga/node-dns-sync | CWE-94 | CVE-2017-16100 | d9abaae384b198db1095735ad9c1c73d7b890a0d | v0.1.3 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| socketio/socket.io-parser | CWE-89 | CVE-2022-2421 | 04d23cecafe1b859fb03e0cbf6ba3b74dff56d14 | 3.4.2 | 高（Release 内容命中） | GitHub Release 内容命中 CVE/修复 SHA |
| soyuka/pidusage | CWE-78 | CVE-2017-16034 | b70eca15f7ca7f1b82a15f8a5d4bb48737f5a89d | v2.0.17 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| spring-projects/spring-batch | CWE-502 | CVE-2020-5411 | 6d7d2927ddcd8c7ddd902fa1196b1e780c0d70ea | v6.0.3 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| spring-projects/spring-integration | CWE-611 | CVE-2019-3772 | 59c69ed40d3755ef59f80872e0ea711adbb13620 | v7.0.6 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| stevemao/git-dummy-commit | CWE-78 | CVE-2018-3785 | 71ab972fc7cd5f49b15a9eb82b9df2e41100d391 | 修复提交 71ab972f（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| swagger-api/swagger-parser | CWE-502 | CVE-2017-1000207 | 4c6584306b40de9b2dfa9065c3a438cd918534af | v2.1.41 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| Tencent/MedicalNet | CWE-502 | CVE-2025-13714 | 1679f7ced8fd3e9ce1acc3b86cd840b5abdaa836 | 修复提交 1679f7ce（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| tensorflow/tensorflow | CWE-502 | CVE-2021-37678 | 23d6383eb6c14084a8fc3bdf164043b974818012 | v2.18.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| tiaanduplessis/kill-port | CWE-78 | CVE-2019-5414 | 52d4e56243557411c558a55c6caffe8675335850 | v1.3.2 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| traccar/traccar | CWE-611 | CVE-2019-5748 | d7f6c53fd88635885914013649b6807ec53227bf | v6.14.4 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| triplea-game/triplea | CWE-611 | CVE-2018-1000546 | f43cfdd8d71e9e73d9e76f90c334925b8deac1f0 | 2026-11.16.15906 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| TRomesh/ffmpegdotjs | CWE-78 | CVE-2021-23376 | dae868764d6418dac081ed1aa84c636645ba6adb | 修复提交 dae86876（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| tuhh-softsec/Vul4J | CWE-611 | CVE-2016-6798 | fb2719e8299fadddae62245482de112052a0e08c | 修复提交 fb2719e8（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| TupleAustin/access-policy | CWE-94 | CVE-2020-7674 | b5b12e22887a782d8b56a0464db7aaa22cc36d73 | 修复提交 b5b12e22（tag 待核对） | 低（未命中） | Release 未命中；保留 tag 待核对 |
| UmbraEngineering/ps | CWE-78 | CVE-2018-16460 | 47e6f3815c45ac491f0e9f08d3eeeed5217e97c4 | v1.0.0 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| vincentmorneau/apex-publish-static-files | CWE-78 | CVE-2018-16462 | 2209af8f2b65c24aa55ab757e0e05b958c16f063 | v2.0.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| vvakame/fs-git | CWE-78 | CVE-2017-16087 | eb5f70efa5cfbff1ab299fa7daaa5de549243998 | v1.0.2 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| vvo/node-whereis | CWE-94 | CVE-2018-3772 | 0f64e3780235004fb6e43bfd153ea3e0e210ee2b | v0.4.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| Wechat-Group/WxJava | CWE-611 | CVE-2018-20318 | 6272639f02e397fed40828a2d0da66c30264bc0e | v4.7.8 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| wso2/carbon-analytics-common | CWE-611 | CVE-2020-12719 | a519819c9a3a9beed3721b043711bb1eb5c07897 | v6.1.73 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| zamotany/logkitty | CWE-78 | CVE-2020-8149 | ef2f673e25c629544dd3de6429999318447dd6bf | v0.7.1 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| zmister2016/mrdoc | CWE-502 | CVE-2021-32568 | bb49e1287700b4e7681eab544c61093821ce72f6 | v0.9.4 | 中（时间推断） | GitHub Release 按修复提交日期推断 |
| zwczou/weixin-python | CWE-611 | CVE-2018-25082 | e54abadc777715b6dcb545c13214d1dea63df6c9 | v0.5.5 | 中（时间推断） | GitHub Release 按修复提交日期推断 |

> 中置信度 tag 可能远高于修复版本；升级前必须核对 release note/tag 是否包含修复，不能直接当最小修复版。