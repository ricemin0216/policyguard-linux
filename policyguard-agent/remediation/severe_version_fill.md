# 严重组版本填充说明

- 范围：160 个 priority=严重 的仓库+CWE 组。
- 当前使用版本：CVE 公告/OSV 的受影响范围，不是你的资产清单；上线前必须用实际部署版本核对。
- 目标修复版本：优先 OSV/公告的 fixed 版本；没有的用修复提交回退，标注 tag 待核对。
- OSV 来源：https://api.osv.dev/v1/vulns/<CVE>；只对严重组查询。

## 统计

- 目标版本-已填: 61
- OSV 命中: 19
- 当前范围-已填: 44
- 目标版本-提交回退: 99
- 当前范围-未注明: 116

## 样例

| 仓库 | CWE | 受影响范围 | 目标修复版本 | 依据 |
| --- | --- | --- | --- | --- |
| django/django | CWE-89 | 2.2 <2.2.28; 3.2 <3.2.13; 4.0 <4.0.4; 3.1.x <3.1.13 | 2.2.28; 3.2.13; 4.0.4; 3.1.13 | OSV/公告解析 |
| apache/camel | CWE-502 | 3.0.0 <4.14.6; 4.15.0 <4.18.2; 4.19.0 <4.20.0 | 4.14.6; 4.18.2; 4.20.0 | OSV/公告解析 |
| mmaitre314/picklescan | CWE-502 | <1.0.1; <0.0.33 | 1.0.1; 0.0.33 | OSV/公告解析 |
| apache/tika | CWE-611 | 未注明（按修复前提交） | 修复提交 4e679284（tag 待核对） | 修复提交回退；公告/OSV 未给出修复版本 |
| totaljs/framework | CWE-94 | <3.4.7 | 3.4.7; 3.4.8 | OSV/公告解析 |
| trailofbits/fickling | CWE-502 | 未注明（按修复前提交） | 0.1.6 | OSV/公告解析 |
| adi928/ipycache | CWE-94 | 未注明（按修复前提交） | 修复提交 c73a7267（tag 待核对） | 修复提交回退；公告/OSV 未给出修复版本 |
| adriano-di-giovanni/node-df | CWE-94 | 未注明（按修复前提交） | 修复提交 72bcceab（tag 待核对） | 修复提交回退；公告/OSV 未给出修复版本 |
| alanshaw/markdown-pdf | CWE-94 | 未注明（按修复前提交） | 修复提交 5a3d30d1（tag 待核对） | 修复提交回退；公告/OSV 未给出修复版本 |
| ansible/ansible | CWE-94 | 未注明（按修复前提交） | 修复提交 8aa850e3（tag 待核对） | 修复提交回退；公告/OSV 未给出修复版本 |
| apache/activemq-artemis | CWE-611 | 未注明（按修复前提交） | 修复提交 48d9951d（tag 待核对） | 修复提交回退；公告/OSV 未给出修复版本 |
| apache/airflow | CWE-94 | 未注明（按修复前提交） | 2.9.3 | OSV/公告解析 |
| apache/camel | CWE-611 | 未注明（按修复前提交） | 修复提交 7d19340b（tag 待核对） | 修复提交回退；公告/OSV 未给出修复版本 |
| apache/commons-text | CWE-94 | <=1.9 | 1.10.0 | OSV/公告解析 |
| apache/dolphinscheduler | CWE-94 | 未注明（按修复前提交） | 3.2.1 | OSV/公告解析 |
| apache/dubbo | CWE-502 | 未注明（按修复前提交） | 2.7.13 | OSV/公告解析 |
| apache/inlong | CWE-502 | 未注明（按修复前提交） | 修复提交 46c4e96a（tag 待核对） | 修复提交回退；公告/OSV 未给出修复版本 |
| apache/logging-log4j2 | CWE-502 | 2.x <2.8.2 | 2.8.2 | OSV/公告解析 |

> 版本来自 OSV/公告，可能有多个维护分支；升级前仍需核对 tag/release note。