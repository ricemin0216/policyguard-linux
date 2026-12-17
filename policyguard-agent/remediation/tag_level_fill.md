# 16 个低置信度组：tag 级核对

- 不依赖 Release API；直接 `git fetch --tags` + `git tag --contains <fix>`。
- 无 tag 的仓库无法做 tag 级核对；pytorch tag 过多，单独跳过。

## 统计

- 无 tag（tag 级不可核对）: 7
- 无包含修复的稳定 tag: 8
- tag 过多（17881），跳过: 1

## 结果

| 仓库 | 修复提交 | tag 数 | 判定 | 最小 tag |
| --- | --- | ---: | --- | --- |
| adi928/ipycache | c73a726744c9 | 0 | 无 tag（tag 级不可核对） |  |
| adriano-di-giovanni/node-df | 72bcceab653b | 4 | 无包含修复的稳定 tag |  |
| apache/inlong | 46c4e96a8483 | 32 | 无包含修复的稳定 tag |  |
| cvandeplas/pystemon | dbeb87afefdb | 0 | 无 tag（tag 级不可核对） |  |
| garimpeiro-it/node-key-sender | bea7d317576e | 0 | 无 tag（tag 级不可核对） |  |
| KBNLresearch/digger | 6697d1269d98 | 0 | 无 tag（tag 级不可核对） |  |
| korzio/djv | c2a5adef47a5 | 16 | 无包含修复的稳定 tag |  |
| michaelschwarz/Ajax.NET-Professional | c89e39b9679f | 0 | 无 tag（tag 级不可核对） |  |
| mikeerickson/cd-messenger | cbdf7d8c0646 | 67 | 无包含修复的稳定 tag |  |
| mooz/node-pdf-image | 15c13846a966 | 4 | 无包含修复的稳定 tag |  |
| pytorch/pytorch | 167ad09be5af | 17881 | tag 过多（17881），跳过 |  |
| stevemao/git-dummy-commit | 71ab972fc7cd | 6 | 无包含修复的稳定 tag |  |
| Tencent/MedicalNet | 1679f7ced8fd | 0 | 无 tag（tag 级不可核对） |  |
| TRomesh/ffmpegdotjs | dae868764d64 | 1 | 无包含修复的稳定 tag |  |
| tuhh-softsec/Vul4J | fb2719e8299f | 0 | 无 tag（tag 级不可核对） |  |
| TupleAustin/access-policy | b5b12e22887a | 2 | 无包含修复的稳定 tag |  |

> 最小 tag 取“包含修复提交”的稳定 tag 中日期最早者；同日多 tag 取版本号最小。