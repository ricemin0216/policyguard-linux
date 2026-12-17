# Wave 2 npm 试点执行记录（制品级）

- 开始：2026-12-14T12:19:53+00:00；结束：2026-12-14T12:31:38+00:00
- 范围：Wave 2 的 43 个 npm 组，从公开 npm registry 拉取目标版本与试点基线（低于最低目标分支的最近已发布版本），校验 integrity 与 package.json 后生成制品级 CycloneDX SBOM 并校验 before→after；**不是生产资产升级，也未运行应用构建/回归**。
- 基线说明：before 是试点选的最近已发布版本（不是真实资产当前版本）；多目标分支行以最低目标定基线、最高目标为 after。

## 汇总

| 指标 | 结果 |
| --- | --- |
| 组数 | 43 |
| 通过 | 43 |
| 失败 | 0 |
| 警告（数据/映射需复核） | 1 |

## 逐组结果

| 序号 | 仓库 | CWE | 包 | 试点基线 | 目标（after） | 制品校验 | 结果 | 备注 |
| ---: | --- | --- | --- | --- | --- | --- | --- | --- |
| 5 | totaljs/framework | CWE-94 | `total.js` | 3.4.6 | 3.4.8 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | multi-target: pilot after uses highest target; before baseline is below the lowest target |
| 19 | Automattic/mongoose | CWE-89 | `mongoose` | 8.8.2 | 8.8.3 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 20 | awspilot/cli-lambda-deploy | CWE-78 | `aws-lambda` | 1.0.5 | 1.0.6 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 25 | browserify/static-eval | CWE-94 | `static-eval` | 2.0.2 | 2.0.3 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 28 | codecov/codecov-node | CWE-78 | `codecov` | 3.7.2 | 3.8.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 30 | commenthol/safer-eval | CWE-94 | `safer-eval` | 1.3.3 | 1.3.4 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 41 | erelsgl/limdu | CWE-78 | `limdu` | 0.9.4 | 1.0.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 43 | expressjs/morgan | CWE-94 | `morgan` | 1.9.0 | 1.9.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 45 | facebook/create-react-app | CWE-78 | `react-dev-utils` | 1.0.3 | 4.2.2 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | multi-target: pilot after uses highest target; before baseline is below the lowest target |
| 47 | fagbokforlaget/pdfinfojs | CWE-78 | `pdfinfojs` | 0.4.0 | 0.4.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 51 | feathersjs-ecosystem/feathers-sequelize | CWE-89 | `feathers-sequelize` | 7.0.0 | 7.0.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 57 | guybedford/devcert | CWE-78 | `devcert-sanscache` | 0.4.6 | 0.4.7 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 58 | GuyMograbi/kill-by-port | CWE-94 | `kill-by-port` | 0.0.1 | 0.0.2 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 60 | handsontable/formula-parser | CWE-94 | `hot-formula-parser` | 3.0.0 | 3.0.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 63 | hoperyy/get-npm-package-version | CWE-94 | `get-npm-package-version` | 1.0.6 | 1.0.7 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 65 | inikulin/replicator | CWE-502 | `replicator` | 1.0.3 | 1.0.4 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 68 | iximiuz/node-diskusage-ng | CWE-78 | `diskusage-ng` | 0.2.6 | 1.0.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 74 | jhuckaby/pixl-class | CWE-94 | `pixl-class` | 1.0.2 | 1.0.3 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 77 | knex/knex | CWE-89 | `@curveball/a12n-server` | 0.22.0 | 0.23.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | 工单包坐标与仓库不一致：仓库 knex/knex，但 npm 包为 @curveball/a12n-server（npm repository=curveball/a12n-server）；疑似历史 manifest 误配，真实升级前需核实/修正工单 |
| 79 | kylefarris/clamscan | CWE-94 | `clamscan` | 1.3.0 | 1.3.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 83 | mikaelbr/mversion | CWE-78 | `mversion` | 1.13.0 | 2.0.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 85 | mongo-express/mongo-express | CWE-94 | `mongo-express` | 0.53.0 | 0.54.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 86 | MoOx/reduce-css-calc | CWE-94 | `reduce-css-calc` | 1.2.4 | 1.2.5 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 87 | mysticatea/eslint-utils | CWE-94 | `eslint-utils` | 1.4.0 | 1.4.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 89 | nodeca/js-yaml | CWE-94 | `js-yaml` | 3.13.0 | 3.13.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 93 | patriksimek/vm2 | CWE-94 | `vm2` | 3.6.10 | 3.6.11 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 94 | peterbraden/node-opencv | CWE-78 | `opencv` | 6.0.0 | 6.1.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 102 | scravy/node-macaddress | CWE-78 | `macaddress` | 0.2.8 | 0.2.9 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 103 | sebhildebrandt/systeminformation | CWE-78 | `systeminformation` | 4.27.10 | 4.27.11 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 104 | sequelize/sequelize | CWE-89 | `sequelize` | 4.11.7 | 4.12.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 105 | skoranga/node-dns-sync | CWE-94 | `dns-sync` | 0.1.2 | 0.1.3 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 106 | skoranga/node-dns-sync | CWE-78 | `dns-sync` | 0.2.0 | 0.2.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 108 | socketio/socket.io-parser | CWE-89 | `socket.io-parser` | 3.4.1 | 3.4.2 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 109 | soyuka/pidusage | CWE-78 | `pidusage` | 2.0.16 | 2.0.17 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 118 | tiaanduplessis/kill-port | CWE-78 | `kill-port` | 1.3.1 | 1.3.2 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 119 | tj/node-growl | CWE-94 | `growl` | 1.10.1 | 1.10.2 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 121 | trentm/json | CWE-78 | `json` | 9.0.6 | 10.0.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 124 | vincentmorneau/apex-publish-static-files | CWE-78 | `apex-publish-static-files` | 2.0.1 | 2.0.2 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 125 | voxpelli/node-connect-pg-simple | CWE-89 | `connect-pg-simple` | 6.0.0 | 6.0.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 126 | vvakame/fs-git | CWE-78 | `fs-git` | 1.0.1 | 1.0.2 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 127 | vvo/node-whereis | CWE-94 | `whereis` | 0.4.0 | 0.4.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 129 | yahoo/serialize-javascript | CWE-502 | `serialize-javascript` | 3.0.0 | 3.1.0 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |
| 130 | zamotany/logkitty | CWE-78 | `logkitty` | 0.7.0 | 0.7.1 | before/after 已下载并校验 integrity、名称、版本、SHA256 | passed | - |

## 证据与边界

- `pilot_results.json`：逐组 registry、目标列表、下载 URL、tarball SHA256/大小/integrity、SBOM 路径、版本校验结果。
- `sboms/`：制品级 CycloneDX SBOM（before/after，共 86 个）；下载缓存在 `runs/wave2_npm_pilot/cache`（gitignored）。
- 边界：制品级试点只证明目标版本存在、制品可校验、before 低于目标且 after 达到目标；未执行真实应用升级、npm test 或业务回归，不得据此把 Wave 2 标为“已修复”。
- 数据问题：序号 77（knex/knex）工单包为 @curveball/a12n-server 0.23.0，与仓库明显不一致，已标警告，真实升级前需修正工单；另有 2 个仓库为同一项目的组织改名（browserify/static-eval、facebook/create-react-app）。
