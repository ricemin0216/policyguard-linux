# 0.3.0 内部静态扫描验收样本

当前共 310 例：281 个已声明支持面案例，29 个保留的历史能力缺口案例。支持面与缺口分别统计，缺口仍进入 `all_cases` 分母，不能静默剔除。15 类安全语义扩充、19 例精确率回归、30 例首轮留出和 30 例独立验收均保留历史角色；`method_improvement_2026_11_01` 开发集 30 例和 `method_validation_2026_11_01` 冻结验证集 20 例继续保留原口径。

`expansion_2026_12_18` 20 例（2026-12-18 新增，全部为支持面）：Python、Java、JavaScript、TypeScript、PHP 各 4 例（2 个正例 + 2 个安全对照），覆盖 POST/header/JSON 源、executeQuery/exec/axios.post/readFileSync/curl_init/PDO 等 sink 变体，以及参数化、`int()`、`parseInt`、`Number.isFinite`、`is_numeric`、容器白名单、`escapeHtml` 等控制。标签在观察当前引擎前按声明的规则与 sanitizer 面编写；当前 0.5.7 引擎复跑 20/20 精确一致。

`go_support_2026_12_18` 12 例（2026-12-18 新增，全部为支持面）：Go 语言 6 正例 + 6 安全对照，覆盖 net/http 与 Gin source、database/sql/GORM、exec.Command、http.Get/NewRequest、os.ReadFile、fmt.Fprintf 等 sink，以及参数化、filepath.Base/path.Base、html.EscapeString、常量命令/固定 URL 安全对照；标签在观察引擎前按声明的 source/sink/sanitizer 面编写；当前 0.5.7 引擎复跑 12/12 精确一致。

2026-12-18 用当前 0.5.7 引擎（40 条规则，含 5 条 Go 规则与 12 条 C++/Rust/C# 规则；默认排除测试文件、`max_match_per_file` 1000）复跑全部 310 例：310/310 完成、0 引擎错误；支持面 281 例 172 TP、0 FP、0 FN、137 TN，全部 310 例 188 TP、0 FP、0 FN，发现精确率、召回率与精确案例一致率均为 100%。`python_gap_crossfile_sql` 现报告入口 `app.py:5`（`related_locations` 指向 `helper.py:2`）并命中历史标签，`java_gap_reflected_xss` 现可检出，因此历史 0.3.0 报告中的 170 TP、1 FP、2 FN 只保留为 0.3.0 历史结果，未修改任何历史标签。86 个带分类元数据的案例全部精确一致，但不代表 15 类完备覆盖；29 个历史缺口标签仍保留在 `all_cases` 分母中。

`security_category_expansion_2026_11_02` 30 例覆盖全部 15 类，每类包含 1 个多候选正例和 1 个安全对照。类别语义改进前为 4 TP、0 FP、26 FN、15 TN；有界类别语义改进后的同集开发回归为 30 TP、0 FP、0 FN、15 TN，30/30 精确一致。旧 13 类 26 例仅调整 `scope` 为支持面，所有预期发现标签保持不变。

新增 `security_category_semantics_validation_2026_11_02` 26 例，覆盖此前 13 个低召回类别，每类 1 个双候选正例和 1 个安全对照。源码、26 个精确发现标签和哈希在改进引擎首次观察前冻结；primary 为 26 TP、0 FP、0 FN、13 TN，26/26 精确一致，首验后未修改类别分析器。该结果属于内部冻结验证，不是第三方独立基准。

50 例附可选代码说明，包含 23 MD、24 TXT、3 DOCX。正例说明提供候选类型和精确位置，安全对照说明描述安全控制；所有说明均声明非穷举，不过滤未提及的静态发现。评估脚本对这批案例分别执行源码单跑和说明辅助双跑，独立报告识别、佐证和新增候选数量。

标签按源码数据流、危险调用和显式安全控制预先编写，不根据扫描输出追随修改。开发集用于发现 helper 漏报、数值/转义/白名单误报和新 sink 缺口；其改进前为 2 TP、11 FP、13 FN、4 TN，发现精确率 15.38%、召回率 13.33%，函数摘要和定向规则修复后的同集回归为 15 TP、0 FP、0 FN、15 TN。该 100% 是开发回归证据，不是独立泛化证明。

验证集 20 例在首次引擎观察前冻结清单、源码和说明文件，共 41 项哈希。首次运行得到 10 TP、2 FP、0 FN、8 TN，发现精确率 83.33%、召回率 100%、精确案例一致率 90.00%；两个误报均为 PHP `exit` 安全拒绝分支。随后增加 `exit/die` 拒绝分支支持，同集回归达到 10 TP、0 FP、0 FN、10 TN，但这只能称为修复后回归。首次报告原样保留。

当前默认报告（`reports/scanning-acceptance-0.5.7-expansion-2026-12-18.json`）的支持面 281 例为 172 TP、0 FP、0 FN、137 TN；全部 310 例为 188 TP、0 FP、0 FN，发现精确率 100%、召回率 100%、精确案例一致率 100%。86 个带分类元数据的案例全部精确一致，但不代表 15 类完备覆盖。历史 0.3.0 默认报告 `reports/scanning-acceptance-0.3.0.json`（支持面 249 例 156 TP；全部 278 例 170 TP、1 FP、2 FN）原样保留；`python_gap_crossfile_sql` 与 `java_gap_reflected_xss` 的历史差异未通过在标签上追随输出解决。

代码仅用于解析，禁止执行、部署或安装依赖。`manifest.json` 为标签清单，`reports/scanning-acceptance-0.5.7-expansion-2026-12-18.json` 为当前默认结果。开发基线、首次冻结验证、修复后回归及对比分别见：

- `reports/scanning-acceptance-0.5.7-expansion-2026-12-18.json`

- `reports/scanning-acceptance-0.3.0-method-improvement-before.json`
- `reports/scanning-acceptance-0.3.0-method-validation-primary.json`
- `reports/scanning-acceptance-0.3.0-method-validation-postfix-regression.json`
- `reports/scanning-method-improvement-comparison-0.3.0.json`
- `reports/security-category-expansion-2026-11-02.json`
- `reports/security-category-semantics-improvement-2026-11-02.json`
- `reports/scanning-category-semantics-primary-0.3.0.json`
- `reports/scanning-manifest-0.3.0-category-semantics-labels-frozen.json`
- `reports/category-semantics-primary-freeze-0.3.0.sha256`

这些是项目内部编写的固定合成回归集，不是外部独立基准，也不代表生产准确率、漏洞可利用性或 15 类检测能力已经完整实现。
