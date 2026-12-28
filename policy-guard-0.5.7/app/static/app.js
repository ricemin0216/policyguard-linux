"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  const state = { file: null, files: [], descriptionFile: null, scan: null, patch: null, busy: false, rows: new Map(), projectKey: "", currentStep: 1, csrfToken: "", reportRequest: 0, visualRequest: 0 };
  const methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "*"];
  const PRODUCT_INFO = {
    modsecurity: { label: "WAF · ModSecurity", short: "WAF", extension: "conf", description: "请求进入应用前的 SecRule 检查；配置带目标 Host 限定，到期后需人工撤除。" },
    openrasp: { label: "RASP · OpenRASP", short: "RASP", extension: "json", description: "应用运行时检测点插件，包含 Host、路径和到期检查；未核对的检测点只给出人工适配说明。" },
    apisix: { label: "API 网关 · APISIX", short: "API 网关", extension: "json", description: "路由级 IP/URI 阻断、限速、鉴权与响应隔离建议，需结合现有路由和合法调用方配置。" },
    abstract: { label: "通用策略 IR", short: "通用 IR", extension: "json", description: "厂商无关的策略中间表示，包含规则条件、动作、适用产品、执行阶段和有效期。" },
  };
  const STRATEGY_LABELS = {
    block_ip: "IP 封禁", block_uri: "URI 阻断", param_validate: "参数校验", header_validate: "请求头校验",
    rate_limit: "速率限制", rasp_hook: "RASP 检测点", response_filter: "响应处理", allowlist: "访问鉴权",
  };
  const VULN_LABELS = {
    sql_injection: "SQL 注入", rce: "命令执行", xss: "跨站脚本", ssrf: "服务端请求伪造",
    path_traversal: "路径遍历", file_upload: "文件上传", csrf: "跨站请求伪造", idor: "越权访问",
    xxe: "XML 外部实体", ssti: "模板注入", nosql_injection: "NoSQL 注入", ldap_injection: "LDAP 注入",
    xpath_injection: "XPath 注入", crlf_injection: "CRLF 注入", open_redirect: "开放重定向",
    clickjacking: "点击劫持", deserialization: "反序列化", prototype_pollution: "原型链污染",
    unauthorized_access: "未授权访问",
  };
  const PRODUCT_LABELS = { waf: "WAF", rasp: "RASP", api_gateway: "API 网关" };
  const ANALYSIS_MODE_LABELS = {
    engine: "规则基线（未调用 LLM）", llm: "LLM 策略提案",
    "llm-explanation": "LLM 解释（策略沿用基线）", "engine-fallback": "回退引擎基线",
  };
  const POLICY_SOURCE_LABELS = {
    "engine-baseline": "0.5.7 规则引擎基线", "llm-proposal": "LLM 提案", "llm-majority": "LLM 多轮多数",
  };
  const FALLBACK_REASON_LABELS = {
    "llm-error": "LLM 调用失败", "invalid-proposals": "LLM 提案未通过校验",
  };
  const THINKING_ACTOR_LABELS = { harness: "Harness", agent: "智能体" };
  const THINKING_STATUS_LABELS = { ok: "完成", warn: "警告", error: "失败", info: "提示" };

  try {
    const saved = JSON.parse(localStorage.getItem("policyGuardProject") || "{}");
    $("project-name").value = saved.project_name || "";
    $("target-url").value = saved.target_base_url || "";
  } catch { /* Storage may be unavailable; the form remains usable. */ }

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function button(label, className, handler) {
    const node = element("button", className, label);
    node.type = "button";
    if (handler) node.addEventListener("click", handler);
    return node;
  }

  function engineInfo(item) {
    const analysis = item && item.strategy_analysis;
    if (!analysis || typeof analysis !== "object") {
      return { key: "builtin", label: "内置规则引擎", title: "本次未使用智能体核心算法（POLICY_GUARD_CORE_BACKEND=builtin）" };
    }
    const error = analysis.error && typeof analysis.error === "object" ? analysis.error : {};
    if (analysis.used === false) {
      const detail = error.message || "智能体不可用，已回退内置算法";
      return { key: "fallback", label: "智能体回退 · 内置", title: `${error.code ? `${error.code}：` : ""}${detail}` };
    }
    const mode = String(analysis.mode || "engine");
    const labels = {
      llm: "智能体 · LLM 提案", "llm-explanation": "智能体 · LLM 解释",
      engine: "智能体 · 规则基线", "engine-fallback": "智能体 · 回退基线",
    };
    const parts = [];
    if (analysis.model) parts.push(`模型 ${analysis.model}`);
    if (analysis.rounds) parts.push(`${analysis.rounds} 轮（有效 ${analysis.valid_rounds ?? 0}，一致 ${analysis.agreement ?? 0}）`);
    if (analysis.policy_source) parts.push(`来源 ${POLICY_SOURCE_LABELS[analysis.policy_source] || analysis.policy_source}`);
    if (analysis.generic_baseline === true) parts.push("通用 draft 基线（无专门映射）");
    if (analysis.fallback_reason) parts.push(`回退原因 ${FALLBACK_REASON_LABELS[analysis.fallback_reason] || analysis.fallback_reason}`);
    return {
      key: mode === "engine-fallback" ? "fallback" : "agent",
      label: labels[mode] || "智能体分析",
      title: parts.join("；") || "智能体策略分析",
    };
  }

  function applyEngineBadge(node, item) {
    const info = engineInfo(item);
    node.className = `engine-badge ${info.key}`;
    node.textContent = info.label;
    node.title = info.title;
  }

  function thinkingSteps(analysis) {
    if (!analysis || typeof analysis !== "object" || !Array.isArray(analysis.thinking)) return [];
    return analysis.thinking.filter((step) => step && typeof step === "object");
  }

  function thinkingCounts(steps) {
    const harness = steps.filter((step) => step.actor === "harness").length;
    return { harness, agent: steps.length - harness, label: `Harness ${harness} 步 · 智能体 ${steps.length - harness} 步` };
  }

  function thinkingTrace(analysis) {
    const steps = thinkingSteps(analysis);
    if (!steps.length) return null;
    const box = element("details", "thinking-trace");
    box.open = true;
    const summary = element("summary", "thinking-summary");
    summary.append(element("span", "thinking-title", "思考过程（Harness 编排 + 智能体推理）"),
      element("span", "thinking-counts", thinkingCounts(steps).label));
    box.append(summary);
    const list = element("ol", "thinking-steps");
    steps.forEach((step) => {
      const actor = step.actor === "agent" ? "agent" : "harness";
      const status = typeof step.status === "string" ? step.status : "";
      const item = element("li", `thinking-step ${actor}${status ? ` ${status}` : ""}`);
      const head = element("div", "thinking-step-head");
      head.append(element("span", `thinking-actor ${actor}`, THINKING_ACTOR_LABELS[actor] || "Harness"),
        element("strong", "thinking-step-title", String(step.title || "步骤")));
      const meta = [];
      if (step.model) meta.push(`模型 ${step.model}`);
      if (typeof step.duration_ms === "number" && step.duration_ms >= 0) meta.push(`${Math.round(step.duration_ms)} ms`);
      if (meta.length) head.append(element("span", "thinking-meta", meta.join(" · ")));
      const statusLabel = THINKING_STATUS_LABELS[status] || status;
      if (statusLabel) head.append(element("span", `thinking-status ${status || "info"}`, statusLabel));
      item.append(head);
      const detail = typeof step.detail === "string" ? step.detail.trim() : "";
      if (detail) item.append(element("p", "thinking-detail", detail));
      if (typeof step.output === "string" && step.output.trim()) {
        item.append(element("span", "thinking-excerpt-label", "输出节选"), element("pre", "thinking-output", step.output));
      }
      if (typeof step.reasoning === "string" && step.reasoning.trim()) {
        const reasoning = element("details", "thinking-reasoning");
        reasoning.append(element("summary", "", "模型推理节选"), element("pre", "", step.reasoning));
        item.append(reasoning);
      }
      list.append(item);
    });
    box.append(list);
    return box;
  }

  function analysisBlock(item) {
    const analysis = item && item.strategy_analysis;
    if (!analysis || typeof analysis !== "object") return null;
    const info = engineInfo(item);
    const box = element("div", `strategy-analysis ${info.key}`);
    const head = element("div", "strategy-analysis-head");
    head.append(element("span", `engine-badge ${info.key}`, info.label));
    if (info.key !== "fallback" && info.title) head.append(element("span", "strategy-analysis-title", info.title));
    box.append(head);
    const grid = element("div", "analysis-grid");
    const add = (label, value) => {
      if (value === undefined || value === null || value === "") return;
      const cell = element("div", "analysis-item");
      cell.append(element("span", "", label), element("strong", "", String(value)));
      grid.append(cell);
    };
    add("分析模式", ANALYSIS_MODE_LABELS[analysis.mode] || analysis.mode);
    add("策略来源", POLICY_SOURCE_LABELS[analysis.policy_source] || analysis.policy_source);
    if (analysis.generic_baseline === true) add("基线类型", "通用 draft（无专门映射）");
    add("模型", analysis.model);
    if (analysis.mode && analysis.mode !== "engine" && analysis.rounds) {
      add("多轮结果", `${analysis.rounds} 轮 · 有效 ${analysis.valid_rounds ?? 0} · 一致 ${analysis.agreement ?? 0} · ${analysis.stable ? "稳定" : "未达严格过半"}`);
    }
    if (analysis.fallback_reason) add("回退原因", FALLBACK_REASON_LABELS[analysis.fallback_reason] || analysis.fallback_reason);
    if (analysis.error && typeof analysis.error === "object") add("回退错误", `${analysis.error.code || "ERROR"}：${analysis.error.message || "已回退内置算法"}`);
    if (Array.isArray(analysis.round_errors) && analysis.round_errors.length) add("逐轮问题", analysis.round_errors.join("、"));
    if (grid.childNodes.length) box.append(grid);
    if (typeof analysis.explanation === "string" && analysis.explanation.trim()) {
      const explanation = element("div", "strategy-explanation");
      explanation.append(element("span", "", "策略解释"), element("p", "", analysis.explanation.trim()));
      box.append(explanation);
    }
    const trace = thinkingTrace(analysis);
    if (trace) box.append(trace);
    return box;
  }

  function syncFindingEngineBadges(policies) {
    const byId = new Map();
    (policies || []).forEach((item) => { if (item && item.finding_id !== undefined) byId.set(String(item.finding_id), item); });
    state.rows.forEach((row, id) => { if (row.engineNode) applyEngineBadge(row.engineNode, byId.get(id)); });
  }

  function renderEngineSummary(policies) {
    const container = $("engine-summary");
    container.replaceChildren();
    const items = Array.isArray(policies) ? policies : [];
    if (!items.length) { container.hidden = true; return; }
    const counts = { agent: 0, fallback: 0, builtin: 0 };
    items.forEach((item) => { counts[engineInfo(item).key] += 1; });
    const row = element("div", "engine-summary-row");
    if (counts.agent) row.append(element("span", "engine-badge agent", `智能体分析 ${counts.agent} 项`));
    if (counts.fallback) row.append(element("span", "engine-badge fallback", `智能体回退 ${counts.fallback} 项`));
    if (counts.builtin) row.append(element("span", "engine-badge builtin",
      counts.agent || counts.fallback ? `内置规则引擎 ${counts.builtin} 项` : "内置规则引擎（未启用智能体核心算法）"));
    const llmCount = items.filter((item) => ["llm", "llm-explanation"].includes(item?.strategy_analysis?.mode)).length;
    const parts = [];
    if (counts.agent) parts.push(`智能体分析 ${counts.agent} 项${llmCount ? `（LLM 参与 ${llmCount} 项）` : ""}`);
    if (counts.fallback) parts.push(`智能体回退内置 ${counts.fallback} 项`);
    if (counts.builtin) parts.push(`内置规则引擎 ${counts.builtin} 项`);
    const note = parts.length
      ? `策略来源：${parts.join("，")}。`
      : "策略来源：内置规则引擎；未配置 POLICY_GUARD_CORE_BACKEND=agent 时不启用智能体核心算法。";
    container.append(row, element("p", "engine-summary-note", note));
    container.hidden = false;
  }

  function analysisSummaryText(analysis) {
    if (!analysis || typeof analysis !== "object") return "";
    const parts = [];
    if (analysis.model) parts.push(String(analysis.model));
    if (analysis.mode === "llm" || analysis.mode === "llm-explanation") {
      parts.push(`${analysis.rounds ?? 1} 轮 / 一致 ${analysis.agreement ?? 0}${analysis.stable ? "（稳定）" : ""}`);
    }
    if (analysis.mode === "llm-explanation") parts.push("策略沿用基线");
    if (analysis.fallback_reason) parts.push(`回退：${FALLBACK_REASON_LABELS[analysis.fallback_reason] || analysis.fallback_reason}`);
    if (analysis.error && typeof analysis.error === "object") parts.push(analysis.error.code || "已回退内置");
    return parts.join(" · ");
  }

  function historyAnalysisCell(record) {
    const cell = element("td", "history-analysis");
    const info = engineInfo({ strategy_analysis: record.strategy_analysis });
    const badge = element("span", `engine-badge ${info.key}`, info.label);
    badge.title = info.title;
    cell.append(badge);
    const summary = analysisSummaryText(record.strategy_analysis);
    if (summary) cell.append(element("small", "", summary));
    const explanation = record.strategy_analysis && typeof record.strategy_analysis === "object"
      ? record.strategy_analysis.explanation : "";
    if (typeof explanation === "string" && explanation.trim()) {
      const text = explanation.trim();
      const note = element("small", "analysis-explanation", `解释：${text.length > 60 ? `${text.slice(0, 60)}…` : text}`);
      note.title = text;
      cell.append(note);
    }
    const steps = thinkingSteps(record.strategy_analysis);
    if (steps.length) cell.append(element("small", "analysis-thinking", `思考过程：${thinkingCounts(steps).label}`));
    return cell;
  }

  function status(message, kind = "") {
    const node = $("status");
    node.textContent = message;
    node.className = `status ${kind}`;
    node.hidden = !message;
  }

  function selectedRows() {
    return [...state.rows.values()].filter((row) => row.checkbox.checked);
  }

  function updateSelection() {
    const selected = selectedRows();
    $("selection-count").textContent = `已选择 ${selected.length} 项`;
    $("generate-button").disabled = state.busy || selected.length === 0;
    const all = [...state.rows.values()];
    $("select-all").checked = all.length > 0 && selected.length === all.length;
    $("select-all").indeterminate = selected.length > 0 && selected.length < all.length;
  }

  function stepAvailable(step) {
    const key = String(step);
    return key === "1" || key === "history" || (key === "2" && Boolean(state.scan)) || (key === "3" && Boolean(state.patch));
  }

  function updateStepAvailability() {
    document.querySelectorAll(".step-tab").forEach((tab) => {
      tab.disabled = state.busy || !stepAvailable(tab.dataset.step);
    });
  }

  function setStep(step) {
    const key = String(step);
    if (!stepAvailable(key)) return;
    state.currentStep = key;
    document.querySelectorAll(".step-tab").forEach((tab) => {
      const active = tab.dataset.step === key;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".step-panel").forEach((panel) => {
      panel.hidden = panel.id !== `step-panel-${key}`;
    });
    updateStepAvailability();
    if (key === "history") {
      const projectId = state.patch?.project_id || state.scan?.project_id;
      if (projectId) loadHistory(projectId);
      else $("history-content").replaceChildren(element("p", "muted", "完成代码扫描或生成防护包后，可在此查看当前项目的历史记录。"));
    }
  }

  document.querySelectorAll(".step-tab").forEach((tab) => {
    tab.addEventListener("click", () => setStep(tab.dataset.step));
  });

  function setBusy(busy, message) {
    state.busy = busy;
    document.querySelectorAll("input,select,button").forEach((node) => { node.disabled = busy; });
    $("scan-button").disabled = busy || !state.file;
    const jsonInput = state.file?.name.toLowerCase().endsWith(".json");
    $("scan-button").textContent = busy && message === "scan" ? (jsonInput ? "正在读取…" : "正在扫描…") : "开始处理";
    $("generate-button").textContent = busy && message === "patch" ? "正在生成…" : "生成 / 更新临时防护包";
    updateSelection();
    updateStepAvailability();
  }

  function errorMessage(detail) {
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return detail.map((item) => item.msg || String(item)).join("；");
    return detail?.message || "请求未完成，请查看服务终端或稍后重试。";
  }

  async function request(url, options = {}) {
    const { responseType = "json", ...fetchOptions } = options;
    const headers = new Headers(fetchOptions.headers || {});
    if ((fetchOptions.method || "GET").toUpperCase() !== "GET" && state.csrfToken) headers.set("X-CSRF-Token", state.csrfToken);
    const response = await fetch(url, { ...fetchOptions, headers });
    if (response.status === 401 && !url.startsWith("/api/v1/auth/")) location.replace("/login");
    const text = await response.text();
    let data;
    try { data = text ? JSON.parse(text) : {}; } catch { data = { detail: text }; }
    if (!response.ok) throw new Error(errorMessage(data.detail || data));
    if (responseType === "text") return text;
    return data;
  }

  async function initializeAuth() {
    try {
      const { user } = await request("/api/v1/auth/me");
      state.csrfToken = user.csrf_token;
      $("current-user").textContent = `${user.username} · ${user.role === "admin" ? "管理员" : "普通用户"}`;
      $("admin-link").hidden = user.role !== "admin";
    } catch {
      location.replace("/login");
    }
  }

  $("logout-button").addEventListener("click", async () => {
    if (state.busy) return;
    try { await request("/api/v1/auth/logout", { method: "POST" }); } catch { /* Clear the local view even if the session already expired. */ }
    location.replace("/login");
  });

  function showWarnings(id, warnings) {
    const node = $(id);
    node.replaceChildren();
    const items = Array.isArray(warnings) ? warnings : [];
    items.forEach((warning) => node.append(element("p", "", typeof warning === "string" ? warning : JSON.stringify(warning))));
    node.hidden = items.length === 0;
  }

  async function chooseFile(file) {
    if (!file) { state.file = null; $("scan-button").disabled = true; return; }
    state.file = file;
    $("project-name").required = state.files.some((item) => !item.name.toLowerCase().endsWith(".json"));
    $("file-label").textContent = state.files.length > 1 ? `已选择 ${state.files.length} 个文件` : file.name;
    $("file-detail").textContent = `${(file.size / 1024).toLocaleString("zh-CN", { maximumFractionDigits: 1 })} KB · 点击可更换文件`;
    $("scan-button").disabled = state.busy;
    status("");
    if (!file.name.toLowerCase().endsWith(".json") || state.files.length !== 1) return;
    try {
      const parsed = JSON.parse(await file.text());
      if (state.file !== file) return;
      const vuln = parsed.vuln || parsed;
      if (!vuln.vuln_id) throw new Error("missing id");
      if (!vuln.target?.host) { $("project-name").value = vuln.vuln_id; return; }
      const host = vuln.target.host.includes(":") ? `[${vuln.target.host}]` : vuln.target.host;
      const port = vuln.target.port ? `:${vuln.target.port}` : "";
      $("target-url").value = `${vuln.target.scheme}://${host}${port}`;
      $("project-name").value = vuln.vuln_id;
      $("file-detail").textContent = `已识别 ${vuln.vuln_id} · 目标与项目信息已从 JSON 填充`;
    } catch {
      if (state.file !== file) return;
      state.file = null;
      $("scan-button").disabled = true;
      $("file-detail").textContent = "JSON 无法读取，请检查格式后重新选择";
      status("漏洞 JSON 不是有效输入，请检查 JSON 语法、vuln_id 和 target。", "error");
    }
  }

  function chooseDescriptionFile(file) {
    if (!file) return;
    if (!/\.(?:txt|docx|md)$/i.test(file.name)) {
      status("代码说明文件仅支持 TXT、DOCX 或 MD 格式。", "error");
      $("description-file").value = "";
      return;
    }
    if (!file.size || file.size > 2 * 1024 * 1024) {
      status("代码说明文件不能为空，且不能超过 2 MiB。", "error");
      $("description-file").value = "";
      return;
    }
    state.descriptionFile = file;
    $("description-file-label").textContent = `${file.name} · ${(file.size / 1024).toLocaleString("zh-CN", { maximumFractionDigits: 1 })} KB`;
    $("description-clear").hidden = false;
    status("");
  }

  $("description-picker").addEventListener("click", () => $("description-file").click());
  $("description-file").addEventListener("change", (event) => chooseDescriptionFile(event.target.files[0]));
  $("description-clear").addEventListener("click", () => {
    state.descriptionFile = null;
    $("description-file").value = "";
    $("description-file-label").textContent = "未选择说明文件";
    $("description-clear").hidden = true;
    status("");
  });

  $("code-file").addEventListener("change", (event) => { state.files = [...event.target.files]; chooseFile(state.files[0]); });
  $("drop-zone").addEventListener("keydown", (event) => {
    if ((event.key === "Enter" || event.key === " ") && !state.busy) { event.preventDefault(); $("code-file").click(); }
  });
  ["dragenter", "dragover"].forEach((name) => $("drop-zone").addEventListener(name, (event) => {
    event.preventDefault(); if (!state.busy) $("drop-zone").classList.add("dragover");
  }));
  ["dragleave", "drop"].forEach((name) => $("drop-zone").addEventListener(name, (event) => {
    event.preventDefault(); $("drop-zone").classList.remove("dragover");
  }));
  $("drop-zone").addEventListener("drop", (event) => {
    if (!state.busy) { state.files = [...event.dataTransfer.files]; chooseFile(state.files[0]); }
  });

  function renderDescriptionSummary(scan) {
    const container = $("description-summary");
    container.replaceChildren();
    const documentInfo = scan.description_document;
    container.hidden = !documentInfo;
    if (!documentInfo) return;
    const heading = element("div", "description-summary-heading");
    heading.append(element("strong", "", `已关联代码说明：${documentInfo.filename}`));
    heading.append(element("span", "", `${String(documentInfo.format).toUpperCase()} · ${documentInfo.character_count} 字符`));
    container.append(heading);
    const assistance = scan.description_assistance;
    if (assistance) {
      container.append(element("p", "", `识别 ${assistance.recognized} 条有效位置线索，匹配 ${assistance.matched} 项静态发现，补充 ${assistance.added} 项低置信度候选发现。说明未列出的代码仍按全部规则扫描。`));
    }
    const details = element("details", "description-text-details");
    details.append(element("summary", "", "查看说明内容"));
    details.append(element("pre", "", documentInfo.text));
    container.append(details);
  }

  function renderFindings(scan) {
    state.rows.clear();
    $("findings-body").replaceChildren();
    const confirmedJson = scan.input_type === "vulnerability_json";
    $("findings-heading").textContent = confirmedJson ? "核对已确认漏洞与接口" : "核对候选发现";
    $("findings-copy").textContent = confirmedJson
      ? "漏洞 JSON 按已确认输入处理。请核对目标、请求方法与接口路径；生成结果仍需在目标产品中进行动态验收。"
      : "静态扫描结果属于候选漏洞。核对代码与受影响接口，每条发现已自动生成结果，核对后可重新生成；缺少目标或接口时会生成待绑定模板。";
    const findings = Array.isArray(scan.findings) ? scan.findings : [];
    $("finding-count").textContent = confirmedJson ? `${findings.length} 项已确认漏洞` : `${findings.length} 项候选发现`;
    $("empty-findings").hidden = findings.length !== 0;
    $("findings-table-wrap").hidden = findings.length === 0;
    $("generate-row").hidden = findings.length === 0;
    findings.forEach((finding, index) => {
      const id = String(finding.finding_id || `finding-${index}`);
      const tr = element("tr");
      const checkCell = element("td", "check-cell");
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.setAttribute("aria-label", `选择 ${finding.file || "代码"} 第 ${finding.line || "?"} 行的发现`);
      checkCell.append(checkbox);

      const info = element("td");
      info.append(element("div", "finding-title", finding.message || finding.vuln_type || "候选安全问题"));
      info.append(element("div", "finding-location", `${finding.file || "未知文件"}:${finding.line || "?"}`));
      (finding.related_locations || []).forEach((location) => {
        if (location.role === "sql_sink") info.append(element("div", "finding-meta", `SQL 执行点：${location.file}:${location.line}`));
      });
      if (finding.description_hint) {
        const supplementary = finding.detection_source === "description";
        info.append(element("span", `finding-source ${supplementary ? "description-only" : "confirmed-by-description"}`,
          supplementary ? "说明补充 · 低置信度" : "静态规则 + 说明定位"));
      }
      const confidence = finding.confidence === undefined ? "" : ` · 置信度 ${finding.confidence}`;
      info.append(element("div", "finding-meta", `${finding.language || "未知语言"} · ${VULN_LABELS[finding.vuln_type] || "未分类"}${confidence} · ${finding.status === "confirmed" ? "已确认输入" : "待确认"}`));
      const engineWrap = element("div", "finding-engine");
      const engineNode = element("span", "engine-badge builtin", "内置规则引擎");
      engineWrap.append(engineNode);
      info.append(engineWrap);

      const severityCell = element("td");
      const severity = String(finding.severity || "info").toLowerCase();
      const severityNode = element("span", "severity", ({critical:"严重",high:"高危",medium:"中危",low:"低危",info:"未评级"})[severity] || "未评级");
      if (["critical", "high", "medium", "low", "error", "warning", "info"].includes(severity)) severityNode.classList.add(severity);
      severityCell.append(severityNode);

      const routeCell = element("td");
      const editor = element("div", "route-editor");
      const method = document.createElement("select");
      method.setAttribute("aria-label", `发现 ${index + 1} 的请求方法`);
      methods.forEach((value) => { const option = element("option", "", value === "*" ? "ANY" : value); option.value = value; method.append(option); });
      method.value = methods.includes(String(finding.method || "*").toUpperCase()) ? String(finding.method || "*").toUpperCase() : "*";
      const path = document.createElement("input");
      path.type = "text";
      path.placeholder = "/受影响的接口路径";
      path.setAttribute("aria-label", `发现 ${index + 1} 的受影响接口路径`);
      path.value = typeof finding.route === "string" ? finding.route : (finding.route?.path || "");
      path.autocomplete = "off";
      checkbox.checked = true;
      editor.append(method, path);
      routeCell.append(editor, element("small", "route-hint", path.value ? "已识别路径，请核对部署后的实际接口。" : "未识别接口，请补充后生成防护建议。"));
      checkbox.addEventListener("change", updateSelection);
      path.addEventListener("input", () => { path.classList.remove("invalid"); });
      tr.append(checkCell, info, severityCell, routeCell);
      $("findings-body").append(tr);
      state.rows.set(id, { finding, checkbox, path, method, engineNode });
    });
    syncFindingEngineBadges(scan.generation?.policies || []);
    showWarnings("scan-warnings", scan.warnings);
    renderDescriptionSummary(scan);
    $("findings-section").hidden = false;
    updateSelection();
    setStep(2);
  }

  $("select-all").addEventListener("change", (event) => {
    state.rows.forEach((row) => { row.checkbox.checked = event.target.checked; });
    updateSelection();
  });

  $("scan-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!state.file || state.busy) return;
    if (state.files.some((file) => !file.name.toLowerCase().endsWith(".json")) && !state.descriptionFile) {
      status("请上传代码说明文件，提供相对路径、漏洞类型和具体行号。", "error"); return;
    }
    const target = $("target-url").value.trim();
    const projectName = $("project-name").value.trim();
    state.projectKey = `${projectName}\n${target}`;
    try { localStorage.setItem("policyGuardProject", JSON.stringify({ project_name: projectName, target_base_url: target })); } catch { /* Optional convenience only. */ }
    state.scan = null;
    state.patch = null;
    state.rows.clear();
    $("findings-section").hidden = true;
    $("findings-body").replaceChildren();
    $("description-summary").replaceChildren();
    $("description-summary").hidden = true;
    $("patch-section").hidden = true;
    $("history-content").replaceChildren(element("p", "muted", "扫描完成后，可在此查看当前项目的历史记录。"));
    setStep(1);
    const form = new FormData();
    state.files.forEach((file) => form.append("files", file));
    if (state.descriptionFile && state.files.some((file) => !file.name.toLowerCase().endsWith(".json"))) form.append("description_file", state.descriptionFile);
    form.append("project_name", projectName);
    form.append("target_base_url", target);
    setBusy(true, "scan");
    const jsonInput = state.file.name.toLowerCase().endsWith(".json");
    status(jsonInput ? "正在读取漏洞 JSON 并核对复现条件…" : "正在读取代码并扫描候选漏洞，请稍候…", "busy");
    try {
      state.scan = await request("/api/v1/code/scan", { method: "POST", body: form });
      renderFindings(state.scan);
      if (state.scan.generation_error) { status(state.scan.generation_error.message, "error"); return; }
      if (state.scan.generation) {
        state.patch = state.scan.generation;
        renderPatch(state.patch);
        status(generationMessage(state.patch), state.patch.summary?.failed ? "" : "success");
        return;
      }
      status(jsonInput ? "漏洞 JSON 已读取。请核对目标与接口后生成策略。" : `扫描完成，发现 ${state.scan.findings?.length || 0} 项候选问题。请核对代码位置与接口。`, "success");
      $("step-panel-2").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (error) { status(`扫描失败：${error.message}`, "error"); }
    finally { setBusy(false); }
  });

  function downloadUrl(value) {
    if (!value) return null;
    try {
      const url = new URL(value, location.origin);
      return url.origin === location.origin && ["http:", "https:"].includes(url.protocol) ? url.href : null;
    } catch { return null; }
  }

  function dateLabel(value) {
    if (!value) return "";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString("zh-CN", { hour12: false });
  }

  async function copyText(text, control) {
    let copied = false;
    try {
      if (navigator.clipboard?.writeText) { await navigator.clipboard.writeText(text); copied = true; }
    } catch { /* Use the selection fallback below. */ }
    if (!copied) {
      const area = element("textarea");
      area.value = text;
      area.style.cssText = "position:fixed;opacity:0;pointer-events:none";
      document.body.append(area);
      area.select();
      try { copied = document.execCommand("copy"); } catch { copied = false; }
      area.remove();
    }
    const original = control.textContent;
    control.textContent = copied ? "已复制" : "复制失败";
    setTimeout(() => { control.textContent = original; }, 1400);
  }

  function downloadText(filename, text, mime = "text/plain;charset=utf-8") {
    const url = URL.createObjectURL(new Blob([text], { type: mime }));
    const link = element("a");
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function selectView(buttons, panes, selected) {
    buttons.forEach((item, index) => {
      item.classList.toggle("active", index === selected);
      item.setAttribute("aria-pressed", String(index === selected));
    });
    panes.forEach((pane, index) => { pane.hidden = index !== selected; });
  }

  function jsonNode(key, value, depth) {
    if (value !== null && typeof value === "object") {
      const isArray = Array.isArray(value);
      const entries = isArray ? value.map((item, index) => [String(index), item]) : Object.entries(value);
      const node = element("details", "json-node");
      node.open = depth < 1;
      const summary = element("summary");
      summary.append(element("span", "json-key", key), element("span", "json-meta", isArray ? `Array[${entries.length}]` : `Object{${entries.length}}`));
      const children = element("div", "json-children");
      entries.forEach(([childKey, childValue]) => children.append(jsonNode(childKey, childValue, depth + 1)));
      node.append(summary, children);
      return node;
    }
    const row = element("div", "json-row");
    row.append(element("span", "json-key", key));
    if (typeof value === "string" && /[\r\n]/.test(value)) {
      row.classList.add("json-row-block");
      row.append(element("pre", "json-multiline", value));
      return row;
    }
    const type = value === null ? "null" : typeof value;
    const display = type === "string" ? JSON.stringify(value) : String(value);
    row.append(element("span", `json-value json-${type}`, display));
    return row;
  }

  function buildJsonTree(value) {
    const tree = element("div", "json-tree");
    if (value !== null && typeof value === "object") {
      Object.entries(value).forEach(([key, item]) => tree.append(jsonNode(key, item, 0)));
    } else {
      tree.append(jsonNode("value", value, 0));
    }
    return tree;
  }

  function configViewer(name, value, owner, template = false) {
    const info = PRODUCT_INFO[name] || { label: name, extension: "txt", description: "配置建议" };
    const container = element("div", "config-viewer");
    container.append(element("p", "config-description", info.description));
    const isText = typeof value === "string";
    const raw = isText ? value : JSON.stringify(value, null, 2);
    const toolbar = element("div", "viewer-toolbar");
    const views = element("div", "viewer-tabs");
    const actions = element("div", "viewer-actions");
    const panes = [];
    const viewButtons = [];
    if (!isText) {
      const tree = buildJsonTree(value);
      const source = element("pre", "code-view json-raw", raw);
      source.hidden = true;
      panes.push(tree, source);
      const structuredButton = button("结构化", "view-tab active");
      const sourceButton = button("JSON 原文", "view-tab");
      structuredButton.setAttribute("aria-pressed", "true");
      sourceButton.setAttribute("aria-pressed", "false");
      structuredButton.addEventListener("click", () => selectView(viewButtons, panes, 0));
      sourceButton.addEventListener("click", () => selectView(viewButtons, panes, 1));
      viewButtons.push(structuredButton, sourceButton);
      views.append(...viewButtons);
      container.append(toolbar, tree, source);
    } else {
      const source = element("pre", "code-view", raw);
      panes.push(source);
      container.append(toolbar, source);
    }
    const copyButton = button("复制", "viewer-action");
    copyButton.addEventListener("click", () => copyText(raw, copyButton));
    const safeOwner = String(owner || "policy").replace(/[^A-Za-z0-9._-]/g, "_");
    const downloadButton = button(template ? "下载模板" : "下载", "viewer-action", () => downloadText(`${safeOwner}-${name}.${template ? "template.txt" : info.extension}`, raw));
    actions.append(copyButton, downloadButton);
    if (!template && name === "openrasp" && value.plugin_source) {
      actions.append(button("下载 JS 插件", "viewer-action", () => downloadText(value.plugin_filename || `${safeOwner}.js`, value.plugin_source, "text/javascript;charset=utf-8")));
    }
    toolbar.append(views, actions);
    return container;
  }

  function issueList(report) {
    const issues = [...(report.integrity_issues || []), ...(report.conflict_issues || [])];
    if (!issues.length) return null;
    const list = element("ul", "issue-list");
    issues.forEach((issue) => list.append(element("li", "", `${issue.code || "问题"}：${issue.message || "请核对该规则"}${issue.rule_a ? `（${issue.rule_a} / ${issue.rule_b}）` : ""}`)));
    return list;
  }

  function policyPanel(item, index) {
    const policy = item.policy || {};
    const report = item.validation || {};
    const panel = element("div", "policy-panel");
    panel.hidden = index !== 0;
    const card = element("article", "policy-card");
    card.append(element("h3", "", policy.policy_id || item.finding_id || `策略 ${index + 1}`));
    card.append(element("p", "", `${VULN_LABELS[policy.vuln_type] || policy.vuln_type || "未分类"} · ${policy.target_method || "*"} ${policy.target_path || "未指定路径"} · ${policy.rules?.length || 0} 条规则 · 有效期 ${policy.ttl_hours || 72} 小时`));
    const summary = element("div", "validation-summary");
    summary.append(element("span", `check-badge ${report.integrity_passed ? "passed" : "failed"}`, `完整性${report.integrity_passed ? "通过" : "未通过或待检查"}`));
    summary.append(element("span", `check-badge ${report.conflict_free ? "passed" : "failed"}`, report.conflict_free ? "未发现规则冲突" : "存在冲突或待检查"));
    card.append(summary);
    const analysis = analysisBlock(item);
    if (analysis) card.append(analysis);
    if (item.error) {
      card.append(element("p", "", `${item.error.code}：${item.error.message}`));
      panel.append(card);
      return panel;
    }
    if (item.generation_status === "template") card.append(element("p", "", "待绑定模板：补齐真实目标和接口后重新生成。"));
    const issues = issueList(report);
    if (issues) card.append(issues);

    const rendered = item.rendered || {};
    const names = Object.keys(PRODUCT_INFO).filter((name) => rendered[name] !== undefined);
    const tabs = element("div", "product-tabs");
    tabs.setAttribute("role", "tablist");
    const panels = element("div", "product-panels");
    const tabButtons = [];
    const tabPanels = [];
    names.forEach((name, productIndex) => {
      const tab = button(PRODUCT_INFO[name].short, `product-tab${productIndex === 0 ? " active" : ""}`);
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", String(productIndex === 0));
      tab.addEventListener("click", () => {
        tabButtons.forEach((itemButton, buttonIndex) => {
          itemButton.classList.toggle("active", buttonIndex === productIndex);
          itemButton.setAttribute("aria-selected", String(buttonIndex === productIndex));
        });
        tabPanels.forEach((itemPanel, panelIndex) => { itemPanel.hidden = panelIndex !== productIndex; });
      });
      const productPanel = element("div", "product-panel");
      productPanel.hidden = productIndex !== 0;
      productPanel.append(configViewer(name, rendered[name], policy.policy_id, item.generation_status === "template"));
      tabButtons.push(tab);
      tabPanels.push(productPanel);
      tabs.append(tab);
      panels.append(productPanel);
    });
    card.append(tabs, panels);
    panel.append(card);
    return panel;
  }

  function renderPolicyDetails(policies, combined) {
    const container = $("policy-details");
    container.replaceChildren();
    if (combined) {
      const card = element("article", "policy-card combined-card");
      card.append(element("h3", "", "组合策略检查"));
      card.append(element("p", "", `完整性${combined.integrity_passed ? "通过" : "未通过"} · ${combined.conflict_free ? "未发现组合规则冲突" : "存在组合规则冲突或冗余"}`));
      const issues = issueList(combined);
      if (issues) card.append(issues);
      container.append(card);
    }
    if (!policies.length) return;
    const tabs = element("div", "policy-tabs");
    tabs.setAttribute("role", "tablist");
    const panels = element("div", "policy-panels");
    const tabButtons = [];
    const tabPanels = [];
    policies.forEach((item, index) => {
      const kind = item.policy?.vuln_type;
      const tab = button(`${index + 1}. ${VULN_LABELS[kind] || kind || "策略"}`, `policy-tab${index === 0 ? " active" : ""}`);
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", String(index === 0));
      tab.title = item.policy?.policy_id || `策略 ${index + 1}`;
      tab.addEventListener("click", () => {
        tabButtons.forEach((itemButton, buttonIndex) => {
          itemButton.classList.toggle("active", buttonIndex === index);
          itemButton.setAttribute("aria-selected", String(buttonIndex === index));
        });
        tabPanels.forEach((itemPanel, panelIndex) => { itemPanel.hidden = panelIndex !== index; });
      });
      const panel = policyPanel(item, index);
      tabButtons.push(tab);
      tabPanels.push(panel);
      tabs.append(tab);
      panels.append(panel);
    });
    container.append(tabs, panels);
  }

  function appendInline(parent, text) {
    const pattern = /(`[^`\n]+`|\*\*[^*\n]+\*\*)/g;
    let last = 0;
    for (const match of text.matchAll(pattern)) {
      if (match.index > last) parent.append(document.createTextNode(text.slice(last, match.index)));
      const token = match[0];
      if (token.startsWith("`")) parent.append(element("code", "", token.slice(1, -1)));
      else parent.append(element("strong", "", token.slice(2, -2)));
      last = match.index + token.length;
    }
    if (last < text.length) parent.append(document.createTextNode(text.slice(last)));
  }

  function markdownPreview(markdown) {
    const root = element("div", "markdown-body");
    const lines = markdown.replace(/\r\n/g, "\n").split("\n");
    let index = 0;
    let paragraph = [];
    let list = null;
    const flushParagraph = () => {
      if (!paragraph.length) return;
      const node = element("p");
      appendInline(node, paragraph.join(" "));
      root.append(node);
      paragraph = [];
    };
    const flushList = () => { if (list) { root.append(list); list = null; } };
    while (index < lines.length) {
      const line = lines[index];
      if (line.startsWith("```")) {
        flushParagraph(); flushList();
        const language = line.slice(3).trim();
        const content = [];
        index += 1;
        while (index < lines.length && !lines[index].startsWith("```")) { content.push(lines[index]); index += 1; }
        if (index < lines.length) index += 1;
        const pre = element("pre");
        pre.append(element("code", language ? `language-${language}` : "", content.join("\n")));
        root.append(pre);
        continue;
      }
      const heading = /^(#{1,4})\s+(.*)$/.exec(line);
      if (heading) {
        flushParagraph(); flushList();
        const node = element(`h${Math.min(heading[1].length + 2, 6)}`);
        appendInline(node, heading[2]);
        root.append(node);
        index += 1;
        continue;
      }
      const bullet = /^[-*]\s+(.*)$/.exec(line);
      const ordered = /^(\d+)[.)]\s+(.*)$/.exec(line);
      if (bullet || ordered) {
        flushParagraph();
        const tag = ordered ? "ol" : "ul";
        if (list && list.tagName.toLowerCase() !== tag) flushList();
        if (!list) {
          list = element(tag);
          if (ordered) list.start = Number(ordered[1]);
        }
        const item = element("li");
        appendInline(item, ordered ? ordered[2] : bullet[1]);
        list.append(item);
        index += 1;
        continue;
      }
      if (!line.trim()) { flushParagraph(); flushList(); index += 1; continue; }
      flushList();
      paragraph.push(line.trim());
      index += 1;
    }
    flushParagraph(); flushList();
    return root;
  }

  function buildMarkdownReport(patch) {
    const lines = ["# 防护报告", ""];
    lines.push(`- 项目：${patch.project_name || "未命名项目"}`);
    lines.push(`- 版本：${patch.revision || "未指定"}`);
    lines.push(`- 生成时间：${dateLabel(patch.created_at) || patch.created_at || "未知"}`);
    const confirmedInput = (patch.policies || []).some((item) => item.vulnerability_status === "confirmed");
    lines.push(`- 性质：${confirmedInput ? "已确认漏洞输入的临时防护草案，仍需目标环境动态验收" : "候选漏洞的临时隔离草案"}，未自动下发到防护产品。`, "");
    if (patch.warnings?.length) {
      lines.push("## 使用提醒", "");
      patch.warnings.forEach((warning) => lines.push(`- ${warning}`));
      lines.push("");
    }
    const combined = patch.combined_validation || {};
    lines.push("## 组合校验", "");
    lines.push(`- 完整性：${combined.integrity_passed ? "通过" : "未通过或待检查"}`);
    lines.push(`- 冲突检查：${combined.conflict_free ? "未发现组合规则冲突" : "存在组合规则冲突或冗余"}`, "");
    const fence = (language, value) => {
      lines.push(`\`\`\`${language}`, ...String(value).split("\n"), "```", "");
    };
    (patch.policies || []).forEach((item, index) => {
      const policy = item.policy || {};
      const report = item.validation || {};
      lines.push(`## 策略 ${index + 1}：${policy.policy_id || item.finding_id || "未命名"}`, "");
      lines.push(`- 漏洞类型：${VULN_LABELS[policy.vuln_type] || policy.vuln_type || "未分类"}（${item.vulnerability_status === "confirmed" ? "已确认输入" : "候选"}）`);
      lines.push(`- 验证对象：${policy.target_host || "未指定"}`);
      lines.push(`- 接口：${policy.target_method || "*"} ${policy.target_path || "未指定"}`);
      lines.push(`- 有效期：${policy.ttl_hours || 72} 小时`);
      lines.push(`- 校验：完整性${report.integrity_passed ? "通过" : "未通过"}；${report.conflict_free ? "未发现规则冲突" : "存在规则冲突"}`, "");
      const analysis = item.strategy_analysis;
      if (analysis && typeof analysis === "object") {
        const analysisInfo = engineInfo(item);
        lines.push("### 策略分析", "", `- 分析来源：${analysisInfo.label}（engine=${analysis.engine || "agent"}）`);
        if (analysis.mode) lines.push(`- 分析模式：${ANALYSIS_MODE_LABELS[analysis.mode] || analysis.mode}（${analysis.mode}）`);
        if (analysis.policy_source) lines.push(`- 策略来源：${POLICY_SOURCE_LABELS[analysis.policy_source] || analysis.policy_source}（${analysis.policy_source}）`);
        if (analysis.generic_baseline === true) lines.push("- 基线类型：通用 draft（无专门映射；通用隔离策略，非类型专用防护）");
        if (analysis.model) lines.push(`- 模型：${analysis.model}`);
        if (analysis.rounds && analysis.mode && analysis.mode !== "engine") {
          lines.push(`- 多轮结果：${analysis.rounds} 轮 / 有效 ${analysis.valid_rounds ?? 0} 轮 / 一致 ${analysis.agreement ?? 0} 轮 / ${analysis.stable ? "稳定" : "未达严格过半"}`);
        }
        if (analysis.fallback_reason) lines.push(`- 回退原因：${FALLBACK_REASON_LABELS[analysis.fallback_reason] || analysis.fallback_reason}（${analysis.fallback_reason}）`);
        if (analysis.error && typeof analysis.error === "object") lines.push(`- 回退错误：${analysis.error.code || "ERROR"} — ${analysis.error.message || ""}`);
        if (Array.isArray(analysis.round_errors) && analysis.round_errors.length) lines.push(`- 逐轮问题：${analysis.round_errors.join("、")}`);
        if (typeof analysis.explanation === "string" && analysis.explanation.trim()) lines.push(`- 策略解释：${analysis.explanation.trim()}`);
        const steps = thinkingSteps(analysis);
        if (steps.length) {
          lines.push("", "#### 思考过程（Harness 编排 + 智能体推理）", "");
          steps.forEach((step, stepIndex) => {
            const actor = THINKING_ACTOR_LABELS[step.actor] || step.actor || "步骤";
            let meta = THINKING_STATUS_LABELS[step.status] || "";
            if (typeof step.duration_ms === "number" && step.duration_ms >= 0) {
              meta = meta ? `${meta}，${Math.round(step.duration_ms)} ms` : `${Math.round(step.duration_ms)} ms`;
            }
            let line = `${stepIndex + 1}. [${actor}] ${step.title || "步骤"}${meta ? `（${meta}）` : ""}`;
            const detail = typeof step.detail === "string" ? step.detail.replace(/\s+/g, " ").trim() : "";
            if (detail) line += ` — ${detail}`;
            lines.push(line);
            for (const [key, label] of [["output", "输出节选"], ["reasoning", "推理节选"]]) {
              const value = typeof step[key] === "string" ? step[key].replace(/\s+/g, " ").trim() : "";
              if (value) lines.push(`   - ${label}：${value.length > 320 ? `${value.slice(0, 319)}…` : value}`);
            }
          });
        }
        lines.push("");
      }
      const issues = [...(report.integrity_issues || []), ...(report.conflict_issues || [])];
      if (issues.length) {
        lines.push("### 校验问题", "");
        issues.forEach((issue) => lines.push(`- ${issue.code || "问题"}：${issue.message || "请核对"}`));
        lines.push("");
      }
      const rendered = item.rendered || {};
      if (rendered.modsecurity !== undefined) {
        lines.push("### WAF · ModSecurity", "", "带目标 Host 限定的请求规则；到期后需人工撤除。", "");
        fence("conf", rendered.modsecurity);
      }
      if (rendered.openrasp !== undefined) {
        lines.push("### RASP · OpenRASP", "");
        (rendered.openrasp.notes || []).forEach((note) => lines.push(`- ${note}`));
        lines.push("");
        if (rendered.openrasp.plugin_source) {
          lines.push(`插件文件：${rendered.openrasp.plugin_filename}`, "");
          fence("javascript", rendered.openrasp.plugin_source);
        } else {
          lines.push("未生成可部署插件，请按上述说明人工适配。", "");
        }
      }
      if (rendered.apisix !== undefined) {
        lines.push("### API 网关 · APISIX", "");
        (rendered.apisix.notes || []).forEach((note) => lines.push(`- ${note}`));
        lines.push("");
        fence("json", JSON.stringify(rendered.apisix, null, 2));
      }
      if (rendered.abstract !== undefined) {
        lines.push("### 通用策略 IR", "");
        fence("json", JSON.stringify(rendered.abstract, null, 2));
      }
    });
    lines.push("本报告由临时防护策略生成工具在本地生成。部署前应验证产品兼容性、漏洞拦截效果和正常业务影响。");
    return lines.join("\n");
  }

  async function renderMarkdownReport(patch) {
    const container = $("markdown-report");
    const reportRequest = ++state.reportRequest;
    container.replaceChildren();
    container.setAttribute("aria-busy", "false");
    $("markdown-report-section").open = true;
    const link = downloadUrl(patch.report_url);
    if (!link) {
      container.append(markdownPreview(buildMarkdownReport(patch)));
      return;
    }
    const download = element("a", "button secondary", "下载防护报告.md");
    download.href = link;
    download.download = "";
    const loading = element("p", "muted", "正在加载完整 Markdown 报告…");
    loading.setAttribute("role", "status");
    container.setAttribute("aria-busy", "true");
    container.append(download, loading);
    try {
      // Preview exactly the same server report that the download and ZIP contain.
      const markdown = await request(link, { responseType: "text" });
      if (reportRequest !== state.reportRequest) return;
      container.replaceChildren(download, markdownPreview(markdown));
    } catch (error) {
      if (reportRequest !== state.reportRequest) return;
      loading.textContent = `完整报告暂时无法加载：${error.message}`;
      loading.setAttribute("role", "alert");
      container.append(button("重新加载报告", "button secondary", () => renderMarkdownReport(patch)));
    } finally {
      if (reportRequest === state.reportRequest) container.setAttribute("aria-busy", "false");
    }
  }

  async function renderVisualReport(patch) {
    const container = $("visual-report");
    const actions = $("visual-report-actions");
    const frame = $("visual-report-frame");
    const visualRequest = ++state.visualRequest;
    actions.replaceChildren();
    container.querySelectorAll(".visual-status").forEach((node) => node.remove());
    frame.hidden = true;
    frame.removeAttribute("srcdoc");
    $("visual-report-section").open = true;
    const loading = element("p", "muted visual-status", "正在加载可视化防护报告…");
    loading.setAttribute("role", "status");
    const link = downloadUrl(patch.visual_report_url);
    if (!link) {
      loading.textContent = "当前结果未提供可视化防护报告地址。";
      container.insertBefore(loading, frame);
      return;
    }
    const download = element("a", "button secondary", "下载可视化报告.html");
    download.href = link;
    download.download = "";
    const print = button("打印 / 导出 PDF", "button primary", () => {
      try {
        frame.contentWindow.focus();
        frame.contentWindow.print();
      } catch { window.print(); }
    });
    print.disabled = true;
    actions.append(download, print);
    container.insertBefore(loading, frame);
    try {
      // Preview exactly the same self-contained HTML that the download and ZIP contain.
      const html = await request(link, { responseType: "text" });
      if (visualRequest !== state.visualRequest) return;
      frame.srcdoc = html;
      frame.hidden = false;
      loading.remove();
      print.disabled = false;
    } catch (error) {
      if (visualRequest !== state.visualRequest) return;
      loading.textContent = `可视化防护报告暂时无法加载：${error.message}`;
      loading.setAttribute("role", "alert");
      actions.append(button("重新加载可视化报告", "button secondary", () => renderVisualReport(patch)));
    }
  }

  function renderHistory(records, revisions) {
    const container = $("history-content");
    container.replaceChildren();
    if (!records.length) {
      if (!revisions.length) { container.append(element("p", "muted", "暂无历史防护记录。")); return; }
      revisions.forEach((item) => {
        const row = element("div", "history-row");
        const info = element("div");
        info.append(element("strong", "", String(item.revision || "未知版本")));
        info.append(element("span", "", `${dateLabel(item.created_at)} · ${item.findings_count ?? 0} 项发现`));
        row.append(info);
        const url = downloadUrl(item.download_url);
        if (url) { const link = element("a", "", "下载此版本"); link.href = url; link.download = ""; row.append(link); }
        container.append(row);
      });
      return;
    }
    container.append(element("p", "history-note", "状态根据本地版本和有效期计算；“待部署验证”不表示配置已下发或攻击已被拦截。"));
    const wrap = element("div", "history-table-wrap");
    const table = element("table", "history-table");
    const head = element("thead");
    const headerRow = element("tr");
    ["版本 / 时间", "漏洞类型", "受影响接口", "防护措施", "分析来源", "防护状态", "配置包"].forEach((label) => headerRow.append(element("th", "", label)));
    head.append(headerRow);
    const body = element("tbody");
    records.forEach((record) => {
      const row = element("tr");
      const revision = element("td");
      revision.append(element("strong", "", record.revision || "未知版本"), element("small", "", dateLabel(record.created_at)));
      const vuln = element("td");
      vuln.append(element("span", "history-vuln", VULN_LABELS[record.vuln_type] || record.vuln_type || "未分类"));
      vuln.append(element("small", "", record.vulnerability_status === "candidate" ? "候选漏洞" : "已确认漏洞"));
      const route = element("td");
      route.append(element("code", "history-route", `${record.target_method || "*"} ${record.target_path || "未指定"}`));
      const measures = element("td");
      measures.append(element("span", "", (record.strategy_types || []).map((type) => STRATEGY_LABELS[type] || type).join("、") || "未指定"));
      measures.append(element("small", "", (record.products || []).map((product) => PRODUCT_LABELS[product] || product).join(" / ") || "未指定产品"));
      const protectionStatus = element("td");
      protectionStatus.append(element("span", `protection-status ${record.status}`, record.status_label || record.status));
      protectionStatus.append(element("small", "", `到期：${dateLabel(record.expires_at)}`));
      const download = element("td");
      const url = downloadUrl(record.download_url);
      if (url) { const link = element("a", "", "下载"); link.href = url; link.download = ""; download.append(link); }
      const reportUrl = downloadUrl(record.report_url);
      if (reportUrl) { const report = element("a", "", "下载报告"); report.href = reportUrl; report.download = ""; download.append(report); }
      const visualUrl = downloadUrl(record.visual_report_url);
      if (visualUrl) { const visual = element("a", "", "可视化报告"); visual.href = visualUrl; visual.download = ""; download.append(visual); }
      if (record.error) protectionStatus.append(element("small", "", record.error.message));
      row.append(revision, vuln, route, measures, historyAnalysisCell(record), protectionStatus, download);
      body.append(row);
    });
    table.append(head, body);
    wrap.append(table);
    container.append(wrap);
  }

  async function loadHistory(projectId) {
    const container = $("history-content");
    container.replaceChildren(element("p", "muted", "正在读取历史防护记录…"));
    try {
      const response = await request(`/api/v1/code/projects/${encodeURIComponent(projectId)}/revisions`);
      const revisions = Array.isArray(response) ? response : (response.revisions || []);
      const records = Array.isArray(response.records) ? response.records : [];
      renderHistory(records, revisions);
    } catch (error) { container.replaceChildren(element("p", "muted", `历史防护记录暂不可用：${error.message}`)); }
  }

  function generationMessage(patch) {
    const summary = patch.summary || {};
    return `处理完成：${summary.success || 0} 项配置、${summary.template || 0} 项待绑定模板、${summary.failed || 0} 项失败。请查看逐项结果和报告。`;
  }

  function renderPatch(patch) {
    const policies = Array.isArray(patch.policies) ? patch.policies : [];
    syncFindingEngineBadges(policies);
    const deliveries = $("finding-deliveries");
    deliveries.replaceChildren();
    policies.forEach((item) => {
      const row = element("div", "download-row");
      row.append(element("strong", "", `${item.finding?.file || item.finding_id}:${item.finding?.line || ""} · ${({template: "待绑定模板", failed: "生成失败", success: "已生成配置"})[item.generation_status] || "历史配置"}`));
      const engineBadge = element("span", "engine-badge builtin");
      applyEngineBadge(engineBadge, item);
      row.append(engineBadge);
      if (item.error) row.append(element("p", "", `${item.error.code}：${item.error.message}`));
      if (item.missing_fields?.length) row.append(element("p", "", `待补充：${item.missing_fields.join("、")}`));
      for (const [key, label] of [["download_url", "下载该缺陷配置包"], ["report_url", "下载防护报告"], ["visual_report_url", "下载可视化报告"]]) {
        const url = downloadUrl(item[key]);
        if (url) { const link = element("a", "button secondary", label); link.href = url; link.download = ""; row.append(link); }
      }
      deliveries.append(row);
    });
    const passed = policies.filter((item) => item.validation?.integrity_passed && item.validation?.conflict_free).length;
    $("revision-label").textContent = `版本 ${patch.revision || "—"}`;
    $("patch-summary").replaceChildren();
    [[patch.summary?.success ?? passed, "已生成配置"], [patch.summary?.template ?? 0, "待绑定模板"], [patch.summary?.failed ?? 0, "生成失败"]].forEach(([value, label]) => {
      const card = element("div", "summary-item");
      card.append(element("strong", "", String(value)), element("span", "", label));
      $("patch-summary").append(card);
    });
    showWarnings("patch-warnings", policies.map(item => `代码漏洞类型：${item.vulnerability_label || VULN_LABELS[item.finding?.vuln_type] || "未分类"}；漏洞严重等级：${item.severity_label || "未评级"}`));
    renderEngineSummary(policies);
    const url = downloadUrl(patch.download_url);
    $("download-button").hidden = !url;
    if (url) $("download-button").href = url;
    $("created-at").textContent = `生成于 ${dateLabel(patch.created_at) || "当前时间"}`;
    renderPolicyDetails(policies, patch.combined_validation);
    renderVisualReport(patch);
    renderMarkdownReport(patch);
    $("patch-section").hidden = false;
    if (patch.project_id) loadHistory(patch.project_id);
    setStep(3);
  }

  $("generate-button").addEventListener("click", async () => {
    if (!state.scan || state.busy) return;
    const rows = selectedRows();
    if (!rows.length) return;
    const invalid = rows.filter((row) => row.path.value.trim() && (!row.path.value.trim().startsWith("/") || row.path.value.trim().startsWith("//") || /[?#\s]/.test(row.path.value.trim())));
    state.rows.forEach((row) => row.path.classList.remove("invalid"));
    if (invalid.length) {
      invalid.forEach((row) => row.path.classList.add("invalid"));
      invalid[0].path.focus();
      status("请为选中的发现填写以 / 开头的实际接口路径，不包含域名、查询参数或空白。", "error");
      return;
    }
    const overrides = {};
    rows.forEach((row) => { overrides[row.finding.finding_id] = { path: row.path.value.trim(), method: row.method.value }; });
    const body = { scan_id: state.scan.scan_id, selected_finding_ids: rows.map((row) => row.finding.finding_id), route_overrides: overrides, target_base_url: $("target-url").value.trim() };
    if (state.patch?.revision) body.existing_revision = String(state.patch.revision);
    setBusy(true, "patch");
    status("正在生成策略、检查完整性与冲突，并保存防护包版本…", "busy");
    try {
      const patch = await request("/api/v1/code/patches", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
      state.patch = patch;
      renderPatch(patch);
      status(generationMessage(patch), patch.summary?.failed ? "" : "success");
      $("step-panel-3").scrollIntoView({ behavior: "smooth", block: "start" });
    } catch (error) { status(`生成失败：${error.message}`, "error"); }
    finally { setBusy(false); }
  });

  updateStepAvailability();
  initializeAuth();
})();
