"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  let csrfToken = "";
  let currentUsername = "";
  let currentCoreSettings = null;
  const CORE_SOURCE_LABELS = { settings: "管理后台设置", env: "环境变量", default: "默认" };

  function element(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function actionButton(label, handler) {
    const node = element("button", "text-button", label);
    node.type = "button";
    node.addEventListener("click", handler);
    return node;
  }

  function showStatus(message, kind = "") {
    $("admin-status").textContent = message;
    $("admin-status").className = `status ${kind}`;
    $("admin-status").hidden = !message;
  }

  async function request(url, options = {}) {
    const headers = new Headers(options.headers || {});
    if ((options.method || "GET").toUpperCase() !== "GET") headers.set("X-CSRF-Token", csrfToken);
    const response = await fetch(url, { ...options, headers });
    if (response.status === 401) location.replace("/login");
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data.detail;
      const message = Array.isArray(detail) ? detail.map((item) => item.msg).join("；") : (detail || "请求未完成");
      throw new Error(message);
    }
    return data;
  }

  function dateLabel(value) {
    if (!value) return "从未登录";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : date.toLocaleString("zh-CN", { hour12: false });
  }

  async function loadOverview() {
    const data = await request("/api/v1/admin/overview");
    $("stat-users").textContent = data.users;
    $("stat-scans").textContent = data.scans;
    $("stat-projects").textContent = data.projects;
    $("stat-revisions").textContent = data.revisions;
    $("data-directory").textContent = data.data_directory;
    const container = $("recent-revisions");
    container.replaceChildren();
    if (!data.recent_revisions.length) {
      container.append(element("p", "muted", "暂无防护版本。"));
      return;
    }
    const table = element("table");
    const head = element("thead");
    const header = element("tr");
    ["项目", "版本", "发现数", "生成时间"].forEach((label) => header.append(element("th", "", label)));
    head.append(header);
    const body = element("tbody");
    data.recent_revisions.forEach((item) => {
      const row = element("tr");
      row.append(element("td", "", item.project_name));
      const revision = element("td");
      revision.append(element("code", "", item.revision));
      row.append(revision, element("td", "", String(item.findings_count)), element("td", "", dateLabel(item.created_at)));
      body.append(row);
    });
    table.append(head, body);
    container.append(table);
  }

  async function perform(action) {
    showStatus("");
    try {
      await action();
    } catch (error) {
      showStatus(error.message, "error");
    }
  }

  function userRow(user) {
    const row = element("tr");
    const identity = element("td");
    identity.append(element("strong", "", user.username), element("small", "", `创建于 ${dateLabel(user.created_at)}`));
    const roleCell = element("td");
    const role = element("select");
    role.setAttribute("aria-label", `${user.username} 的角色`);
    [["user", "普通用户"], ["admin", "管理员"]].forEach(([value, label]) => {
      const option = element("option", "", label);
      option.value = value;
      role.append(option);
    });
    role.value = user.role;
    role.disabled = user.username === currentUsername;
    role.addEventListener("change", () => perform(async () => {
      await request(`/api/v1/admin/users/${encodeURIComponent(user.username)}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ role: role.value }),
      });
      showStatus(`已更新 ${user.username} 的角色。`, "success");
      await loadUsers();
    }));
    roleCell.append(role);
    const statusCell = element("td");
    statusCell.append(element("span", `user-status${user.enabled ? "" : " disabled"}`, user.enabled ? "启用" : "停用"));
    const actions = element("td");
    const actionList = element("div", "user-actions");
    const toggle = actionButton(user.enabled ? "停用" : "启用", () => perform(async () => {
      await request(`/api/v1/admin/users/${encodeURIComponent(user.username)}`, {
        method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ enabled: !user.enabled }),
      });
      showStatus(`已${user.enabled ? "停用" : "启用"} ${user.username}。`, "success");
      await Promise.all([loadUsers(), loadOverview()]);
    }));
    toggle.disabled = user.username === currentUsername;
    const reset = actionButton("重置密码", () => {
      const password = prompt(`为 ${user.username} 输入新密码（至少 12 个字符）：`);
      if (password === null) return;
      perform(async () => {
        await request(`/api/v1/admin/users/${encodeURIComponent(user.username)}`, {
          method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ password }),
        });
        showStatus(`已重置 ${user.username} 的密码，其现有会话已失效。`, "success");
      });
    });
    const remove = actionButton("删除", () => {
      if (!confirm(`确定删除用户 ${user.username}？该操作不会删除策略记录。`)) return;
      perform(async () => {
        await request(`/api/v1/admin/users/${encodeURIComponent(user.username)}`, { method: "DELETE" });
        showStatus(`已删除 ${user.username}。`, "success");
        await Promise.all([loadUsers(), loadOverview()]);
      });
    });
    remove.disabled = user.username === currentUsername;
    actionList.append(toggle, reset, remove);
    actions.append(actionList);
    row.append(identity, roleCell, statusCell, element("td", "", dateLabel(user.last_login_at)), actions);
    return row;
  }

  function coreSource(field) {
    const sources = (currentCoreSettings && currentCoreSettings.sources) || {};
    return CORE_SOURCE_LABELS[sources[field]] || "默认";
  }

  function renderCoreSettings(data) {
    currentCoreSettings = data;
    $("core-backend").value = data.backend;
    $("core-agent-url").value = data.agent_url || "";
    $("core-fallback").value = data.fallback;
    $("core-timeout").value = data.timeout_seconds;
    $("core-agent-token").value = "";
    $("core-agent-token").placeholder = data.agent_token_configured ? "已配置（留空保持不变）" : "未配置";
    $("core-clear-token").checked = false;
    $("core-clear-token").disabled = !data.agent_token_configured;
    const badge = $("core-backend-badge");
    if (data.backend === "agent") {
      badge.className = `engine-badge ${data.ready ? "agent" : "fallback"}`;
      badge.textContent = data.ready ? "智能体核心算法" : "智能体（待配置地址）";
    } else {
      badge.className = "engine-badge builtin";
      badge.textContent = "内置规则引擎";
    }
    const parts = [
      `当前生效：${data.backend === "agent" ? "智能体核心算法" : "内置规则引擎"}`,
      `Agent 地址：${data.agent_url || "未配置"}`,
      `Token：${data.agent_token_configured ? "已配置" : "未配置"}`,
      `失败处理：${data.fallback === "none" ? "直接报错" : "回退内置规则引擎"}`,
      `来源：后端 ${coreSource("backend")} · 地址 ${coreSource("agent_url")} · 回退 ${coreSource("fallback")}`,
    ];
    $("core-settings-meta").textContent = parts.join("；");
  }

  async function loadCoreSettings() {
    renderCoreSettings(await request("/api/v1/admin/core-backend"));
  }

  function coreSettingsPayload() {
    const payload = {
      backend: $("core-backend").value,
      agent_url: $("core-agent-url").value.trim(),
      agent_analyze_path: (currentCoreSettings && currentCoreSettings.agent_analyze_path) || "/api/v1/analyze/policy",
      fallback: $("core-fallback").value,
      timeout_seconds: Number($("core-timeout").value) || 60,
    };
    const token = $("core-agent-token").value.trim();
    if ($("core-clear-token").checked) payload.clear_agent_token = true;
    else if (token) payload.agent_token = token;
    return payload;
  }

  async function loadUsers() {
    const users = await request("/api/v1/admin/users");
    $("users-body").replaceChildren(...users.map(userRow));
  }

  async function refresh() {
    showStatus("");
    try {
      await Promise.all([loadOverview(), loadUsers(), loadCoreSettings()]);
    } catch (error) {
      showStatus(`后台数据读取失败：${error.message}`, "error");
    }
  }

  $("create-user-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const button = $("create-user-button");
    button.disabled = true;
    perform(async () => {
      const username = $("new-username").value.trim();
      await request("/api/v1/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password: $("new-password").value, role: $("new-role").value }),
      });
      $("create-user-form").reset();
      showStatus(`用户 ${username} 已创建。`, "success");
      await Promise.all([loadUsers(), loadOverview()]);
    }).finally(() => { button.disabled = false; });
  });

  $("core-settings-form").addEventListener("submit", (event) => {
    event.preventDefault();
    const button = $("core-save-button");
    button.disabled = true;
    perform(async () => {
      const data = await request("/api/v1/admin/core-backend", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(coreSettingsPayload()),
      });
      renderCoreSettings(data);
      showStatus(data.backend === "agent"
        ? "核心算法设置已保存：已启用智能体核心算法，立即生效。"
        : "核心算法设置已保存：当前使用内置规则引擎，立即生效。", "success");
    }).finally(() => { button.disabled = false; });
  });

  $("core-test-button").addEventListener("click", () => {
    const button = $("core-test-button");
    button.disabled = true;
    perform(async () => {
      const data = await request("/api/v1/admin/core-backend/test", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(coreSettingsPayload()),
      });
      if (!data.ok) {
        showStatus(`连接失败（${data.code || "ERROR"}）：${data.message || "Agent 服务不可用"}`, "error");
        return;
      }
      const extras = [data.engine ? `引擎 ${data.engine}` : "", data.strategy_types !== undefined ? `策略类型 ${data.strategy_types} 项` : ""].filter(Boolean);
      showStatus(`连接成功：${data.service}${extras.length ? ` · ${extras.join(" · ")}` : ""}`, "success");
    }).finally(() => { button.disabled = false; });
  });

  $("refresh-button").addEventListener("click", refresh);
  $("logout-button").addEventListener("click", async () => {
    try { await request("/api/v1/auth/logout", { method: "POST" }); } finally { location.replace("/login"); }
  });

  request("/api/v1/auth/me").then(({ user }) => {
    if (user.role !== "admin") {
      showStatus("需要管理员权限。", "error");
      return;
    }
    csrfToken = user.csrf_token;
    currentUsername = user.username;
    $("current-user").textContent = `${user.username} · 管理员`;
    refresh();
  }).catch((error) => showStatus(error.message, "error"));
})();
