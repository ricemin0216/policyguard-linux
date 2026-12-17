"use strict";

(() => {
  const $ = (id) => document.getElementById(id);
  let initialized = true;

  function showStatus(message, kind = "error") {
    $("auth-status").textContent = message;
    $("auth-status").className = `status ${kind}`;
    $("auth-status").hidden = !message;
  }

  async function request(url, options = {}) {
    const response = await fetch(url, options);
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = data.detail;
      const message = Array.isArray(detail) ? detail.map((item) => item.msg).join("；") : (detail || "请求未完成");
      throw new Error(message);
    }
    return data;
  }

  function renderMode() {
    $("auth-kicker").textContent = initialized ? "用户登录" : "首次使用";
    $("auth-heading").textContent = initialized ? "登录系统" : "创建管理员";
    $("auth-copy").textContent = initialized ? "使用管理员分配的账号登录。" : "请先创建本系统的管理员账号，之后可在管理后台添加其他用户。";
    $("auth-submit").textContent = initialized ? "登录" : "创建并进入系统";
    $("password").autocomplete = initialized ? "current-password" : "new-password";
    $("confirm-field").hidden = initialized;
    $("confirm-password").required = !initialized;
    if (!initialized && !$("username").value) $("username").value = "admin";
  }

  async function initialize() {
    try {
      const result = await request("/api/v1/auth/status");
      if (result.user) {
        location.replace("/");
        return;
      }
      initialized = result.initialized;
      renderMode();
    } catch (error) {
      showStatus(`无法读取登录状态：${error.message}`);
    }
  }

  $("auth-form").addEventListener("submit", async (event) => {
    event.preventDefault();
    const username = $("username").value.trim();
    const password = $("password").value;
    if (!initialized && password !== $("confirm-password").value) {
      showStatus("两次输入的密码不一致。");
      return;
    }
    $("auth-submit").disabled = true;
    showStatus("");
    try {
      await request(initialized ? "/api/v1/auth/login" : "/api/v1/auth/setup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      location.replace("/");
    } catch (error) {
      showStatus(error.message);
      $("auth-submit").disabled = false;
    }
  });

  initialize();
})();
