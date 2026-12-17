# TLS 参考网关验证

- 方式：自签证书 + 参考 gateway + stub 上游
- 结果：
  - 无 Token：HTTP 401（期望 401）
  - 有 Token：HTTP 404（期望 404，探针路由不存在）
  - 审计记录：2 条，包含 401/404

说明：生产 TLS 由 nginx/Caddy 终止；本验证只证明 gateway 的 Token/审计/转发逻辑。