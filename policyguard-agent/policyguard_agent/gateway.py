"""Reference hardening gateway: bearer token, IP allowlist, body limit, audit.

Production deployments should put Caddy/nginx in front (TLS termination); this
module is a dependency-free reference used to validate the policy locally.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import logging
import os
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

import httpx

from .logging_setup import configure_logging
from .type_aliases import JsonDict

logger = logging.getLogger(__name__)


class GatewayConfig:
    def __init__(self, upstream: str, token: str, allow: list[str] | None = None,
                 max_body: int = 110 * 1024 * 1024, audit_path: str | Path | None = None):
        parsed = urlsplit(upstream)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("upstream must be http(s)://host[:port]")
        self.upstream = parsed
        self.token = token
        self.networks = [ipaddress.ip_network(item, strict=False) for item in (allow or ["127.0.0.1/32", "::1/128"])]
        self.max_body = int(max_body)
        self.audit_path = Path(audit_path) if audit_path else None
        if self.audit_path:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)

    def client_allowed(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in net for net in self.networks)

    def authorized(self, header: str | None) -> bool:
        if not header or not header.startswith("Bearer "):
            return False
        supplied = header[len("Bearer "):].strip()
        return hmac.compare_digest(supplied, self.token)

    def audit(self, record: JsonDict) -> None:
        if not self.audit_path:
            return
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
        with self.audit_path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "PolicyGuardGateway/0.1"

    @property
    def gate(self) -> GatewayConfig:
        return cast("GatewayServer", self.server).gate

    def log_message(self, fmt: str, *args: object) -> None:
        pass

    def _json(self, status: int, payload: JsonDict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _proxy(self) -> None:
        started = time.monotonic()
        ip = self.client_address[0]
        if not self.gate.client_allowed(ip):
            self._json(403, {"message": "client address not allowed"})
            self.gate.audit({"ts": time.time(), "ip": ip, "method": self.command, "path": self.path,
                             "status": 403, "ms": round((time.monotonic() - started) * 1000)})
            return
        if not self.gate.authorized(self.headers.get("Authorization")):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer realm="policyguard"')
            self.send_header("Content-Type", "application/json; charset=utf-8")
            unauthorized_body = b'{"message":"unauthorized"}'
            self.send_header("Content-Length", str(len(unauthorized_body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(unauthorized_body)
            self.gate.audit({"ts": time.time(), "ip": ip, "method": self.command, "path": self.path,
                             "status": 401, "ms": round((time.monotonic() - started) * 1000)})
            return
        length_header = self.headers.get("Content-Length")
        try:
            length = int(length_header or 0)
        except ValueError:
            self._json(400, {"message": "invalid Content-Length"})
            return
        if length > self.gate.max_body:
            self._json(413, {"message": "request body too large"})
            return
        body: bytes | None = self.rfile.read(length) if length else None

        headers: dict[str, str] = {}
        for name in ("Content-Type", "Accept", "User-Agent"):
            value = self.headers.get(name)
            if value:
                headers[name] = value
        status = 502
        data = b""
        resp_headers: list[tuple[str, str]] = []
        try:
            response = cast("GatewayServer", self.server).http.request(
                self.command, self.path, content=body, headers=headers,
                timeout=httpx.Timeout(120.0, connect=10.0),
            )
            status = response.status_code
            data = response.content
            resp_headers = list(response.headers.multi_items())
        except Exception as exc:  # keep the gateway responsive
            logger.warning("gateway upstream error: %s %s: %s", self.command, self.path, exc)
            data = json.dumps({"message": f"upstream error: {exc}"}, ensure_ascii=False).encode("utf-8")
            resp_headers = [("Content-Type", "application/json; charset=utf-8")]

        self.send_response(status)
        forwarded = {"content-type", "content-disposition", "cache-control", "etag", "last-modified"}
        for name, value in resp_headers:
            if name.lower() in forwarded:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)
        self.gate.audit({"ts": time.time(), "ip": ip, "method": self.command, "path": self.path,
                         "status": status, "bytes": len(data), "ms": round((time.monotonic() - started) * 1000)})

    do_GET = _proxy
    do_POST = _proxy
    do_PUT = _proxy
    do_DELETE = _proxy
    do_HEAD = _proxy


class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], gate: GatewayConfig) -> None:
        super().__init__(address, _Handler)
        self.gate = gate
        upstream = gate.upstream
        base = f"{upstream.scheme}://{upstream.netloc}"
        self.http = httpx.Client(
            base_url=base,
            timeout=httpx.Timeout(120.0, connect=10.0),
            follow_redirects=False,
            limits=httpx.Limits(max_connections=512, max_keepalive_connections=256, keepalive_expiry=30.0),
        )


def start_gateway(upstream: str, token: str, allow: list[str] | None = None, port: int = 0,
                  audit_path: str | Path | None = None, certfile: str | None = None,
                  keyfile: str | None = None, host: str = "127.0.0.1") -> tuple[GatewayServer, str, threading.Thread]:
    gate = GatewayConfig(upstream, token, allow=allow, audit_path=audit_path)
    server = GatewayServer((host, port), gate)
    if certfile and keyfile:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, name="pg-gateway", daemon=True)
    thread.start()
    bound_host, actual = server.server_address[:2]
    host_text = bound_host.decode() if isinstance(bound_host, (bytes, bytearray)) else str(bound_host)
    scheme = "https" if certfile else "http"
    return server, f"{scheme}://{host_text}:{actual}", thread


def stop_gateway(server: GatewayServer) -> None:
    server.shutdown()
    server.server_close()
    http = getattr(server, "http", None)
    if http is not None:
        http.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PolicyGuard reference hardening gateway")
    parser.add_argument("--upstream", default=os.environ.get("PG_UPSTREAM", "http://127.0.0.1:27080"))
    parser.add_argument("--listen-host", default=os.environ.get("PG_GATEWAY_HOST", "127.0.0.1"))
    parser.add_argument("--listen-port", type=int, default=int(os.environ.get("PG_GATEWAY_PORT", "27081")))
    parser.add_argument("--token", default=os.environ.get("PG_PROXY_TOKEN"))
    parser.add_argument("--allow", action="append", default=None)
    parser.add_argument("--audit", default=os.environ.get("PG_GATEWAY_AUDIT"))
    parser.add_argument("--certfile", default=None)
    parser.add_argument("--keyfile", default=None)
    args = parser.parse_args(argv)
    if not args.token:
        parser.error("--token or PG_PROXY_TOKEN is required")
    configure_logging()
    server, _url, _thread = start_gateway(args.upstream, args.token, allow=args.allow,
                                          port=args.listen_port, audit_path=args.audit,
                                          certfile=args.certfile, keyfile=args.keyfile,
                                          host=args.listen_host)
    print(f"gateway listening on {args.listen_host}:{server.server_address[1]} -> {args.upstream}", flush=True)
    logger.info("gateway listening on %s:%s -> %s", args.listen_host, server.server_address[1], args.upstream)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        stop_gateway(server)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
