"""Deliberately vulnerable HTTP app for the PolicyGuard docker matrix lab.

Local testbed only (bound to the lab docker network); never expose publicly.
Routes:
  GET /health          -> {"status": "ok"}
  GET /search?q=       -> SQL injection (string-built LIKE query)
  GET /file?name=      -> path traversal (no path normalization)
  GET /ping?host=      -> command injection (shell=True)
"""

import json
import os
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

BASE = os.path.dirname(os.path.abspath(__file__))


def search(query: str) -> list[str]:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE items(name TEXT)")
    conn.executemany("INSERT INTO items VALUES (?)", [("apple",), ("banana",), ("cherry",)])
    rows = [row[0] for row in conn.execute(f"SELECT name FROM items WHERE name LIKE '%{query}%'")]
    conn.close()
    return rows


def read_file(name: str) -> str:
    path = os.path.join(BASE, "data", name)
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def ping(host: str) -> str:
    done = subprocess.run(f"echo pong {host}", shell=True, capture_output=True,
                          text=True, timeout=3)
    return done.stdout.strip()


class Handler(BaseHTTPRequestHandler):
    server_version = "LabApp/1.0"

    def _send(self, status: int, body: str, content_type: str = "text/plain; charset=utf-8") -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parsed = urlparse(self.path)
        params = parse_qs(parsed.query)
        first = lambda key: params.get(key, [""])[0]  # noqa: E731
        if parsed.path == "/health":
            self._send(200, json.dumps({"status": "ok"}), "application/json")
        elif parsed.path == "/search":
            rows = search(first("q"))
            self._send(200, json.dumps({"count": len(rows), "rows": rows}), "application/json")
        elif parsed.path == "/file":
            self._send(200, read_file(first("name")))
        elif parsed.path == "/ping":
            self._send(200, ping(first("host")))
        else:
            self._send(404, "not found")

    def log_message(self, fmt: str, *args: object) -> None:
        print("lab-app " + (fmt % args), flush=True)


if __name__ == "__main__":
    port = int(os.environ.get("APP_PORT", "8000"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
