#!/usr/bin/env python3
"""Throwaway HTTP echo service that `pc selftest` deploys, probes through the Master and removes.

Stdlib only. Answers every GET with a small JSON body that repeats the request path, so the
self-test can check that its random nonce made the round trip. It stores nothing and reads no
files; the port comes from $PORT.
"""

from __future__ import annotations

import json
import os
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_PATH = 512


class EchoHandler(BaseHTTPRequestHandler):
    server_version = "pc-selftest-echo/1"
    sys_version = ""

    def do_GET(self) -> None:  # noqa: N802
        body = json.dumps({
            "service": "pc-selftest",
            "path": self.path[:MAX_PATH],
            "node": os.environ.get("PHONECLUSTER_NODE_ID", ""),
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - keep phone logs quiet
        return


def make_server(host: str, port: int) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), EchoHandler)
    httpd.daemon_threads = True
    return httpd


def main() -> int:
    port = int(os.environ.get("PORT") or "18799")
    host = os.environ.get("BIND") or "0.0.0.0"
    httpd = make_server(host, port)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
