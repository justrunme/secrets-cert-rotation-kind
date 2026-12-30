#!/usr/bin/env python3
"""HTTPS server that loads the TLS certificate once at process start."""

from __future__ import annotations

import json
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Tuple


TLS_CERT_PATH = os.environ.get("TLS_CERT_PATH", "/tls/tls.crt")
TLS_KEY_PATH = os.environ.get("TLS_KEY_PATH", "/tls/tls.key")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "8443"))


class StaleHandler(BaseHTTPRequestHandler):
    server_version = "stale-tls-app/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/healthz":
            self._send(200, b"ok", "text/plain; charset=utf-8")
            return
        if self.path == "/status":
            payload = {"tls_mode": "startup-cache"}
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self._send(200, body, "application/json")
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")


class CachedHTTPSServer(ThreadingHTTPServer):
    def __init__(self, address: Tuple[str, int], handler, cert_path: str, key_path: str):
        super().__init__(address, handler)
        # Load the certificate once. Later Secret volume updates are ignored.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        self._context = context

    def get_request(self):
        newsock, addr = self.socket.accept()
        sslsock = self._context.wrap_socket(newsock, server_side=True)
        return sslsock, addr


def wait_for_tls_files(cert_path: str, key_path: str) -> None:
    while not (os.path.isfile(cert_path) and os.path.isfile(key_path)):
        threading.Event().wait(0.5)


def main() -> None:
    host = os.environ.get("BIND_HOST", "0.0.0.0")
    httpd = ThreadingHTTPServer((host, HTTP_PORT), StaleHandler)
    threading.Thread(target=httpd.serve_forever, name="http", daemon=True).start()
    wait_for_tls_files(TLS_CERT_PATH, TLS_KEY_PATH)
    httpsd = CachedHTTPSServer((host, HTTPS_PORT), StaleHandler, TLS_CERT_PATH, TLS_KEY_PATH)
    threading.Thread(target=httpsd.serve_forever, name="https", daemon=True).start()
    threading.Event().wait()


if __name__ == "__main__":
    main()
