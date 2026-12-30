#!/usr/bin/env python3
"""Minimal HTTP and HTTPS server for the secrets rotation lab."""

from __future__ import annotations

import hashlib
import json
import os
import ssl
import subprocess
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, List, Optional, Tuple


TLS_CERT_PATH = os.environ.get("TLS_CERT_PATH", "/tls/tls.crt")
TLS_KEY_PATH = os.environ.get("TLS_KEY_PATH", "/tls/tls.key")
SECRETS_DIR = os.environ.get("SECRETS_DIR", "/secrets")
HTTP_PORT = int(os.environ.get("HTTP_PORT", "8080"))
HTTPS_PORT = int(os.environ.get("HTTPS_PORT", "8443"))
ENABLE_HTTPS = os.environ.get("ENABLE_HTTPS", "1") != "0"


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def list_secret_keys(secrets_dir: str) -> List[str]:
    root = Path(secrets_dir)
    if not root.is_dir():
        return []
    keys = []
    for entry in sorted(root.iterdir()):
        if entry.name.startswith("."):
            continue
        if entry.is_file():
            keys.append(entry.name)
    return keys


def secret_fingerprint(secrets_dir: str) -> str:
    digest = hashlib.sha256()
    for key in list_secret_keys(secrets_dir):
        digest.update(key.encode("utf-8"))
        digest.update(b"\0")
        with open(os.path.join(secrets_dir, key), "rb") as handle:
            digest.update(handle.read())
        digest.update(b"\0")
    return digest.hexdigest()


def _parse_openssl_enddate(raw: str) -> str:
    value = raw.split("=", 1)[1].strip() if "=" in raw else raw.strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y GMT"):
        try:
            parsed = datetime.strptime(value, fmt)
            return parsed.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            continue
    return value


def cert_not_after(cert_path: str) -> str:
    try:
        output = subprocess.check_output(
            ["openssl", "x509", "-in", cert_path, "-noout", "-enddate"],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        return _parse_openssl_enddate(output)
    except (OSError, subprocess.CalledProcessError, IndexError):
        decoded = ssl._ssl._test_decode_cert(cert_path)  # type: ignore[attr-defined]
        return _parse_openssl_enddate("notAfter=" + decoded["notAfter"])


def build_status(
    cert_path: Optional[str] = None,
    secrets_dir: Optional[str] = None,
) -> Dict[str, object]:
    # Read certificate and secret files from disk on every /status request.
    cert_path = cert_path or TLS_CERT_PATH
    secrets_dir = secrets_dir or SECRETS_DIR
    keys = list_secret_keys(secrets_dir)
    return {
        "tls_cert_sha256": sha256_file(cert_path),
        "tls_cert_not_after": cert_not_after(cert_path),
        "secret_fingerprint_sha256": secret_fingerprint(secrets_dir),
        "secret_keys_present": keys,
    }


class LabHandler(BaseHTTPRequestHandler):
    server_version = "demo-app/1.0"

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
            try:
                payload = build_status()
            except OSError as exc:
                body = json.dumps({"error": str(exc)}).encode("utf-8")
                self._send(503, body, "application/json")
                return
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self._send(200, body, "application/json")
            return
        self._send(404, b"not found", "text/plain; charset=utf-8")


class ReloadingHTTPSServer(ThreadingHTTPServer):
    def __init__(self, address: Tuple[str, int], handler, cert_path: str, key_path: str):
        super().__init__(address, handler)
        self.cert_path = cert_path
        self.key_path = key_path
        self._lock = threading.Lock()
        self._mtime: Optional[Tuple[float, float]] = None
        self._context: Optional[ssl.SSLContext] = None
        self.reload_tls_if_needed()

    def reload_tls_if_needed(self) -> ssl.SSLContext:
        mtime = (os.path.getmtime(self.cert_path), os.path.getmtime(self.key_path))
        with self._lock:
            if self._context is None or self._mtime != mtime:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(self.cert_path, self.key_path)
                self._context = context
                self._mtime = mtime
            return self._context

    def get_request(self):
        newsock, addr = self.socket.accept()
        context = self.reload_tls_if_needed()
        sslsock = context.wrap_socket(newsock, server_side=True)
        return sslsock, addr


def serve_http(host: str, port: int) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), LabHandler)
    thread = threading.Thread(target=httpd.serve_forever, name="http", daemon=True)
    thread.start()
    return httpd


def serve_https(host: str, port: int, cert_path: str, key_path: str) -> ReloadingHTTPSServer:
    httpd = ReloadingHTTPSServer((host, port), LabHandler, cert_path, key_path)
    thread = threading.Thread(target=httpd.serve_forever, name="https", daemon=True)
    thread.start()
    return httpd


def wait_for_tls_files(cert_path: str, key_path: str) -> None:
    while not (os.path.isfile(cert_path) and os.path.isfile(key_path)):
        threading.Event().wait(0.5)


def main() -> None:
    host = os.environ.get("BIND_HOST", "0.0.0.0")
    serve_http(host, HTTP_PORT)
    if ENABLE_HTTPS:
        wait_for_tls_files(TLS_CERT_PATH, TLS_KEY_PATH)
        serve_https(host, HTTPS_PORT, TLS_CERT_PATH, TLS_KEY_PATH)
    threading.Event().wait()


if __name__ == "__main__":
    main()
