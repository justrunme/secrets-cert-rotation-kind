"""Prometheus metrics exporter with a periodic background scan."""

from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable, Dict, Optional, Tuple
from urllib.parse import urlparse

from secret_audit.models import ScanReport, severity_value

ScanFn = Callable[[], ScanReport]


def render_metrics(report: Optional[ScanReport], last_scan_timestamp: float) -> str:
    lines = [
        "# HELP k8s_secret_audit_findings_total Current findings grouped by rule, severity, and namespace.",
        "# TYPE k8s_secret_audit_findings_total gauge",
    ]
    counts: Dict[Tuple[str, str, str], int] = {}
    if report is not None:
        for finding in report.findings:
            key = (finding.rule_id, severity_value(finding.severity), finding.namespace)
            counts[key] = counts.get(key, 0) + 1
        for (rule, severity, namespace), value in sorted(counts.items()):
            lines.append(
                "k8s_secret_audit_findings_total{"
                f'rule="{_escape(rule)}",'
                f'severity="{_escape(severity)}",'
                f'namespace="{_escape(namespace)}"'
                f"}} {value}"
            )
        lines.extend(
            [
                "# HELP k8s_secret_audit_cert_expiry_seconds Seconds until each TLS Secret certificate expires.",
                "# TYPE k8s_secret_audit_cert_expiry_seconds gauge",
            ]
        )
        for cert_key, seconds in sorted(report.cert_expiry_seconds.items()):
            namespace, secret = _split_cert_key(cert_key)
            lines.append(
                "k8s_secret_audit_cert_expiry_seconds{"
                f'namespace="{_escape(namespace)}",'
                f'secret="{_escape(secret)}"'
                f"}} {seconds}"
            )
    else:
        lines.extend(
            [
                "# HELP k8s_secret_audit_cert_expiry_seconds Seconds until each TLS Secret certificate expires.",
                "# TYPE k8s_secret_audit_cert_expiry_seconds gauge",
            ]
        )
    lines.extend(
        [
            "# HELP k8s_secret_audit_last_scan_timestamp_seconds Unix timestamp of the last completed scan.",
            "# TYPE k8s_secret_audit_last_scan_timestamp_seconds gauge",
            f"k8s_secret_audit_last_scan_timestamp_seconds {last_scan_timestamp}",
        ]
    )
    return "\n".join(lines) + "\n"


class AuditExporter:
    def __init__(
        self,
        scan_fn: ScanFn,
        host: str = "0.0.0.0",
        port: int = 9108,
        interval: int = 30,
    ) -> None:
        self.scan_fn = scan_fn
        self.host = host
        self.port = port
        self.interval = max(1, int(interval))
        self._lock = threading.Lock()
        self._report: Optional[ScanReport] = None
        self._last_scan_timestamp = 0.0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._httpd: Optional[ThreadingHTTPServer] = None

    @property
    def report(self) -> Optional[ScanReport]:
        with self._lock:
            return self._report

    def scan_once(self) -> ScanReport:
        report = self.scan_fn()
        with self._lock:
            self._report = report
            self._last_scan_timestamp = time.time()
        return report

    def start_background(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._loop, name="secret-audit-scan", daemon=True
        )
        self._thread.start()

    def serve_forever(self) -> None:
        self.scan_once()
        self.start_background()
        handler = _make_handler(self)
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        try:
            self._httpd.serve_forever()
        finally:
            self.stop()

    def start(self) -> ThreadingHTTPServer:
        self.scan_once()
        self.start_background()
        handler = _make_handler(self)
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        thread = threading.Thread(
            target=self._httpd.serve_forever, name="secret-audit-http", daemon=True
        )
        thread.start()
        return self._httpd

    def stop(self) -> None:
        self._stop.set()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.scan_once()
            except Exception:
                continue


def serve_exporter(
    scan_fn: ScanFn,
    host: str = "0.0.0.0",
    port: int = 9108,
    interval: int = 30,
) -> None:
    exporter = AuditExporter(scan_fn, host=host, port=port, interval=interval)
    exporter.serve_forever()


def _make_handler(exporter: AuditExporter) -> type:
    class MetricsHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path
            if path == "/healthz":
                body = b"ok"
                self._send(200, body, "text/plain; charset=utf-8")
                return
            if path == "/metrics":
                with exporter._lock:
                    report = exporter._report
                    timestamp = exporter._last_scan_timestamp
                body = render_metrics(report, timestamp).encode("utf-8")
                self._send(200, body, "text/plain; version=0.0.4; charset=utf-8")
                return
            self._send(404, b"not found", "text/plain; charset=utf-8")

        def _send(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return MetricsHandler


def _escape(value: str) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace('"', '\\"')
    )


def _split_cert_key(key: str) -> Tuple[str, str]:
    if "/" in key:
        namespace, secret = key.split("/", 1)
        return namespace, secret
    return "", key
