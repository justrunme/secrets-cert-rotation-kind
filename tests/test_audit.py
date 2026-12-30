from __future__ import annotations

import json
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from secret_audit.cli import exit_code_for, main
from secret_audit.detectors import (
    detect_cert_endpoint_mismatch,
    detect_cert_expiry,
    detect_csi_secret_mounts,
    detect_env_secret_without_reload,
    detect_subpath_secret_mounts,
    probe_tls_serial,
)
from secret_audit.exporter import AuditExporter, render_metrics
from secret_audit.formatters import format_json, format_sarif, format_table
from secret_audit.models import Finding, ScanReport, TlsTarget
from secret_audit.scanner import finding_event_body, parse_tls_target_flag


def _private_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_certificate(
    serial: int,
    not_before: datetime,
    not_after: datetime,
    common_name: str = "demo-app.demo-app.svc",
):
    key = _private_key()
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def pem_cert(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def pem_key(key) -> str:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def tls_secret(name: str, cert, namespace: str = "demo-app") -> dict:
    import base64

    return {
        "kind": "Secret",
        "type": "kubernetes.io/tls",
        "metadata": {"name": name, "namespace": namespace},
        "data": {
            "tls.crt": base64.b64encode(pem_cert(cert).encode("utf-8")).decode("ascii"),
            "tls.key": base64.b64encode(b"dummy").decode("ascii"),
        },
    }


def deployment(
    name: str,
    volumes=None,
    mounts=None,
    env=None,
    env_from=None,
    annotations=None,
    template_annotations=None,
    namespace: str = "demo-app",
) -> dict:
    container = {
        "name": name,
        "volumeMounts": mounts or [],
        "env": env or [],
        "envFrom": env_from or [],
    }
    return {
        "kind": "Deployment",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "annotations": annotations or {},
        },
        "spec": {
            "template": {
                "metadata": {"annotations": template_annotations or {}},
                "spec": {
                    "containers": [container],
                    "volumes": volumes or [],
                },
            }
        },
        "status": {},
    }


def test_subpath_secret_mount_positive_and_negative():
    bad = deployment(
        "stale-subpath-app",
        volumes=[{"name": "credentials", "secret": {"secretName": "demo-app-credentials"}}],
        mounts=[
            {
                "name": "credentials",
                "mountPath": "/secrets/api_key",
                "subPath": "api_key",
            }
        ],
    )
    good = deployment(
        "demo-app",
        volumes=[{"name": "credentials", "secret": {"secretName": "demo-app-credentials"}}],
        mounts=[{"name": "credentials", "mountPath": "/secrets"}],
    )
    expr = deployment(
        "expr-app",
        volumes=[{"name": "credentials", "secret": {"secretName": "demo-app-credentials"}}],
        mounts=[
            {
                "name": "credentials",
                "mountPath": "/secrets/api_key",
                "subPathExpr": "$(POD_NAME)",
            }
        ],
    )
    findings = detect_subpath_secret_mounts([bad, good, expr])
    names = {item.resource_name for item in findings}
    assert names == {"stale-subpath-app", "expr-app"}
    assert all(item.rule_id == "SUBPATH_SECRET_MOUNT" for item in findings)
    assert all(item.severity == "high" for item in findings)


def test_env_secret_without_reload_positive_and_negative():
    now = datetime.now(timezone.utc)
    secret = {
        "kind": "Secret",
        "metadata": {
            "name": "demo-app-credentials",
            "namespace": "demo-app",
            "creationTimestamp": (now - timedelta(hours=2)).isoformat(),
            "managedFields": [
                {"time": (now - timedelta(minutes=5)).isoformat()},
            ],
        },
    }
    stale = deployment(
        "stale-env-app",
        env_from=[{"secretRef": {"name": "demo-app-credentials"}}],
    )
    stale["status"]["podStartTime"] = (now - timedelta(hours=1)).isoformat()
    reloaded = deployment(
        "reloaded-app",
        env=[
            {
                "name": "API_KEY",
                "valueFrom": {
                    "secretKeyRef": {"name": "demo-app-credentials", "key": "api_key"}
                },
            }
        ],
        template_annotations={"reloader.stakater.com/auto": "true"},
    )
    hashed = deployment(
        "hashed-app",
        env_from=[{"secretRef": {"name": "demo-app-credentials"}}],
        template_annotations={"checksum/secret": "abc123"},
    )
    findings = detect_env_secret_without_reload([stale, reloaded, hashed], [secret])
    by_rule = {}
    for item in findings:
        by_rule.setdefault(item.rule_id, []).append(item)
    assert len(by_rule["ENV_SECRET_NO_RELOAD"]) == 1
    finding = by_rule["ENV_SECRET_NO_RELOAD"][0]
    assert finding.resource_name == "stale-env-app"
    assert finding.severity == "medium"
    assert finding.details["secret_modified_after_start"] is True
    stale_findings = by_rule["POD_STALE_AFTER_SECRET_UPDATE"]
    assert len(stale_findings) == 1
    assert stale_findings[0].resource_name == "stale-env-app"
    assert stale_findings[0].severity == "high"


def test_cert_expiry_flags_soon_and_skips_healthy():
    now = datetime.now(timezone.utc)
    _, soon = make_certificate(0xABC, now - timedelta(days=1), now + timedelta(days=3))
    _, warn = make_certificate(0xDEF, now - timedelta(days=1), now + timedelta(days=10))
    _, healthy = make_certificate(0x123, now - timedelta(days=1), now + timedelta(days=40))
    _, expired = make_certificate(0x999, now - timedelta(days=10), now - timedelta(days=1))
    findings, remaining = detect_cert_expiry(
        [
            tls_secret("soon", soon),
            tls_secret("warn", warn),
            tls_secret("healthy", healthy),
            tls_secret("expired", expired),
        ],
        warn_days=14,
        now=now,
    )
    by_name = {item.resource_name: item for item in findings}
    assert set(by_name) == {"soon", "warn", "expired"}
    assert by_name["soon"].severity == "high"
    assert by_name["warn"].severity == "medium"
    assert by_name["expired"].severity == "high"
    assert by_name["soon"].details["serial"] == "ABC"
    assert remaining["demo-app/healthy"] > 14 * 86400
    assert remaining["demo-app/expired"] < 0


class _DummyHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: object) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")


class _TLSServer(ThreadingHTTPServer):
    def __init__(self, address, handler, context: ssl.SSLContext):
        super().__init__(address, handler)
        self._context = context

    def get_request(self):
        newsock, addr = self.socket.accept()
        sslsock = self._context.wrap_socket(newsock, server_side=True)
        return sslsock, addr


def _start_tls_server(cert_path: Path, key_path: Path) -> ThreadingHTTPServer:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert_path), str(key_path))
    httpd = _TLSServer(("127.0.0.1", 0), _DummyHandler, context)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def test_cert_endpoint_mismatch_positive_and_negative(tmp_path):
    now = datetime.now(timezone.utc)
    key, cert = make_certificate(0x1111, now - timedelta(days=1), now + timedelta(days=20))
    cert_path = tmp_path / "tls.crt"
    key_path = tmp_path / "tls.key"
    cert_path.write_text(pem_cert(cert))
    key_path.write_text(pem_key(key))
    httpd = _start_tls_server(cert_path, key_path)
    try:
        port = httpd.server_address[1]
        matching = TlsTarget(
            namespace="demo-app",
            service_name="demo-app",
            port=8443,
            secret_name="demo-app-tls",
            expected_serial="1111",
            host="127.0.0.1",
            probe_port=port,
        )
        mismatch = TlsTarget(
            namespace="demo-app",
            service_name="stale-tls-app",
            port=8443,
            secret_name="demo-app-tls",
            expected_serial="2222",
            host="127.0.0.1",
            probe_port=port,
        )
        served = probe_tls_serial(matching)
        assert served == "1111"
        assert detect_cert_endpoint_mismatch([matching]) == []
        findings = detect_cert_endpoint_mismatch([mismatch])
        assert len(findings) == 1
        assert findings[0].rule_id == "CERT_ENDPOINT_MISMATCH"
        assert findings[0].severity == "critical"
        assert findings[0].details["served_serial"] == "1111"
        assert findings[0].details["expected_serial"] == "2222"

        injected = detect_cert_endpoint_mismatch(
            [mismatch],
            probe_fn=lambda target: "2222",
        )
        assert injected == []
    finally:
        httpd.shutdown()
        httpd.server_close()


def _sample_report() -> ScanReport:
    finding = Finding(
        rule_id="SUBPATH_SECRET_MOUNT",
        severity="high",
        namespace="demo-app",
        resource_kind="Deployment",
        resource_name="stale-subpath-app",
        secret_name="demo-app-credentials",
        message="subPath mount detected",
        remediation="mount the Secret as a directory",
        details={"sub_path": "api_key"},
    )
    return ScanReport(
        scanned_at="2026-12-30T00:00:00Z",
        namespaces=["demo-app"],
        findings=[finding],
        cert_expiry_seconds={"demo-app/demo-app-tls": 3600.0},
    )


def test_table_and_json_formatters():
    report = _sample_report()
    table = format_table(report)
    assert "SUBPATH_SECRET_MOUNT" in table
    assert "stale-subpath-app" in table
    assert "summary:" in table
    assert "high=1" in table
    payload = json.loads(format_json(report))
    assert payload["namespaces"] == ["demo-app"]
    assert payload["findings"][0]["rule_id"] == "SUBPATH_SECRET_MOUNT"
    assert payload["summary"]["high"] == 1
    assert payload["cert_expiry_seconds"]["demo-app/demo-app-tls"] == 3600.0


def test_sarif_v210_structure():
    payload = json.loads(format_sarif(_sample_report()))
    assert payload["version"] == "2.1.0"
    assert payload["$schema"]
    run = payload["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "k8s-secret-audit"
    rule_ids = {rule["id"] for rule in driver["rules"]}
    assert rule_ids == {
        "SUBPATH_SECRET_MOUNT",
        "PROJECTED_SECRET_SUBPATH",
        "ENV_SECRET_NO_RELOAD",
        "POD_STALE_AFTER_SECRET_UPDATE",
        "CSI_SECRET_NO_AUTOROTATION",
        "CERT_ENDPOINT_MISMATCH",
        "CERT_EXPIRING_SOON",
    }
    result = run["results"][0]
    assert result["ruleId"] == "SUBPATH_SECRET_MOUNT"
    assert result["level"] == "error"
    assert "text" in result["message"]
    assert result["logicalLocations"][0]["name"] == "stale-subpath-app"


def test_fail_on_exit_codes():
    report = _sample_report()
    assert exit_code_for(report, None) == 0
    assert exit_code_for(report, "low") == 2
    assert exit_code_for(report, "medium") == 2
    assert exit_code_for(report, "high") == 2
    assert exit_code_for(report, "critical") == 0

    empty = ScanReport(
        scanned_at="2026-12-30T00:00:00Z",
        namespaces=["demo-app"],
        findings=[],
        cert_expiry_seconds={},
    )
    assert exit_code_for(empty, "low") == 0


def test_cli_fail_on_uses_scan_results(monkeypatch, capsys):
    report = _sample_report()

    def fake_scan(args):
        return report

    monkeypatch.setattr("secret_audit.cli.run_scan", fake_scan)
    with pytest.raises(SystemExit) as high:
        main(["--namespace", "demo-app", "--skip-tls-probe", "--fail-on", "high"])
    assert high.value.code == 2
    with pytest.raises(SystemExit) as critical:
        main(["--namespace", "demo-app", "--skip-tls-probe", "--fail-on", "critical"])
    assert critical.value.code == 0
    captured = capsys.readouterr()
    assert "SUBPATH_SECRET_MOUNT" in captured.out


def test_prometheus_metrics_exposition():
    report = _sample_report()
    text = render_metrics(report, last_scan_timestamp=1700000000.0)
    assert "# TYPE k8s_secret_audit_findings_total gauge" in text
    assert (
        'k8s_secret_audit_findings_total{rule="SUBPATH_SECRET_MOUNT",severity="high",namespace="demo-app"} 1'
        in text
    )
    assert (
        'k8s_secret_audit_cert_expiry_seconds{namespace="demo-app",secret="demo-app-tls"} 3600.0'
        in text
    )
    assert "k8s_secret_audit_last_scan_timestamp_seconds 1700000000.0" in text

    exporter = AuditExporter(lambda: report, host="127.0.0.1", port=0, interval=60)
    httpd = exporter.start()
    try:
        port = httpd.server_address[1]
        health = _http_get(port, "/healthz")
        assert health == "ok"
        metrics = _http_get(port, "/metrics")
        assert "k8s_secret_audit_findings_total" in metrics
        assert "k8s_secret_audit_last_scan_timestamp_seconds" in metrics
    finally:
        exporter.stop()


def test_parse_tls_target_flag():
    parsed = parse_tls_target_flag(
        "demo-app/stale-tls-app:8443=demo-app-tls@127.0.0.1:18444"
    )
    assert parsed["namespace"] == "demo-app"
    assert parsed["service_name"] == "stale-tls-app"
    assert parsed["port"] == 8443
    assert parsed["secret_name"] == "demo-app-tls"
    assert parsed["host"] == "127.0.0.1"
    assert parsed["probe_port"] == 18444


def test_projected_subpath_secret_mount():
    projected_bad = deployment(
        "stale-projected-app",
        volumes=[
            {
                "name": "projected-creds",
                "projected": {
                    "sources": [{"secret": {"name": "demo-app-credentials"}}],
                },
            }
        ],
        mounts=[
            {
                "name": "projected-creds",
                "mountPath": "/secrets/api_key",
                "subPath": "api_key",
            }
        ],
    )
    projected_good = deployment(
        "projected-dir-app",
        volumes=[
            {
                "name": "projected-creds",
                "projected": {
                    "sources": [{"secret": {"name": "demo-app-credentials"}}],
                },
            }
        ],
        mounts=[{"name": "projected-creds", "mountPath": "/secrets"}],
    )
    findings = detect_subpath_secret_mounts([projected_bad, projected_good])
    assert len(findings) == 1
    assert findings[0].rule_id == "PROJECTED_SECRET_SUBPATH"
    assert findings[0].resource_name == "stale-projected-app"
    assert findings[0].severity == "high"


def test_csi_secret_mount_autorotation():
    bare = deployment(
        "csi-app",
        volumes=[
            {
                "name": "csi-secrets",
                "csi": {
                    "driver": "secrets-store.csi.k8s.io",
                    "readOnly": True,
                    "volumeAttributes": {"secretProviderClass": "vault-sync"},
                },
            }
        ],
        mounts=[{"name": "csi-secrets", "mountPath": "/mnt/secrets"}],
    )
    confirmed = deployment(
        "csi-rotated",
        volumes=[
            {
                "name": "csi-secrets",
                "csi": {
                    "driver": "secrets-store.csi.k8s.io",
                    "volumeAttributes": {"secretProviderClass": "vault-sync"},
                },
            }
        ],
        mounts=[{"name": "csi-secrets", "mountPath": "/mnt/secrets"}],
        template_annotations={"secrets-store.csi.k8s.io/autorotation": "true"},
    )
    reloaded = deployment(
        "csi-reloaded",
        volumes=[
            {
                "name": "csi-secrets",
                "csi": {"driver": "secrets-store.csi.k8s.io"},
            }
        ],
        mounts=[{"name": "csi-secrets", "mountPath": "/mnt/secrets"}],
        template_annotations={"reloader.stakater.com/auto": "true"},
    )
    findings = detect_csi_secret_mounts([bare, confirmed, reloaded])
    assert len(findings) == 1
    assert findings[0].rule_id == "CSI_SECRET_NO_AUTOROTATION"
    assert findings[0].resource_name == "csi-app"
    assert findings[0].severity == "medium"


def test_pod_stale_after_secret_update_from_annotation():
    now = datetime.now(timezone.utc)
    secret = {
        "kind": "Secret",
        "metadata": {
            "name": "demo-app-credentials",
            "namespace": "demo-app",
            "annotations": {
                "secret-audit/updated-at": (now - timedelta(minutes=1)).isoformat()
            },
            "creationTimestamp": (now - timedelta(hours=3)).isoformat(),
            "resourceVersion": "42",
        },
    }
    stale = deployment(
        "stale-subpath-app",
        volumes=[{"name": "credentials", "secret": {"secretName": "demo-app-credentials"}}],
        mounts=[
            {
                "name": "credentials",
                "mountPath": "/secrets/api_key",
                "subPath": "api_key",
            }
        ],
    )
    stale["status"]["podStartTime"] = (now - timedelta(hours=1)).isoformat()
    current = deployment(
        "fresh-subpath-app",
        volumes=[{"name": "credentials", "secret": {"secretName": "demo-app-credentials"}}],
        mounts=[
            {
                "name": "credentials",
                "mountPath": "/secrets/api_key",
                "subPath": "api_key",
            }
        ],
    )
    current["status"]["podStartTime"] = now.isoformat()
    findings = detect_env_secret_without_reload([stale, current], [secret])
    stale_findings = [
        item for item in findings if item.rule_id == "POD_STALE_AFTER_SECRET_UPDATE"
    ]
    assert len(stale_findings) == 1
    assert stale_findings[0].resource_name == "stale-subpath-app"
    assert stale_findings[0].details["secret_resource_version"] == "42"


def test_wave_and_helm_reloader_annotations():
    secret = {
        "kind": "Secret",
        "metadata": {
            "name": "demo-app-credentials",
            "namespace": "demo-app",
            "creationTimestamp": "2026-01-01T00:00:00Z",
        },
    }
    wave = deployment(
        "wave-app",
        env_from=[{"secretRef": {"name": "demo-app-credentials"}}],
        template_annotations={"wave.pusher.com/update-on-config-change": "true"},
    )
    helm_secret = deployment(
        "helm-secret-app",
        env_from=[{"secretRef": {"name": "demo-app-credentials"}}],
        template_annotations={"checksum/secret": "abc"},
    )
    helm_config = deployment(
        "helm-config-app",
        env=[
            {
                "name": "API_KEY",
                "valueFrom": {
                    "secretKeyRef": {"name": "demo-app-credentials", "key": "api_key"}
                },
            }
        ],
        template_annotations={"checksum/config": "def"},
    )
    findings = detect_env_secret_without_reload(
        [wave, helm_secret, helm_config], [secret]
    )
    assert [item for item in findings if item.rule_id == "ENV_SECRET_NO_RELOAD"] == []


def test_event_emission_body_for_high_finding():
    finding = Finding(
        rule_id="SUBPATH_SECRET_MOUNT",
        severity="high",
        namespace="demo-app",
        resource_kind="Deployment",
        resource_name="stale-subpath-app",
        secret_name="demo-app-credentials",
        message="subPath mount detected",
        remediation="mount as a directory",
    )
    body = finding_event_body(finding)
    assert body["type"] == "Warning"
    assert body["reason"] == "SUBPATH_SECRET_MOUNT"
    assert body["involvedObject"]["kind"] == "Deployment"
    assert body["involvedObject"]["apiVersion"] == "apps/v1"
    assert body["involvedObject"]["name"] == "stale-subpath-app"
    assert body["source"]["component"] == "k8s-secret-audit"


def _http_get(port: int, path: str) -> str:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        request = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
        sock.sendall(request.encode("ascii"))
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    raw = b"".join(chunks).decode("utf-8")
    return raw.split("\r\n\r\n", 1)[1]
