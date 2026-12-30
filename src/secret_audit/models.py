"""Shared data models for scan findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


SEVERITY_ORDER = ("critical", "high", "medium", "low")

RULE_SUBPATH_SECRET_MOUNT = "SUBPATH_SECRET_MOUNT"
RULE_ENV_SECRET_NO_RELOAD = "ENV_SECRET_NO_RELOAD"
RULE_CERT_ENDPOINT_MISMATCH = "CERT_ENDPOINT_MISMATCH"
RULE_CERT_EXPIRING_SOON = "CERT_EXPIRING_SOON"

RULE_SEVERITY = {
    RULE_SUBPATH_SECRET_MOUNT: "high",
    RULE_ENV_SECRET_NO_RELOAD: "medium",
    RULE_CERT_ENDPOINT_MISMATCH: "critical",
    RULE_CERT_EXPIRING_SOON: "medium",
}

RULE_DESCRIPTIONS = {
    RULE_SUBPATH_SECRET_MOUNT: (
        "Secret volume is mounted with subPath or subPathExpr. "
        "kubelet never updates subPath mounts after Secret rotation."
    ),
    RULE_ENV_SECRET_NO_RELOAD: (
        "Workload consumes a Secret through environment variables and has no "
        "reloader or content-hash annotation that would restart pods after rotation."
    ),
    RULE_CERT_ENDPOINT_MISMATCH: (
        "TLS endpoint serves a certificate serial that does not match the "
        "referenced kubernetes.io/tls Secret."
    ),
    RULE_CERT_EXPIRING_SOON: (
        "TLS certificate in a kubernetes.io/tls Secret is expired or expires "
        "within the configured warning window."
    ),
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    namespace: str
    resource_kind: str
    resource_name: str
    secret_name: str
    message: str
    remediation: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TlsTarget:
    namespace: str
    service_name: str
    port: int
    secret_name: str
    expected_serial: str
    host: Optional[str] = None
    probe_port: Optional[int] = None

    @property
    def connect_host(self) -> str:
        if self.host:
            return self.host
        return f"{self.service_name}.{self.namespace}.svc"

    @property
    def connect_port(self) -> int:
        if self.probe_port is not None:
            return self.probe_port
        return self.port


@dataclass
class ScanReport:
    scanned_at: str
    namespaces: List[str]
    findings: List[Finding]
    cert_expiry_seconds: Dict[str, float]

    def to_dict(self) -> Dict[str, Any]:
        counts = {level: 0 for level in SEVERITY_ORDER}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return {
            "scanned_at": self.scanned_at,
            "namespaces": list(self.namespaces),
            "findings": [finding.to_dict() for finding in self.findings],
            "cert_expiry_seconds": dict(self.cert_expiry_seconds),
            "summary": counts,
        }


def severity_at_least(severity: str, threshold: str) -> bool:
    try:
        return SEVERITY_ORDER.index(severity) <= SEVERITY_ORDER.index(threshold)
    except ValueError:
        return False
