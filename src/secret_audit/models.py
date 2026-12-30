"""Shared data models for scan findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Literal, Mapping, Optional, Union


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


SeverityName = Literal["critical", "high", "medium", "low"]
SeverityValue = Union[Severity, SeverityName, str]

SEVERITY_ORDER: tuple[str, ...] = (
    Severity.CRITICAL.value,
    Severity.HIGH.value,
    Severity.MEDIUM.value,
    Severity.LOW.value,
)

RULE_SUBPATH_SECRET_MOUNT = "SUBPATH_SECRET_MOUNT"
RULE_PROJECTED_SECRET_SUBPATH = "PROJECTED_SECRET_SUBPATH"
RULE_ENV_SECRET_NO_RELOAD = "ENV_SECRET_NO_RELOAD"
RULE_POD_STALE_AFTER_SECRET_UPDATE = "POD_STALE_AFTER_SECRET_UPDATE"
RULE_CSI_SECRET_NO_AUTOROTATION = "CSI_SECRET_NO_AUTOROTATION"
RULE_CERT_ENDPOINT_MISMATCH = "CERT_ENDPOINT_MISMATCH"
RULE_CERT_EXPIRING_SOON = "CERT_EXPIRING_SOON"

RULE_SEVERITY: Dict[str, str] = {
    RULE_SUBPATH_SECRET_MOUNT: Severity.HIGH.value,
    RULE_PROJECTED_SECRET_SUBPATH: Severity.HIGH.value,
    RULE_ENV_SECRET_NO_RELOAD: Severity.MEDIUM.value,
    RULE_POD_STALE_AFTER_SECRET_UPDATE: Severity.HIGH.value,
    RULE_CSI_SECRET_NO_AUTOROTATION: Severity.MEDIUM.value,
    RULE_CERT_ENDPOINT_MISMATCH: Severity.CRITICAL.value,
    RULE_CERT_EXPIRING_SOON: Severity.MEDIUM.value,
}

RULE_DESCRIPTIONS: Dict[str, str] = {
    RULE_SUBPATH_SECRET_MOUNT: (
        "Secret volume is mounted with subPath or subPathExpr. "
        "kubelet never updates subPath mounts after Secret rotation."
    ),
    RULE_PROJECTED_SECRET_SUBPATH: (
        "Projected volume that includes a Secret source is mounted with "
        "subPath or subPathExpr, so the projected files never refresh."
    ),
    RULE_ENV_SECRET_NO_RELOAD: (
        "Workload consumes a Secret through environment variables and has no "
        "reloader or content-hash annotation that would restart pods after rotation."
    ),
    RULE_POD_STALE_AFTER_SECRET_UPDATE: (
        "Pod that consumes a Secret through env, envFrom, or subPath started "
        "before the Secret was last updated, so the process still holds the old value."
    ),
    RULE_CSI_SECRET_NO_AUTOROTATION: (
        "Secrets Store CSI Driver volume is mounted without an autorotation "
        "annotation or a reloader annotation that would refresh the workload."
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


def severity_value(severity: SeverityValue) -> str:
    if isinstance(severity, Severity):
        return severity.value
    return str(severity)


@dataclass
class Finding:
    rule_id: str
    severity: SeverityValue
    namespace: str
    resource_kind: str
    resource_name: str
    secret_name: str
    message: str
    remediation: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        payload = asdict(self)
        payload["severity"] = severity_value(self.severity)
        return payload


@dataclass
class TLSTarget:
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
        return f"{self.service_name}.{self.namespace}.svc.cluster.local"

    @property
    def connect_port(self) -> int:
        if self.probe_port is not None:
            return self.probe_port
        return self.port


# Backward-compatible alias used by existing tests and callers.
TlsTarget = TLSTarget


@dataclass
class ScanReport:
    scanned_at: str
    namespaces: List[str]
    findings: List[Finding]
    cert_expiry_seconds: Dict[str, float]

    def to_dict(self) -> Dict[str, Any]:
        counts = {level: 0 for level in SEVERITY_ORDER}
        for finding in self.findings:
            key = severity_value(finding.severity)
            counts[key] = counts.get(key, 0) + 1
        return {
            "scanned_at": self.scanned_at,
            "namespaces": list(self.namespaces),
            "findings": [finding.to_dict() for finding in self.findings],
            "cert_expiry_seconds": dict(self.cert_expiry_seconds),
            "summary": counts,
        }


def severity_at_least(severity: SeverityValue, threshold: SeverityValue) -> bool:
    try:
        return SEVERITY_ORDER.index(severity_value(severity)) <= SEVERITY_ORDER.index(
            severity_value(threshold)
        )
    except ValueError:
        return False


def is_high_or_critical(severity: SeverityValue) -> bool:
    return severity_value(severity) in {Severity.CRITICAL.value, Severity.HIGH.value}


def finding_resource_api(kind: str) -> Mapping[str, str]:
    mapping = {
        "Pod": {"api_version": "v1", "kind": "Pod"},
        "Service": {"api_version": "v1", "kind": "Service"},
        "Secret": {"api_version": "v1", "kind": "Secret"},
        "Deployment": {"api_version": "apps/v1", "kind": "Deployment"},
        "Certificate": {"api_version": "cert-manager.io/v1", "kind": "Certificate"},
    }
    return mapping.get(kind, {"api_version": "v1", "kind": kind})
