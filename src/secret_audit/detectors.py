"""Pure detector functions for stale Secrets and certificates."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from cryptography import x509

from secret_audit.models import (
    RULE_CERT_ENDPOINT_MISMATCH,
    RULE_CERT_EXPIRING_SOON,
    RULE_CSI_SECRET_NO_AUTOROTATION,
    RULE_ENV_SECRET_NO_RELOAD,
    RULE_POD_STALE_AFTER_SECRET_UPDATE,
    RULE_PROJECTED_SECRET_SUBPATH,
    RULE_SUBPATH_SECRET_MOUNT,
    Finding,
    Severity,
    TLSTarget,
)
from secret_audit.objects import (
    CSI_SECRETS_STORE_DRIVER,
    SecretView,
    VolumeView,
    WorkloadView,
    decode_secret_value,
    extract_secret,
    extract_workload,
    first_pem_certificate,
    index_secrets,
    merged_annotations,
    serial_hex,
)

ProbeFn = Callable[[TLSTarget], str]
CertExpirySeconds = Dict[str, float]

RELOADER_AUTO = "reloader.stakater.com/auto"
RELOADER_SECRET = "secret.reloader.stakater.com/reload"
RELOADER_CONFIGMAP = "configmap.reloader.stakater.com/reload"
WAVE_RELOAD = "wave.pusher.com/update-on-config-change"
HELM_CHECKSUM_SECRET = "checksum/secret"
HELM_CHECKSUM_CONFIG = "checksum/config"
CSI_AUTOROTATION = "secrets-store.csi.k8s.io/autorotation"


def detect_subpath_secret_mounts(workloads: Sequence[Any]) -> List[Finding]:
    findings: List[Finding] = []
    for raw in workloads:
        workload = extract_workload(raw)
        if workload.pod_spec is None:
            continue
        volumes = {volume.name: volume for volume in workload.pod_spec.volumes}
        for container in workload.pod_spec.containers:
            for mount in container.volume_mounts:
                if not mount.sub_path and not mount.sub_path_expr:
                    continue
                volume = volumes.get(mount.name)
                if volume is None:
                    continue
                if volume.secret_name:
                    findings.append(
                        _subpath_finding(
                            workload,
                            rule_id=RULE_SUBPATH_SECRET_MOUNT,
                            secret_name=volume.secret_name,
                            container_name=container.name,
                            volume=volume,
                            mount_path=mount.mount_path,
                            sub_path=mount.sub_path,
                            sub_path_expr=mount.sub_path_expr,
                            projected=False,
                        )
                    )
                elif volume.projected_secret_names:
                    findings.append(
                        _subpath_finding(
                            workload,
                            rule_id=RULE_PROJECTED_SECRET_SUBPATH,
                            secret_name=volume.projected_secret_names[0],
                            container_name=container.name,
                            volume=volume,
                            mount_path=mount.mount_path,
                            sub_path=mount.sub_path,
                            sub_path_expr=mount.sub_path_expr,
                            projected=True,
                        )
                    )
    return findings


def detect_env_secret_without_reload(
    workloads: Sequence[Any],
    secrets: Sequence[Any],
) -> List[Finding]:
    secret_index = index_secrets(secrets)
    findings: List[Finding] = []
    for raw in workloads:
        workload = extract_workload(raw)
        if workload.pod_spec is None:
            continue
        env_secrets = _env_secret_names(workload)
        subpath_secrets = _subpath_secret_names(workload)
        annotations = merged_annotations(
            workload.meta.annotations,
            workload.pod_template_annotations,
        )
        has_reload = has_reload_annotation(annotations)
        if not has_reload:
            for secret_name in env_secrets:
                secret = secret_index.get((workload.meta.namespace, secret_name))
                findings.append(
                    _env_reload_finding(workload, secret_name, secret)
                )
        consumed = _unique(list(env_secrets) + list(subpath_secrets))
        for secret_name in consumed:
            secret = secret_index.get((workload.meta.namespace, secret_name))
            stale = _stale_finding(workload, secret_name, secret)
            if stale is not None:
                findings.append(stale)
    return findings


def detect_csi_secret_mounts(workloads: Sequence[Any]) -> List[Finding]:
    findings: List[Finding] = []
    for raw in workloads:
        workload = extract_workload(raw)
        if workload.pod_spec is None:
            continue
        annotations = merged_annotations(
            workload.meta.annotations,
            workload.pod_template_annotations,
        )
        if _csi_rotation_confirmed(annotations):
            continue
        mounted = {
            mount.name
            for container in workload.pod_spec.containers
            for mount in container.volume_mounts
        }
        for volume in workload.pod_spec.volumes:
            if volume.csi_driver != CSI_SECRETS_STORE_DRIVER:
                continue
            if volume.name not in mounted:
                continue
            provider = volume.csi_attributes.get("secretProviderClass", "")
            findings.append(
                Finding(
                    rule_id=RULE_CSI_SECRET_NO_AUTOROTATION,
                    severity=Severity.MEDIUM,
                    namespace=workload.meta.namespace,
                    resource_kind=workload.kind,
                    resource_name=workload.meta.name,
                    secret_name=provider or volume.name,
                    message=(
                        f"{workload.kind} {workload.meta.namespace}/{workload.meta.name} "
                        f"mounts Secrets Store CSI volume {volume.name} without "
                        "autorotation confirmation."
                    ),
                    remediation=(
                        "Enable Secrets Store CSI Driver rotation and set "
                        "secrets-store.csi.k8s.io/autorotation=true on the workload, "
                        "or add a reloader annotation so pods restart after rotation."
                    ),
                    details={
                        "volume": volume.name,
                        "driver": volume.csi_driver,
                        "secret_provider_class": provider,
                    },
                )
            )
    return findings


def detect_cert_expiry(
    secrets: Sequence[Any],
    warn_days: int = 14,
    now: Optional[datetime] = None,
) -> Tuple[List[Finding], CertExpirySeconds]:
    findings: List[Finding] = []
    remaining: CertExpirySeconds = {}
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    warn_delta = timedelta(days=warn_days)
    high_delta = timedelta(days=7)

    for raw in secrets:
        secret = extract_secret(raw)
        if not secret.is_tls:
            continue
        parsed = parse_tls_secret_view(secret)
        if parsed is None:
            continue
        serial, not_after = parsed
        remaining_seconds = (not_after - current).total_seconds()
        remaining[f"{secret.meta.namespace}/{secret.meta.name}"] = remaining_seconds
        remaining_delta = not_after - current
        if remaining_delta > warn_delta:
            continue
        severity = Severity.HIGH if remaining_delta <= high_delta else Severity.MEDIUM
        if remaining_seconds < 0:
            message = (
                f"TLS Secret {secret.meta.namespace}/{secret.meta.name} serial {serial} "
                f"expired at {not_after.isoformat()}."
            )
        else:
            days_left = remaining_seconds / 86400.0
            message = (
                f"TLS Secret {secret.meta.namespace}/{secret.meta.name} serial {serial} "
                f"expires at {not_after.isoformat()} ({days_left:.1f} days remaining)."
            )
        findings.append(
            Finding(
                rule_id=RULE_CERT_EXPIRING_SOON,
                severity=severity,
                namespace=secret.meta.namespace,
                resource_kind="Secret",
                resource_name=secret.meta.name,
                secret_name=secret.meta.name,
                message=message,
                remediation=(
                    "Renew the certificate with cert-manager or the issuing CA, "
                    "then confirm every consumer serves the new serial."
                ),
                details={
                    "serial": serial,
                    "not_valid_after_utc": not_after.isoformat().replace("+00:00", "Z"),
                    "remaining_seconds": remaining_seconds,
                    "warn_days": warn_days,
                },
            )
        )
    return findings, remaining


def detect_cert_endpoint_mismatch(
    tls_targets: Sequence[Union[TLSTarget, Mapping[str, Any], Sequence[Any]]],
    probe_fn: Optional[ProbeFn] = None,
) -> List[Finding]:
    probe = probe_fn or probe_tls_serial
    findings: List[Finding] = []
    for raw_target in tls_targets:
        target = coerce_tls_target(raw_target)
        expected = (target.expected_serial or "").upper().replace(":", "")
        try:
            served = probe(target)
        except Exception as exc:  # noqa: BLE001 - probe failures become findings
            findings.append(
                Finding(
                    rule_id=RULE_CERT_ENDPOINT_MISMATCH,
                    severity=Severity.CRITICAL,
                    namespace=target.namespace,
                    resource_kind="Service",
                    resource_name=target.service_name,
                    secret_name=target.secret_name,
                    message=(
                        f"TLS probe for {target.namespace}/{target.service_name}:"
                        f"{target.port} failed: {exc}"
                    ),
                    remediation=(
                        "Confirm the Service is reachable from the scanner, the "
                        "process is serving TLS, and --tls-target points at a live "
                        "host and port when running outside the cluster."
                    ),
                    details={
                        "expected_serial": expected,
                        "served_serial": None,
                        "host": target.connect_host,
                        "port": target.connect_port,
                        "error": str(exc),
                    },
                )
            )
            continue
        served_serial = (served or "").upper().replace(":", "")
        if served_serial == expected:
            continue
        findings.append(
            Finding(
                rule_id=RULE_CERT_ENDPOINT_MISMATCH,
                severity=Severity.CRITICAL,
                namespace=target.namespace,
                resource_kind="Service",
                resource_name=target.service_name,
                secret_name=target.secret_name,
                message=(
                    f"Service {target.namespace}/{target.service_name}:{target.port} "
                    f"serves certificate serial {served_serial}, Secret "
                    f"{target.secret_name} has serial {expected}."
                ),
                remediation=(
                    "Reload the TLS context after the Secret changes, or restart "
                    "the workload. Avoid loading certificates only at process start."
                ),
                details={
                    "expected_serial": expected,
                    "served_serial": served_serial,
                    "host": target.connect_host,
                    "port": target.connect_port,
                    "service_port": target.port,
                },
            )
        )
    return findings


def probe_tls_serial(target: TLSTarget, timeout: float = 5.0) -> str:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    host = target.connect_host
    port = target.connect_port
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as wrapped:
            der = wrapped.getpeercert(binary_form=True)
    if not der:
        raise RuntimeError(f"no peer certificate from {host}:{port}")
    cert = x509.load_der_x509_certificate(der)
    return serial_hex(cert.serial_number)


def parse_certificate_serial_and_expiry(pem_or_der: bytes) -> Tuple[str, datetime]:
    cert = _load_certificate(pem_or_der)
    not_after = _cert_not_after(cert)
    return serial_hex(cert.serial_number), not_after


def parse_tls_secret_view(secret: SecretView) -> Optional[Tuple[str, datetime]]:
    raw = decode_secret_value(secret.data.get("tls.crt"))
    if not raw:
        return None
    try:
        pem = first_pem_certificate(raw) if b"-----BEGIN" in raw else raw
        return parse_certificate_serial_and_expiry(pem)
    except (ValueError, TypeError):
        return None


def coerce_tls_target(
    raw: Union[TLSTarget, Mapping[str, Any], Sequence[Any]],
) -> TLSTarget:
    if isinstance(raw, TLSTarget):
        return raw
    if isinstance(raw, Mapping):
        return TLSTarget(
            namespace=str(raw["namespace"]),
            service_name=str(raw.get("service_name") or raw.get("service")),
            port=int(raw["port"]),
            secret_name=str(raw["secret_name"]),
            expected_serial=str(raw.get("expected_serial") or ""),
            host=raw.get("host"),
            probe_port=int(raw["probe_port"]) if raw.get("probe_port") is not None else None,
        )
    values = list(raw)
    host = values[5] if len(values) > 5 else None
    probe_port = int(values[6]) if len(values) > 6 and values[6] is not None else None
    return TLSTarget(
        namespace=str(values[0]),
        service_name=str(values[1]),
        port=int(values[2]),
        secret_name=str(values[3]),
        expected_serial=str(values[4]),
        host=host,
        probe_port=probe_port,
    )


def has_reload_annotation(annotations: Mapping[str, str]) -> bool:
    if not annotations:
        return False
    auto = annotations.get(RELOADER_AUTO)
    if auto is not None and str(auto).strip().lower() in {"true", "yes", "1"}:
        return True
    if annotations.get(RELOADER_SECRET):
        return True
    if annotations.get(RELOADER_CONFIGMAP):
        return True
    wave = annotations.get(WAVE_RELOAD)
    if wave is not None and str(wave).strip().lower() in {"true", "yes", "1"}:
        return True
    if annotations.get(HELM_CHECKSUM_SECRET) or annotations.get(HELM_CHECKSUM_CONFIG):
        return True
    for key in annotations:
        lowered = key.lower()
        if "checksum" in lowered:
            return True
        if "hash" in lowered and ("secret" in lowered or "configmap" in lowered):
            return True
        if lowered.endswith("/secret-hash") or lowered.endswith("/configmap-hash"):
            return True
    return False


def _csi_rotation_confirmed(annotations: Mapping[str, str]) -> bool:
    auto = annotations.get(CSI_AUTOROTATION)
    if auto is not None and str(auto).strip().lower() in {"true", "yes", "1"}:
        return True
    return has_reload_annotation(annotations)


def _subpath_finding(
    workload: WorkloadView,
    rule_id: str,
    secret_name: str,
    container_name: str,
    volume: VolumeView,
    mount_path: str,
    sub_path: Optional[str],
    sub_path_expr: Optional[str],
    projected: bool,
) -> Finding:
    kind_label = "projected Secret volume" if projected else "Secret"
    return Finding(
        rule_id=rule_id,
        severity=Severity.HIGH,
        namespace=workload.meta.namespace,
        resource_kind=workload.kind,
        resource_name=workload.meta.name,
        secret_name=secret_name,
        message=(
            f"{workload.kind} {workload.meta.namespace}/{workload.meta.name} mounts "
            f"{kind_label} {secret_name} at {mount_path} with subPath. kubelet does "
            "not refresh subPath mounts after Secret rotation."
        ),
        remediation=(
            "Mount the Secret as a directory volume and read keys as files, or "
            "restart the workload after rotation. Avoid subPath and subPathExpr "
            "for Secret volumes."
        ),
        details={
            "container": container_name,
            "volume": volume.name,
            "mount_path": mount_path,
            "sub_path": sub_path,
            "sub_path_expr": sub_path_expr,
            "projected": projected,
            "projected_secret_names": list(volume.projected_secret_names),
        },
    )


def _env_reload_finding(
    workload: WorkloadView,
    secret_name: str,
    secret: Optional[SecretView],
) -> Finding:
    start_time = workload.start_time
    secret_modified = secret.updated_at if secret is not None else None
    modified_after_start = None
    if start_time is not None and secret_modified is not None:
        modified_after_start = secret_modified > start_time
    stale_note = ""
    if modified_after_start is True:
        stale_note = (
            " The Secret was modified after the workload started, so the "
            "process environment is likely stale."
        )
    elif modified_after_start is False:
        stale_note = (
            " Timestamps do not show a Secret update after start. A later "
            "rotation will still leave environment variables unchanged."
        )
    return Finding(
        rule_id=RULE_ENV_SECRET_NO_RELOAD,
        severity=Severity.MEDIUM,
        namespace=workload.meta.namespace,
        resource_kind=workload.kind,
        resource_name=workload.meta.name,
        secret_name=secret_name,
        message=(
            f"{workload.kind} {workload.meta.namespace}/{workload.meta.name} reads "
            f"Secret {secret_name} through environment variables and has no "
            f"reloader annotation.{stale_note}"
        ),
        remediation=(
            "Add reloader.stakater.com/auto=true, "
            "secret.reloader.stakater.com/reload, "
            "wave.pusher.com/update-on-config-change=true, or stamp a Helm "
            "checksum annotation such as checksum/secret on the pod template. "
            "Prefer mounted files when the process can reread them."
        ),
        details={
            "secret_modified_after_start": modified_after_start,
            "pod_start_time": start_time.isoformat() if start_time else None,
            "secret_modified_time": (
                secret_modified.isoformat() if secret_modified else None
            ),
        },
    )


def _stale_finding(
    workload: WorkloadView,
    secret_name: str,
    secret: Optional[SecretView],
) -> Optional[Finding]:
    if secret is None or workload.start_time is None or secret.updated_at is None:
        return None
    if not (workload.start_time < secret.updated_at):
        return None
    return Finding(
        rule_id=RULE_POD_STALE_AFTER_SECRET_UPDATE,
        severity=Severity.HIGH,
        namespace=workload.meta.namespace,
        resource_kind=workload.kind,
        resource_name=workload.meta.name,
        secret_name=secret_name,
        message=(
            f"{workload.kind} {workload.meta.namespace}/{workload.meta.name} started "
            f"at {workload.start_time.isoformat()} before Secret {secret_name} was "
            f"updated at {secret.updated_at.isoformat()}."
        ),
        remediation=(
            "Restart the workload after Secret rotation, or use a reloader so "
            "pods start after the new Secret is written. Avoid env, envFrom, "
            "and subPath mounts for values that rotate."
        ),
        details={
            "pod_start_time": workload.start_time.isoformat(),
            "secret_updated_at": secret.updated_at.isoformat(),
            "secret_resource_version": secret.meta.resource_version,
        },
    )


def _env_secret_names(workload: WorkloadView) -> List[str]:
    if workload.pod_spec is None:
        return []
    names: List[str] = []
    seen = set()
    for container in workload.pod_spec.containers:
        for secret_name in container.env_secret_names:
            if secret_name not in seen:
                seen.add(secret_name)
                names.append(secret_name)
    return names


def _subpath_secret_names(workload: WorkloadView) -> List[str]:
    if workload.pod_spec is None:
        return []
    volumes = {volume.name: volume for volume in workload.pod_spec.volumes}
    names: List[str] = []
    seen = set()
    for container in workload.pod_spec.containers:
        for mount in container.volume_mounts:
            if not mount.sub_path and not mount.sub_path_expr:
                continue
            volume = volumes.get(mount.name)
            if volume is None:
                continue
            candidates = []
            if volume.secret_name:
                candidates.append(volume.secret_name)
            candidates.extend(volume.projected_secret_names)
            for secret_name in candidates:
                if secret_name not in seen:
                    seen.add(secret_name)
                    names.append(secret_name)
    return names


def _unique(values: Sequence[str]) -> List[str]:
    seen = set()
    ordered: List[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        ordered.append(value)
    return ordered


def _load_certificate(pem_or_der: bytes) -> x509.Certificate:
    if b"-----BEGIN" in pem_or_der:
        pem = first_pem_certificate(pem_or_der)
        return x509.load_pem_x509_certificate(pem)
    return x509.load_der_x509_certificate(pem_or_der)


def _cert_not_after(cert: x509.Certificate) -> datetime:
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = cert.not_valid_after
    if not_after.tzinfo is None:
        return not_after.replace(tzinfo=timezone.utc)
    return not_after.astimezone(timezone.utc)
