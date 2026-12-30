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
    RULE_ENV_SECRET_NO_RELOAD,
    RULE_SUBPATH_SECRET_MOUNT,
    Finding,
    TlsTarget,
)
from secret_audit.objects import (
    as_list,
    decode_secret_value,
    first_pem_certificate,
    is_tls_secret,
    iter_containers,
    lookup,
    merged_annotations,
    metadata_annotations,
    metadata_name,
    metadata_namespace,
    parse_time,
    pod_spec_from_workload,
    pod_template_annotations,
    resource_kind,
    secret_data_map,
    serial_hex,
)


ProbeFn = Callable[[TlsTarget], str]
CertExpirySeconds = Dict[str, float]


def detect_subpath_secret_mounts(workloads: Sequence[Any]) -> List[Finding]:
    findings: List[Finding] = []
    for workload in workloads:
        pod_spec = pod_spec_from_workload(workload)
        if pod_spec is None:
            continue
        secret_volumes = _secret_volumes(pod_spec)
        if not secret_volumes:
            continue
        namespace = metadata_namespace(workload)
        kind = resource_kind(workload)
        name = metadata_name(workload)
        for container in iter_containers(pod_spec):
            container_name = str(lookup(container, "name") or "")
            for mount in as_list(lookup(container, "volumeMounts")):
                volume_name = lookup(mount, "name")
                if volume_name not in secret_volumes:
                    continue
                sub_path = lookup(mount, "subPath")
                sub_path_expr = lookup(mount, "subPathExpr")
                if not sub_path and not sub_path_expr:
                    continue
                secret_name = secret_volumes[volume_name]
                mount_path = lookup(mount, "mountPath") or ""
                findings.append(
                    Finding(
                        rule_id=RULE_SUBPATH_SECRET_MOUNT,
                        severity="high",
                        namespace=namespace,
                        resource_kind=kind,
                        resource_name=name,
                        secret_name=secret_name,
                        message=(
                            f"{kind} {namespace}/{name} mounts Secret {secret_name} "
                            f"at {mount_path} with subPath. kubelet does not refresh "
                            "subPath mounts after Secret rotation."
                        ),
                        remediation=(
                            "Mount the Secret as a directory volume and read keys as "
                            "files, or restart the workload after rotation. Avoid "
                            "subPath and subPathExpr for Secret volumes."
                        ),
                        details={
                            "container": container_name,
                            "volume": volume_name,
                            "mount_path": mount_path,
                            "sub_path": sub_path,
                            "sub_path_expr": sub_path_expr,
                        },
                    )
                )
    return findings


def detect_env_secret_without_reload(
    workloads: Sequence[Any],
    secrets: Sequence[Any],
) -> List[Finding]:
    secret_index = _index_secrets(secrets)
    findings: List[Finding] = []
    for workload in workloads:
        pod_spec = pod_spec_from_workload(workload)
        if pod_spec is None:
            continue
        consumed = _env_secret_names(pod_spec)
        if not consumed:
            continue
        annotations = merged_annotations(
            metadata_annotations(workload),
            pod_template_annotations(workload),
        )
        if _has_reload_annotation(annotations):
            continue
        namespace = metadata_namespace(workload)
        kind = resource_kind(workload)
        name = metadata_name(workload)
        start_time = _workload_start_time(workload)
        for secret_name in consumed:
            secret = secret_index.get((namespace, secret_name))
            modified_after_start = None
            secret_modified = _secret_modified_at(secret) if secret is not None else None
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
            findings.append(
                Finding(
                    rule_id=RULE_ENV_SECRET_NO_RELOAD,
                    severity="medium",
                    namespace=namespace,
                    resource_kind=kind,
                    resource_name=name,
                    secret_name=secret_name,
                    message=(
                        f"{kind} {namespace}/{name} reads Secret {secret_name} "
                        "through environment variables and has no reloader "
                        f"annotation.{stale_note}"
                    ),
                    remediation=(
                        "Add reloader.stakater.com/auto=true or "
                        "secret.reloader.stakater.com/reload, or stamp a Secret "
                        "content hash annotation on the pod template so a rotation "
                        "rolls the workload. Prefer mounted files when the process "
                        "can reread them."
                    ),
                    details={
                        "secret_modified_after_start": modified_after_start,
                        "pod_start_time": start_time.isoformat() if start_time else None,
                        "secret_modified_time": (
                            secret_modified.isoformat() if secret_modified else None
                        ),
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

    for secret in secrets:
        if not is_tls_secret(secret):
            continue
        namespace = metadata_namespace(secret)
        name = metadata_name(secret)
        parsed = _parse_tls_secret(secret)
        if parsed is None:
            continue
        serial, not_after = parsed
        remaining_seconds = (not_after - current).total_seconds()
        remaining[f"{namespace}/{name}"] = remaining_seconds
        remaining_delta = not_after - current
        if remaining_delta > warn_delta:
            continue
        if remaining_delta <= high_delta:
            severity = "high"
        else:
            severity = "medium"
        if remaining_seconds < 0:
            message = (
                f"TLS Secret {namespace}/{name} serial {serial} expired at "
                f"{not_after.isoformat()}."
            )
        else:
            days_left = remaining_seconds / 86400.0
            message = (
                f"TLS Secret {namespace}/{name} serial {serial} expires at "
                f"{not_after.isoformat()} ({days_left:.1f} days remaining)."
            )
        findings.append(
            Finding(
                rule_id=RULE_CERT_EXPIRING_SOON,
                severity=severity,
                namespace=namespace,
                resource_kind="Secret",
                resource_name=name,
                secret_name=name,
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
    tls_targets: Sequence[Union[TlsTarget, Mapping[str, Any], Sequence[Any]]],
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
                    severity="critical",
                    namespace=target.namespace,
                    resource_kind="Service",
                    resource_name=target.service_name,
                    secret_name=target.secret_name,
                    message=(
                        f"TLS probe for {target.namespace}/{target.service_name}:"
                        f"{target.port} failed: {exc}"
                    ),
                    remediation=(
                        "Confirm the Service is reachable, the process is serving "
                        "TLS, and --tls-target points at a live host and port."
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
                severity="critical",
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


def probe_tls_serial(target: TlsTarget, timeout: float = 5.0) -> str:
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


def coerce_tls_target(
    raw: Union[TlsTarget, Mapping[str, Any], Sequence[Any]],
) -> TlsTarget:
    if isinstance(raw, TlsTarget):
        return raw
    if isinstance(raw, Mapping):
        return TlsTarget(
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
    return TlsTarget(
        namespace=str(values[0]),
        service_name=str(values[1]),
        port=int(values[2]),
        secret_name=str(values[3]),
        expected_serial=str(values[4]),
        host=host,
        probe_port=probe_port,
    )


def _secret_volumes(pod_spec: Any) -> Dict[str, str]:
    volumes: Dict[str, str] = {}
    for volume in as_list(lookup(pod_spec, "volumes")):
        secret = lookup(volume, "secret")
        if secret is None:
            projected = lookup(volume, "projected")
            if projected is None:
                continue
            for source in as_list(lookup(projected, "sources")):
                projected_secret = lookup(source, "secret")
                secret_name = lookup(projected_secret, "name") if projected_secret else None
                if secret_name:
                    volumes[str(lookup(volume, "name"))] = str(secret_name)
            continue
        secret_name = lookup(secret, "secretName")
        volume_name = lookup(volume, "name")
        if secret_name and volume_name:
            volumes[str(volume_name)] = str(secret_name)
    return volumes


def _env_secret_names(pod_spec: Any) -> List[str]:
    names: List[str] = []
    seen = set()
    for container in iter_containers(pod_spec):
        for env in as_list(lookup(container, "env")):
            value_from = lookup(env, "valueFrom")
            secret_ref = lookup(value_from, "secretKeyRef") if value_from is not None else None
            secret_name = lookup(secret_ref, "name") if secret_ref is not None else None
            if secret_name and secret_name not in seen:
                seen.add(secret_name)
                names.append(str(secret_name))
        for env_from in as_list(lookup(container, "envFrom")):
            secret_ref = lookup(env_from, "secretRef")
            secret_name = lookup(secret_ref, "name") if secret_ref is not None else None
            if secret_name and secret_name not in seen:
                seen.add(secret_name)
                names.append(str(secret_name))
    return names


def _has_reload_annotation(annotations: Mapping[str, str]) -> bool:
    if not annotations:
        return False
    auto = annotations.get("reloader.stakater.com/auto")
    if auto is not None and str(auto).strip().lower() in {"true", "yes", "1"}:
        return True
    if annotations.get("secret.reloader.stakater.com/reload"):
        return True
    if annotations.get("configmap.reloader.stakater.com/reload"):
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


def _index_secrets(secrets: Sequence[Any]) -> Dict[Tuple[str, str], Any]:
    index: Dict[Tuple[str, str], Any] = {}
    for secret in secrets:
        index[(metadata_namespace(secret), metadata_name(secret))] = secret
    return index


def _workload_start_time(workload: Any) -> Optional[datetime]:
    injected = lookup(workload, "status", "podStartTime")
    parsed = parse_time(injected)
    if parsed is not None:
        return parsed
    return parse_time(lookup(workload, "status", "startTime"))


def _secret_modified_at(secret: Any) -> Optional[datetime]:
    times: List[datetime] = []
    managed = as_list(
        lookup(secret, "metadata", "managedFields")
    )
    for entry in managed:
        parsed = parse_time(lookup(entry, "time"))
        if parsed is not None:
            times.append(parsed)
    if times:
        return max(times)
    return parse_time(
        lookup(secret, "metadata", "creationTimestamp")
    )


def _parse_tls_secret(secret: Any) -> Optional[Tuple[str, datetime]]:
    data = secret_data_map(secret)
    raw = decode_secret_value(data.get("tls.crt"))
    if not raw:
        return None
    try:
        pem = first_pem_certificate(raw) if b"-----BEGIN" in raw else raw
        return parse_certificate_serial_and_expiry(pem)
    except (ValueError, TypeError):
        return None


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
