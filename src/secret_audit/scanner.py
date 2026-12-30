"""Kubernetes cluster scanner for stale Secrets and certificates."""

from __future__ import annotations

import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from kubernetes import client, config
from kubernetes.client.exceptions import ApiException

from secret_audit.detectors import (
    detect_cert_endpoint_mismatch,
    detect_cert_expiry,
    detect_csi_secret_mounts,
    detect_env_secret_without_reload,
    detect_subpath_secret_mounts,
    parse_tls_secret_view,
)
from secret_audit.models import (
    SEVERITY_ORDER,
    Finding,
    ScanReport,
    TLSTarget,
    finding_resource_api,
    is_high_or_critical,
    severity_value,
)
from secret_audit.objects import (
    as_list,
    extract_certificate,
    extract_pod,
    extract_secret,
    extract_service,
    labels_match,
    lookup,
    metadata_labels,
    metadata_name,
    metadata_namespace,
    parse_time,
    pod_spec_from_workload,
)

HTTPS_PORT_NAMES = {"https", "tls", "https-web", "https-port"}
HTTPS_PORTS = {443, 8443}


def running_in_cluster() -> bool:
    return bool(os.environ.get("KUBERNETES_SERVICE_HOST"))


def load_kube_config(
    kubeconfig: Optional[str] = None,
    in_cluster: Optional[bool] = None,
) -> None:
    if in_cluster is True:
        config.load_incluster_config()
        return
    if kubeconfig:
        config.load_kube_config(config_file=kubeconfig)
        return
    if in_cluster is False:
        config.load_kube_config()
        return
    try:
        config.load_incluster_config()
    except config.ConfigException:
        config.load_kube_config()


def scan_cluster(
    namespace: Optional[str] = None,
    all_namespaces: bool = False,
    kubeconfig: Optional[str] = None,
    in_cluster: Optional[bool] = None,
    expiry_warn_days: int = 14,
    tls_targets: Optional[Sequence[str]] = None,
    skip_tls_probe: bool = False,
    emit_events: bool = False,
    probe_fn: Optional[Any] = None,
) -> ScanReport:
    load_kube_config(kubeconfig, in_cluster=in_cluster)
    api_client = client.ApiClient()
    core = client.CoreV1Api(api_client)
    apps = client.AppsV1Api(api_client)
    custom = client.CustomObjectsApi(api_client)

    namespaces = _resolve_namespaces(core, namespace, all_namespaces)
    deployments: List[dict] = []
    pods: List[dict] = []
    secrets: List[dict] = []
    services: List[dict] = []
    certificates: List[dict] = []

    for ns in namespaces:
        deployments.extend(
            _serialize_list(
                api_client, apps.list_namespaced_deployment(ns).items, "Deployment"
            )
        )
        pods.extend(_serialize_list(api_client, core.list_namespaced_pod(ns).items, "Pod"))
        secrets.extend(
            _serialize_list(api_client, core.list_namespaced_secret(ns).items, "Secret")
        )
        services.extend(
            _serialize_list(api_client, core.list_namespaced_service(ns).items, "Service")
        )
        certificates.extend(_list_certificates(custom, ns))

    _attach_pod_start_times(deployments, pods)
    workloads = list(deployments) + [pod for pod in pods if not _owned_by_replicaset(pod)]

    findings: List[Finding] = []
    findings.extend(detect_subpath_secret_mounts(workloads))
    findings.extend(detect_env_secret_without_reload(workloads, secrets))
    findings.extend(detect_csi_secret_mounts(workloads))
    expiry_findings, cert_expiry_seconds = detect_cert_expiry(
        secrets, warn_days=expiry_warn_days
    )
    findings.extend(expiry_findings)

    if not skip_tls_probe:
        use_in_cluster = in_cluster if in_cluster is not None else running_in_cluster()
        targets = build_tls_targets(
            services=services,
            pods=pods,
            secrets=secrets,
            certificates=certificates,
            overrides=tls_targets or [],
            discover_in_cluster=use_in_cluster,
        )
        findings.extend(detect_cert_endpoint_mismatch(targets, probe_fn=probe_fn))

    findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.index(severity_value(item.severity))
            if severity_value(item.severity) in SEVERITY_ORDER
            else len(SEVERITY_ORDER),
            item.namespace,
            item.rule_id,
            item.resource_kind,
            item.resource_name,
            item.secret_name,
        )
    )
    report = ScanReport(
        scanned_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        namespaces=namespaces,
        findings=findings,
        cert_expiry_seconds=cert_expiry_seconds,
    )
    if emit_events:
        emit_finding_events(core, report.findings)
    return report


def build_tls_targets(
    services: Sequence[dict],
    pods: Sequence[dict],
    secrets: Sequence[dict],
    certificates: Sequence[dict],
    overrides: Sequence[str],
    discover_in_cluster: bool = True,
) -> List[TLSTarget]:
    secret_index = {
        (extract_secret(secret).meta.namespace, extract_secret(secret).meta.name): secret
        for secret in secrets
    }
    cert_secret_names = {
        (extract_certificate(cert).meta.namespace, extract_certificate(cert).secret_name)
        for cert in certificates
    }
    parsed_overrides = [parse_tls_target_flag(item) for item in overrides]
    override_index = {
        (item["namespace"], item["service_name"], item["port"]): item
        for item in parsed_overrides
    }

    targets: List[TLSTarget] = []
    seen = set()

    if discover_in_cluster:
        for service in services:
            view = extract_service(service)
            if not view.selector:
                continue
            matched_pods = [
                pod
                for pod in pods
                if extract_pod(pod).meta.namespace == view.meta.namespace
                and labels_match(view.selector, extract_pod(pod).labels)
            ]
            tls_secrets = _tls_secrets_for_pods(
                matched_pods, secret_index, cert_secret_names
            )
            if not tls_secrets:
                continue
            for port_spec in view.ports:
                port = port_spec.port
                port_name = port_spec.name.lower()
                if not _is_https_port(port, port_name) and len(tls_secrets) != 1:
                    continue
                if not _is_https_port(port, port_name) and port not in HTTPS_PORTS:
                    continue
                secret_name = _choose_secret_for_port(tls_secrets, port_name)
                expected = _secret_serial(
                    secret_index.get((view.meta.namespace, secret_name))
                )
                override = override_index.get(
                    (view.meta.namespace, view.meta.name, port)
                )
                host = f"{view.meta.name}.{view.meta.namespace}.svc.cluster.local"
                probe_port = None
                if override:
                    secret_name = override["secret_name"]
                    expected = (
                        _secret_serial(
                            secret_index.get((view.meta.namespace, secret_name))
                        )
                        or expected
                    )
                    host = override["host"]
                    probe_port = override["probe_port"]
                if not expected:
                    continue
                key = (view.meta.namespace, view.meta.name, port, secret_name)
                if key in seen:
                    continue
                seen.add(key)
                targets.append(
                    TLSTarget(
                        namespace=view.meta.namespace,
                        service_name=view.meta.name,
                        port=port,
                        secret_name=secret_name,
                        expected_serial=expected,
                        host=host,
                        probe_port=probe_port,
                    )
                )

    for override in parsed_overrides:
        already = any(
            target.namespace == override["namespace"]
            and target.service_name == override["service_name"]
            and target.port == override["port"]
            for target in targets
        )
        if already:
            continue
        expected = _secret_serial(
            secret_index.get((override["namespace"], override["secret_name"]))
        )
        if not expected:
            continue
        targets.append(
            TLSTarget(
                namespace=override["namespace"],
                service_name=override["service_name"],
                port=override["port"],
                secret_name=override["secret_name"],
                expected_serial=expected,
                host=override["host"],
                probe_port=override["probe_port"],
            )
        )
    return targets


def parse_tls_target_flag(value: str) -> Dict[str, Any]:
    # Format: ns/svc:port=secret@host:port
    try:
        left, hostport = value.split("@", 1)
        mapping, secret_name = left.split("=", 1)
        namespace, rest = mapping.split("/", 1)
        service_name, port_text = rest.rsplit(":", 1)
        host, probe_port_text = hostport.rsplit(":", 1)
    except ValueError as exc:
        raise ValueError(
            f"invalid --tls-target {value!r}, expected ns/svc:port=secret@host:port"
        ) from exc
    if not all([namespace, service_name, port_text, secret_name, host, probe_port_text]):
        raise ValueError(
            f"invalid --tls-target {value!r}, expected ns/svc:port=secret@host:port"
        )
    return {
        "namespace": namespace,
        "service_name": service_name,
        "port": int(port_text),
        "secret_name": secret_name,
        "host": host,
        "probe_port": int(probe_port_text),
    }


def finding_event_body(finding: Finding) -> Dict[str, Any]:
    resource = finding_resource_api(finding.resource_kind)
    now = datetime.now(timezone.utc)
    return {
        "metadata": {
            "generateName": "k8s-secret-audit-",
            "namespace": finding.namespace,
        },
        "involvedObject": {
            "apiVersion": resource["api_version"],
            "kind": resource["kind"],
            "name": finding.resource_name,
            "namespace": finding.namespace,
        },
        "reason": finding.rule_id,
        "message": finding.message,
        "type": "Warning",
        "source": {"component": "k8s-secret-audit"},
        "firstTimestamp": now.isoformat().replace("+00:00", "Z"),
        "lastTimestamp": now.isoformat().replace("+00:00", "Z"),
        "count": 1,
    }


def emit_finding_events(core: Any, findings: Sequence[Finding]) -> int:
    emitted = 0
    denied = False
    for finding in findings:
        if not is_high_or_critical(finding.severity):
            continue
        body = finding_event_body(finding)
        event = client.CoreV1Event(
            metadata=client.V1ObjectMeta(
                generate_name="k8s-secret-audit-",
                namespace=finding.namespace,
            ),
            involved_object=client.V1ObjectReference(
                api_version=body["involvedObject"]["apiVersion"],
                kind=finding.resource_kind,
                name=finding.resource_name,
                namespace=finding.namespace,
            ),
            reason=finding.rule_id,
            message=finding.message,
            type="Warning",
            source=client.V1EventSource(component="k8s-secret-audit"),
            first_timestamp=datetime.now(timezone.utc),
            last_timestamp=datetime.now(timezone.utc),
            count=1,
        )
        try:
            core.create_namespaced_event(finding.namespace, event)
            emitted += 1
        except ApiException as exc:
            if exc.status in {401, 403}:
                denied = True
                break
            sys.stderr.write(
                f"k8s-secret-audit: failed to emit Event for "
                f"{finding.namespace}/{finding.resource_kind}/{finding.resource_name}: "
                f"{exc}\n"
            )
        except Exception as exc:  # noqa: BLE001 - event emission is best-effort
            sys.stderr.write(
                f"k8s-secret-audit: failed to emit Event for "
                f"{finding.namespace}/{finding.resource_kind}/{finding.resource_name}: "
                f"{exc}\n"
            )
    if denied:
        sys.stderr.write(
            "k8s-secret-audit: warning: RBAC denied Kubernetes Event emission. "
            "Grant create on events or omit --emit-events.\n"
        )
    return emitted


def _resolve_namespaces(
    core: client.CoreV1Api,
    namespace: Optional[str],
    all_namespaces: bool,
) -> List[str]:
    if all_namespaces:
        items = core.list_namespace().items
        names = [metadata_name(item) for item in items]
        return sorted(name for name in names if name)
    return [namespace or "default"]


def _serialize_list(
    api_client: client.ApiClient, items: Iterable[Any], kind: str
) -> List[dict]:
    serialized = []
    for item in items:
        payload = api_client.sanitize_for_serialization(item)
        if not isinstance(payload, dict):
            continue
        payload["kind"] = kind
        serialized.append(payload)
    return serialized


def _list_certificates(custom: client.CustomObjectsApi, namespace: str) -> List[dict]:
    try:
        payload = custom.list_namespaced_custom_object(
            group="cert-manager.io",
            version="v1",
            namespace=namespace,
            plural="certificates",
        )
    except ApiException as exc:
        if exc.status in {404, 403}:
            return []
        raise
    if not isinstance(payload, dict):
        return []
    items = payload.get("items") or []
    certificates: List[dict] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        item["kind"] = "Certificate"
        certificates.append(item)
    return certificates


def _owned_by_replicaset(pod: dict) -> bool:
    return "ReplicaSet" in extract_pod(pod).owner_kinds


def _attach_pod_start_times(deployments: List[dict], pods: List[dict]) -> None:
    for deployment in deployments:
        namespace = metadata_namespace(deployment)
        selector = lookup(deployment, "spec", "selector", "matchLabels") or {}
        start_times = []
        for pod in pods:
            if metadata_namespace(pod) != namespace:
                continue
            if selector and not labels_match(selector, metadata_labels(pod)):
                continue
            parsed = parse_time(lookup(pod, "status", "startTime"))
            if parsed is not None:
                start_times.append(parsed)
        if not start_times:
            continue
        deployment.setdefault("status", {})
        # Oldest running replica start time so a Secret update after any
        # current replica started is treated as a potential stale consumer.
        deployment["status"]["podStartTime"] = min(start_times).isoformat()


def _tls_secrets_for_pods(
    pods: Sequence[dict],
    secret_index: Dict[Tuple[str, str], dict],
    cert_secret_names: set,
) -> List[str]:
    names: List[str] = []
    seen = set()
    for pod in pods:
        namespace = metadata_namespace(pod)
        pod_spec = pod_spec_from_workload(pod)
        for volume in as_list(lookup(pod_spec, "volumes")):
            secret_name = lookup(volume, "secret", "secretName")
            if not secret_name:
                continue
            secret_name = str(secret_name)
            secret = secret_index.get((namespace, secret_name))
            if secret is None:
                continue
            extracted = extract_secret(secret)
            if not extracted.is_tls and (namespace, secret_name) not in cert_secret_names:
                continue
            if secret_name not in seen:
                seen.add(secret_name)
                names.append(secret_name)
    return names


def _is_https_port(port: int, port_name: str) -> bool:
    if port in HTTPS_PORTS:
        return True
    if port_name in HTTPS_PORT_NAMES or "https" in port_name or port_name.endswith("tls"):
        return True
    return False


def _choose_secret_for_port(secret_names: Sequence[str], port_name: str) -> str:
    if len(secret_names) == 1:
        return secret_names[0]
    for name in secret_names:
        if port_name and port_name in name:
            return name
    return secret_names[0]


def _secret_serial(secret: Optional[dict]) -> Optional[str]:
    if not secret:
        return None
    parsed = parse_tls_secret_view(extract_secret(secret))
    if parsed is None:
        return None
    serial, _expiry = parsed
    return serial
