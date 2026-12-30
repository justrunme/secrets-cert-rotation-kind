"""Typed extractors for Kubernetes API objects."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

_CAMEL_BOUNDARY = re.compile(r"([a-z0-9])([A-Z])")
SECRET_UPDATED_AT_ANNOTATION = "secret-audit/updated-at"
CSI_SECRETS_STORE_DRIVER = "secrets-store.csi.k8s.io"


@dataclass(frozen=True)
class ObjectMetaView:
    name: str
    namespace: str
    annotations: Mapping[str, str]
    labels: Mapping[str, str]
    creation_timestamp: Optional[datetime]
    resource_version: str
    managed_field_times: Tuple[datetime, ...]


@dataclass(frozen=True)
class VolumeMountView:
    name: str
    mount_path: str
    sub_path: Optional[str]
    sub_path_expr: Optional[str]


@dataclass(frozen=True)
class VolumeView:
    name: str
    secret_name: Optional[str]
    projected_secret_names: Tuple[str, ...]
    csi_driver: Optional[str]
    csi_attributes: Mapping[str, str]


@dataclass(frozen=True)
class ContainerView:
    name: str
    volume_mounts: Tuple[VolumeMountView, ...]
    env_secret_names: Tuple[str, ...]


@dataclass(frozen=True)
class PodSpecView:
    volumes: Tuple[VolumeView, ...]
    containers: Tuple[ContainerView, ...]


@dataclass(frozen=True)
class WorkloadView:
    kind: str
    meta: ObjectMetaView
    pod_spec: Optional[PodSpecView]
    pod_template_annotations: Mapping[str, str]
    start_time: Optional[datetime]


@dataclass(frozen=True)
class SecretView:
    meta: ObjectMetaView
    type: str
    data: Mapping[str, Any]
    updated_at: Optional[datetime]
    is_tls: bool


@dataclass(frozen=True)
class ServicePortView:
    name: str
    port: int


@dataclass(frozen=True)
class ServiceView:
    meta: ObjectMetaView
    selector: Mapping[str, str]
    ports: Tuple[ServicePortView, ...]


@dataclass(frozen=True)
class CertificateView:
    meta: ObjectMetaView
    secret_name: str


@dataclass(frozen=True)
class PodView:
    meta: ObjectMetaView
    labels: Mapping[str, str]
    spec: Optional[PodSpecView]
    start_time: Optional[datetime]
    owner_kinds: Tuple[str, ...] = field(default_factory=tuple)


def to_snake(name: str) -> str:
    return _CAMEL_BOUNDARY.sub(r"\1_\2", name).replace("-", "_").lower()


def to_camel(name: str) -> str:
    parts = name.split("_")
    return parts[0] + "".join(part.title() for part in parts[1:])


def lookup(obj: Any, *keys: str, default: Any = None) -> Any:
    current = obj
    for key in keys:
        if current is None:
            return default
        current = _lookup_one(current, key)
        if current is None:
            return default
    return current


def _lookup_one(obj: Any, key: str) -> Any:
    aliases = (key, to_snake(key), to_camel(key))
    if isinstance(obj, Mapping):
        for alias in aliases:
            if alias in obj:
                return obj[alias]
        return None
    for alias in aliases:
        if hasattr(obj, alias):
            return getattr(obj, alias)
    return None


def as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    return [value]


def resource_kind(obj: Any) -> str:
    kind = lookup(obj, "kind")
    if kind:
        return str(kind)
    name = type(obj).__name__
    mapping = {
        "V1Pod": "Pod",
        "V1Deployment": "Deployment",
        "V1Secret": "Secret",
        "V1Service": "Service",
    }
    return mapping.get(name, name)


def metadata_name(obj: Any) -> str:
    return str(lookup(obj, "metadata", "name") or "")


def metadata_namespace(obj: Any) -> str:
    return str(lookup(obj, "metadata", "namespace") or "")


def metadata_annotations(obj: Any) -> Mapping[str, str]:
    annotations = lookup(obj, "metadata", "annotations") or {}
    if isinstance(annotations, Mapping):
        return {str(key): str(value) for key, value in annotations.items()}
    return {}


def metadata_labels(obj: Any) -> Mapping[str, str]:
    labels = lookup(obj, "metadata", "labels") or {}
    if isinstance(labels, Mapping):
        return {str(key): str(value) for key, value in labels.items()}
    return {}


def parse_time(value: Any) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def decode_secret_value(value: Any) -> Optional[bytes]:
    if value is None:
        return None
    if isinstance(value, bytes):
        raw = value
    else:
        raw = str(value).encode("utf-8")
    if b"-----BEGIN" in raw:
        return raw
    try:
        decoded = base64.b64decode(raw, validate=False)
    except (ValueError, TypeError):
        return raw
    return decoded


def secret_data_map(secret: Any) -> Mapping[str, Any]:
    data = lookup(secret, "data") or {}
    if isinstance(data, Mapping):
        return data
    return {}


def secret_type(secret: Any) -> str:
    return str(lookup(secret, "type") or "")


def is_tls_secret(secret: Any) -> bool:
    if secret_type(secret) == "kubernetes.io/tls":
        return True
    data = secret_data_map(secret)
    return "tls.crt" in data


def pod_spec_from_workload(workload: Any) -> Any:
    kind = resource_kind(workload)
    if kind == "Pod":
        return lookup(workload, "spec")
    template = lookup(workload, "spec", "template")
    if template is not None:
        return lookup(template, "spec")
    return lookup(workload, "spec")


def pod_template_annotations(workload: Any) -> Mapping[str, str]:
    kind = resource_kind(workload)
    if kind == "Pod":
        return metadata_annotations(workload)
    template = lookup(workload, "spec", "template")
    annotations = lookup(template, "metadata", "annotations") or {}
    if isinstance(annotations, Mapping):
        return {str(key): str(value) for key, value in annotations.items()}
    return {}


def iter_containers(pod_spec: Any) -> Iterable[Any]:
    seen = set()
    for key in ("containers", "initContainers", "ephemeralContainers"):
        for container in as_list(lookup(pod_spec, key)):
            marker = id(container)
            if marker in seen:
                continue
            seen.add(marker)
            yield container


def labels_match(selector: Mapping[str, str], labels: Mapping[str, str]) -> bool:
    if not selector:
        return False
    for key, value in selector.items():
        if labels.get(key) != value:
            return False
    return True


def first_pem_certificate(pem_bytes: bytes) -> bytes:
    text = pem_bytes.decode("utf-8", errors="replace")
    begin = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    start = text.find(begin)
    stop = text.find(end)
    if start == -1 or stop == -1:
        raise ValueError("no PEM certificate found")
    block = text[start : stop + len(end)]
    return (block + "\n").encode("utf-8")


def serial_hex(serial_number: int) -> str:
    return format(serial_number, "X")


def merged_annotations(*maps: Mapping[str, str]) -> Dict[str, str]:
    merged: Dict[str, str] = {}
    for item in maps:
        if item:
            merged.update(dict(item))
    return merged


def extract_object_meta(obj: Any) -> ObjectMetaView:
    times: List[datetime] = []
    for entry in as_list(lookup(obj, "metadata", "managedFields")):
        parsed = parse_time(lookup(entry, "time"))
        if parsed is not None:
            times.append(parsed)
    return ObjectMetaView(
        name=metadata_name(obj),
        namespace=metadata_namespace(obj),
        annotations=metadata_annotations(obj),
        labels=metadata_labels(obj),
        creation_timestamp=parse_time(lookup(obj, "metadata", "creationTimestamp")),
        resource_version=str(lookup(obj, "metadata", "resourceVersion") or ""),
        managed_field_times=tuple(times),
    )


def extract_volume(volume: Any) -> VolumeView:
    name = str(lookup(volume, "name") or "")
    secret_name = lookup(volume, "secret", "secretName")
    projected_names: List[str] = []
    projected = lookup(volume, "projected")
    if projected is not None:
        for source in as_list(lookup(projected, "sources")):
            projected_secret = lookup(source, "secret")
            projected_name = None
            if projected_secret is not None:
                projected_name = lookup(projected_secret, "name") or lookup(
                    projected_secret, "secretName"
                )
            if projected_name:
                projected_names.append(str(projected_name))
    csi = lookup(volume, "csi")
    csi_driver: Optional[str] = None
    if csi is not None:
        driver = lookup(csi, "driver")
        if driver:
            csi_driver = str(driver)
    raw_attrs = lookup(csi, "volumeAttributes") if csi is not None else None
    csi_attributes: Dict[str, str] = {}
    if isinstance(raw_attrs, Mapping):
        csi_attributes = {str(key): str(value) for key, value in raw_attrs.items()}
    return VolumeView(
        name=name,
        secret_name=str(secret_name) if secret_name else None,
        projected_secret_names=tuple(projected_names),
        csi_driver=csi_driver,
        csi_attributes=csi_attributes,
    )


def extract_container(container: Any) -> ContainerView:
    mounts: List[VolumeMountView] = []
    for mount in as_list(lookup(container, "volumeMounts")):
        sub_path = lookup(mount, "subPath")
        sub_path_expr = lookup(mount, "subPathExpr")
        mounts.append(
            VolumeMountView(
                name=str(lookup(mount, "name") or ""),
                mount_path=str(lookup(mount, "mountPath") or ""),
                sub_path=str(sub_path) if sub_path else None,
                sub_path_expr=str(sub_path_expr) if sub_path_expr else None,
            )
        )
    env_names: List[str] = []
    seen = set()
    for env in as_list(lookup(container, "env")):
        secret_ref = lookup(env, "valueFrom", "secretKeyRef")
        secret_name = lookup(secret_ref, "name") if secret_ref is not None else None
        if secret_name and secret_name not in seen:
            seen.add(str(secret_name))
            env_names.append(str(secret_name))
    for env_from in as_list(lookup(container, "envFrom")):
        secret_ref = lookup(env_from, "secretRef")
        secret_name = lookup(secret_ref, "name") if secret_ref is not None else None
        if secret_name and secret_name not in seen:
            seen.add(str(secret_name))
            env_names.append(str(secret_name))
    return ContainerView(
        name=str(lookup(container, "name") or ""),
        volume_mounts=tuple(mounts),
        env_secret_names=tuple(env_names),
    )


def extract_pod_spec(pod_spec: Any) -> Optional[PodSpecView]:
    if pod_spec is None:
        return None
    volumes = tuple(extract_volume(volume) for volume in as_list(lookup(pod_spec, "volumes")))
    containers = tuple(extract_container(container) for container in iter_containers(pod_spec))
    return PodSpecView(volumes=volumes, containers=containers)


def workload_start_time(workload: Any) -> Optional[datetime]:
    injected = parse_time(lookup(workload, "status", "podStartTime"))
    if injected is not None:
        return injected
    return parse_time(lookup(workload, "status", "startTime"))


def extract_workload(workload: Any) -> WorkloadView:
    return WorkloadView(
        kind=resource_kind(workload),
        meta=extract_object_meta(workload),
        pod_spec=extract_pod_spec(pod_spec_from_workload(workload)),
        pod_template_annotations=pod_template_annotations(workload),
        start_time=workload_start_time(workload),
    )


def secret_updated_at(secret: Any) -> Optional[datetime]:
    annotations = metadata_annotations(secret)
    annotated = parse_time(annotations.get(SECRET_UPDATED_AT_ANNOTATION))
    if annotated is not None:
        return annotated
    meta = extract_object_meta(secret)
    if meta.managed_field_times:
        return max(meta.managed_field_times)
    return meta.creation_timestamp


def extract_secret(secret: Any) -> SecretView:
    return SecretView(
        meta=extract_object_meta(secret),
        type=secret_type(secret),
        data=secret_data_map(secret),
        updated_at=secret_updated_at(secret),
        is_tls=is_tls_secret(secret),
    )


def extract_service(service: Any) -> ServiceView:
    ports: List[ServicePortView] = []
    for port_spec in as_list(lookup(service, "spec", "ports")):
        port = lookup(port_spec, "port")
        if port is None:
            continue
        ports.append(
            ServicePortView(
                name=str(lookup(port_spec, "name") or ""),
                port=int(port),
            )
        )
    selector = lookup(service, "spec", "selector") or {}
    if not isinstance(selector, Mapping):
        selector = {}
    return ServiceView(
        meta=extract_object_meta(service),
        selector={str(key): str(value) for key, value in selector.items()},
        ports=tuple(ports),
    )


def extract_certificate(certificate: Any) -> CertificateView:
    return CertificateView(
        meta=extract_object_meta(certificate),
        secret_name=str(lookup(certificate, "spec", "secretName") or ""),
    )


def extract_pod(pod: Any) -> PodView:
    owners = []
    for owner in as_list(lookup(pod, "metadata", "ownerReferences")):
        kind = lookup(owner, "kind")
        if kind:
            owners.append(str(kind))
    return PodView(
        meta=extract_object_meta(pod),
        labels=metadata_labels(pod),
        spec=extract_pod_spec(lookup(pod, "spec")),
        start_time=parse_time(lookup(pod, "status", "startTime")),
        owner_kinds=tuple(owners),
    )


def index_secrets(secrets: Sequence[Any]) -> Dict[Tuple[str, str], SecretView]:
    index: Dict[Tuple[str, str], SecretView] = {}
    for secret in secrets:
        view = extract_secret(secret)
        index[(view.meta.namespace, view.meta.name)] = view
    return index
