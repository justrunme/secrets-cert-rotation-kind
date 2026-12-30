"""Helpers for reading Kubernetes objects as dicts or client models."""

from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from typing import Any, Iterable, List, Mapping, Optional


_CAMEL_BOUNDARY = re.compile(r"([a-z0-9])([A-Z])")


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
        return annotations
    return {}


def metadata_labels(obj: Any) -> Mapping[str, str]:
    labels = lookup(obj, "metadata", "labels") or {}
    if isinstance(labels, Mapping):
        return labels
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
        return annotations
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


def merged_annotations(*maps: Mapping[str, str]) -> dict:
    merged = {}
    for item in maps:
        if item:
            merged.update(dict(item))
    return merged
