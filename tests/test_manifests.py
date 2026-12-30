from __future__ import annotations

import json
import subprocess
import sys
import urllib.request
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
sys.path.insert(0, str(APP_DIR))

import server  # noqa: E402


def iter_yaml_docs(path: Path):
    with path.open() as handle:
        for doc in yaml.safe_load_all(handle):
            if doc is not None:
                yield doc


def load_all_manifests():
    docs = []
    folders = (
        ROOT / "manifests",
        ROOT / "kind",
        ROOT / "deploy",
    )
    for folder in folders:
        if not folder.exists():
            continue
        for path in sorted(folder.rglob("*.yaml")):
            loaded = list(iter_yaml_docs(path))
            assert loaded, f"{path} contained no YAML documents"
            for doc in loaded:
                docs.append((path, doc))
    return docs


def find_docs(kind: str, name: str | None = None):
    matches = []
    for path, doc in load_all_manifests():
        if doc.get("kind") != kind:
            continue
        if name is not None and doc.get("metadata", {}).get("name") != name:
            continue
        matches.append((path, doc))
    return matches


def test_all_yaml_files_parse():
    docs = load_all_manifests()
    assert docs, "expected YAML documents under manifests/, kind/, and deploy/"
    for path, doc in docs:
        assert isinstance(doc, dict), f"{path} document is not a mapping"
        if path.name in {"cluster.yaml", "kustomization.yaml"}:
            continue
        assert "apiVersion" in doc, f"{path} missing apiVersion"
        assert "kind" in doc, f"{path} missing kind"
        assert "metadata" in doc, f"{path} missing metadata"


def test_kind_cluster_is_multi_node():
    docs = list(iter_yaml_docs(ROOT / "kind" / "cluster.yaml"))
    assert len(docs) == 1
    cluster = docs[0]
    assert cluster["apiVersion"] == "kind.x-k8s.io/v1alpha4"
    assert cluster["kind"] == "Cluster"
    nodes = cluster["nodes"]
    roles = [node["role"] for node in nodes]
    assert roles.count("control-plane") == 1
    assert roles.count("worker") == 2
    assert len(nodes) == 3


def test_namespaces_include_vault_and_demo_app():
    names = {doc["metadata"]["name"] for _, doc in find_docs("Namespace")}
    assert {"vault", "demo-app"}.issubset(names)
    assert "k8s-secret-audit" in names


def test_demo_app_runs_non_root_with_readonly_root():
    deployments = find_docs("Deployment", "demo-app")
    assert len(deployments) == 1
    spec = deployments[0][1]["spec"]["template"]["spec"]
    pod_sc = spec["securityContext"]
    assert pod_sc["runAsNonRoot"] is True
    assert pod_sc["runAsUser"] != 0
    container = spec["containers"][0]
    csc = container["securityContext"]
    assert csc["runAsNonRoot"] is True
    assert csc["readOnlyRootFilesystem"] is True
    assert csc["allowPrivilegeEscalation"] is False
    assert "limits" in container["resources"]
    mounts = {m["mountPath"]: m["name"] for m in container["volumeMounts"]}
    assert mounts["/tls"] == "tls"
    assert mounts["/secrets"] == "credentials"


def test_workload_certificate_duration_and_renew_before():
    certs = find_docs("Certificate", "demo-app-tls")
    assert len(certs) == 1
    spec = certs[0][1]["spec"]
    assert spec["duration"] == "2h"
    assert spec["renewBefore"] == "1h"
    assert spec["secretName"] == "demo-app-tls"
    assert spec["issuerRef"]["name"] == "internal-ca-issuer"
    assert "demo-app.demo-app.svc" in spec["dnsNames"]
    assert "demo-app.demo-app.svc.cluster.local" in spec["dnsNames"]


def test_external_secret_refresh_interval():
    items = find_docs("ExternalSecret", "demo-app-credentials")
    assert len(items) == 1
    spec = items[0][1]["spec"]
    assert spec["refreshInterval"] == "10s"
    assert spec["target"]["name"] == "demo-app-credentials"
    keys = {entry["secretKey"] for entry in spec["data"]}
    assert keys == {"api_key", "db_password"}


def test_vault_tls_file_storage_listens_on_8200():
    deployments = find_docs("Deployment", "vault")
    assert len(deployments) == 1
    spec = deployments[0][1]["spec"]["template"]["spec"]
    container = spec["containers"][0]
    assert container["image"] == "hashicorp/vault:1.17"
    command = " ".join(container.get("command") or []) + " " + " ".join(
        container.get("args") or []
    )
    assert "server" in command
    assert "-dev" not in command
    assert container["ports"][0]["containerPort"] == 8200
    config_maps = find_docs("ConfigMap", "vault-config")
    assert len(config_maps) == 1
    hcl = config_maps[0][1]["data"]["vault.hcl"]
    assert 'listener "tcp"' in hcl
    assert "tls_cert_file" in hcl
    assert "tls_key_file" in hcl
    assert 'storage "file"' in hcl
    assert 'path = "/vault/data"' in hcl
    assert "vault server -dev" not in hcl


def test_secret_store_points_at_tls_vault():
    stores = find_docs("SecretStore", "vault-backend")
    assert len(stores) == 1
    vault = stores[0][1]["spec"]["provider"]["vault"]
    assert vault["server"] == "https://vault.vault.svc.cluster.local:8200"
    assert vault["path"] == "secret"
    ca_provider = vault["caProvider"]
    assert ca_provider["name"]
    assert ca_provider["key"]


def test_projected_subpath_fixture_exists():
    deployments = find_docs("Deployment", "stale-projected-app")
    assert len(deployments) == 1
    spec = deployments[0][1]["spec"]["template"]["spec"]
    volumes = spec["volumes"]
    assert any("projected" in volume for volume in volumes)
    mounts = spec["containers"][0]["volumeMounts"]
    assert any(mount.get("subPath") for mount in mounts)


def _write_cert(cert_path: Path, key_path: Path) -> None:
    subprocess.check_call(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=demo-app.demo-app.svc",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


@pytest.fixture
def lab_files(tmp_path, monkeypatch):
    tls_dir = tmp_path / "tls"
    secrets_dir = tmp_path / "secrets"
    tls_dir.mkdir()
    secrets_dir.mkdir()
    cert_path = tls_dir / "tls.crt"
    key_path = tls_dir / "tls.key"
    _write_cert(cert_path, key_path)
    (secrets_dir / "api_key").write_text("unit-test-api-key-value")
    (secrets_dir / "db_password").write_text("unit-test-db-password-value")
    (secrets_dir / "..data").write_text("ignored")
    monkeypatch.setenv("TLS_CERT_PATH", str(cert_path))
    monkeypatch.setenv("TLS_KEY_PATH", str(key_path))
    monkeypatch.setenv("SECRETS_DIR", str(secrets_dir))
    server.TLS_CERT_PATH = str(cert_path)
    server.TLS_KEY_PATH = str(key_path)
    server.SECRETS_DIR = str(secrets_dir)
    return {
        "cert_path": cert_path,
        "key_path": key_path,
        "secrets_dir": secrets_dir,
        "raw_values": ["unit-test-api-key-value", "unit-test-db-password-value"],
    }


def test_status_payload_hides_raw_secret_values(lab_files):
    payload = server.build_status()
    encoded = json.dumps(payload)
    for value in lab_files["raw_values"]:
        assert value not in encoded
    assert payload["secret_keys_present"] == ["api_key", "db_password"]
    assert len(payload["tls_cert_sha256"]) == 64
    assert len(payload["secret_fingerprint_sha256"]) == 64
    assert payload["tls_cert_not_after"]


def test_status_endpoint_http(lab_files):
    httpd = server.serve_http("127.0.0.1", 0)
    try:
        port = httpd.server_address[1]
        health = urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5)
        assert health.status == 200
        assert health.read() == b"ok"

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=5) as resp:
            body = resp.read().decode()
            payload = json.loads(body)
        for value in lab_files["raw_values"]:
            assert value not in body
        assert payload["secret_keys_present"] == ["api_key", "db_password"]
        first_fp = payload["secret_fingerprint_sha256"]

        (lab_files["secrets_dir"] / "api_key").write_text("rotated-api-key-value")
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/status", timeout=5) as resp:
            rotated = json.loads(resp.read().decode())
        assert rotated["secret_fingerprint_sha256"] != first_fp
        assert "rotated-api-key-value" not in json.dumps(rotated)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_https_status_uses_current_cert(lab_files):
    httpd = server.serve_https(
        "127.0.0.1",
        0,
        str(lab_files["cert_path"]),
        str(lab_files["key_path"]),
    )
    try:
        port = httpd.server_address[1]
        ctx = ssl_context()
        with urllib.request.urlopen(
            f"https://127.0.0.1:{port}/status", context=ctx, timeout=5
        ) as resp:
            payload = json.loads(resp.read().decode())
        assert payload["tls_cert_sha256"] == server.sha256_file(str(lab_files["cert_path"]))
        for value in lab_files["raw_values"]:
            assert value not in json.dumps(payload)
    finally:
        httpd.shutdown()
        httpd.server_close()


def ssl_context():
    import ssl

    ctx = ssl._create_unverified_context()
    return ctx
