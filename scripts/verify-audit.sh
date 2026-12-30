#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER_NAME="${CLUSTER_NAME:-secrets-lab}"
STALE_IMAGE="${STALE_IMAGE:-stale-tls-app:local}"
AUDIT_IMAGE="${AUDIT_IMAGE:-k8s-secret-audit:local}"
WORKDIR="$(mktemp -d)"

cleanup() {
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

need docker
need kind
need kubectl
need openssl
need python3

cd "$ROOT_DIR"
kubectl config use-context "kind-${CLUSTER_NAME}" >/dev/null

b64decode() {
  python3 -c "import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))"
}

cert_serial() {
  kubectl -n demo-app get secret demo-app-tls -o jsonpath='{.data.tls\.crt}' \
    | b64decode \
    | openssl x509 -serial -noout
}

secret_data_hash() {
  kubectl -n demo-app get secret demo-app-credentials -o jsonpath='{.data}' \
    | openssl dgst -sha256 | awk '{print $NF}'
}

secret_serial_hex() {
  kubectl -n demo-app get secret demo-app-tls -o jsonpath='{.data.tls\.crt}' \
    | b64decode \
    | openssl x509 -noout -serial \
    | awk -F= '{print toupper($2)}'
}

pod_tls_serial() {
  local deploy="$1"
  kubectl -n demo-app exec "deploy/${deploy}" -- python3 -c '
import socket, ssl, sys
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", 8443), timeout=5) as sock:
    with context.wrap_socket(sock, server_hostname="127.0.0.1") as wrapped:
        der = wrapped.getpeercert(binary_form=True)
sys.stdout.buffer.write(der)
' | openssl x509 -inform DER -noout -serial | awk -F= '{print toupper($2)}'
}

vault_root_token() {
  kubectl -n vault get secret vault-init -o jsonpath='{.data.root-token}' \
    | python3 -c 'import base64,sys; print(base64.b64decode(sys.stdin.read()).decode())'
}

wait_until() {
  local timeout="$1"
  local interval="$2"
  shift 2
  local start now
  start="$(date +%s)"
  while true; do
    if "$@"; then
      return 0
    fi
    now="$(date +%s)"
    if (( now - start >= timeout )); then
      return 1
    fi
    sleep "$interval"
  done
}

ensure_cmctl() {
  if command -v cmctl >/dev/null 2>&1; then
    CMCTL_BIN="cmctl"
    return 0
  fi
  command -v curl >/dev/null 2>&1 || return 1
  local os arch dest
  os="$(uname -s | tr '[:upper:]' '[:lower:]')"
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) arch="amd64" ;;
    aarch64|arm64) arch="arm64" ;;
    *) return 1 ;;
  esac
  dest="$WORKDIR/cmctl"
  curl -fsSL -o "$dest" \
    "https://github.com/cert-manager/cmctl/releases/download/v2.2.0/cmctl_${os}_${arch}" \
    || return 1
  chmod +x "$dest"
  CMCTL_BIN="$dest"
}

renew_certificate() {
  if ensure_cmctl; then
    echo "Renewing certificate with cmctl"
    "$CMCTL_BIN" renew demo-app-tls -n demo-app
    return
  fi
  echo "cmctl unavailable, deleting secret demo-app-tls to trigger renewal"
  kubectl -n demo-app delete secret demo-app-tls --wait=true
}

certificate_renewed() {
  local current
  kubectl -n demo-app get secret demo-app-tls >/dev/null 2>&1 || return 1
  current="$(cert_serial)" || return 1
  [[ "$current" != "$INITIAL_SERIAL" ]]
}

secret_rotated_in_cluster() {
  local current
  current="$(secret_data_hash)"
  [[ "$current" != "$INITIAL_SECRET_HASH" ]]
}

demo_serves_current_secret() {
  local served secret
  served="$(pod_tls_serial demo-app)" || return 1
  secret="$(secret_serial_hex)" || return 1
  [[ "$served" == "$secret" ]]
}

stale_serves_serial() {
  local expected="$1"
  local served
  served="$(pod_tls_serial stale-tls-app)" || return 1
  [[ "$served" == "$expected" ]]
}

echo "Building ${STALE_IMAGE} and ${AUDIT_IMAGE}"
docker build -t "$STALE_IMAGE" stale-app
docker build -t "$AUDIT_IMAGE" .
kind load docker-image "$STALE_IMAGE" --name "$CLUSTER_NAME"
kind load docker-image "$AUDIT_IMAGE" --name "$CLUSTER_NAME"

echo "Deploying stale workload fixtures"
kubectl apply -f manifests/stale-fixtures/stale-workloads.yaml
kubectl -n demo-app wait --for=condition=Available deployment/stale-subpath-app --timeout=180s
kubectl -n demo-app wait --for=condition=Available deployment/stale-projected-app --timeout=180s
kubectl -n demo-app wait --for=condition=Available deployment/stale-env-app --timeout=180s
kubectl -n demo-app wait --for=condition=Available deployment/stale-tls-app --timeout=180s
kubectl -n demo-app wait --for=condition=Ready pod -l app=stale-tls-app --timeout=180s

echo "Recording certificate serial and Secret hash before rotation"
INITIAL_SERIAL="$(cert_serial)"
INITIAL_SERIAL_HEX="$(secret_serial_hex)"
INITIAL_SECRET_HASH="$(secret_data_hash)"
echo "initial_serial=${INITIAL_SERIAL}"

if ! wait_until 30 2 stale_serves_serial "$INITIAL_SERIAL_HEX"; then
  echo "stale-tls-app did not serve the current certificate before renewal" >&2
  exit 1
fi

echo "Triggering certificate renewal so stale-tls-app keeps the old serial"
renew_certificate
kubectl -n demo-app wait --for=condition=Ready certificate/demo-app-tls --timeout=180s
if ! wait_until 120 3 certificate_renewed; then
  echo "certificate serial did not change after renewal" >&2
  exit 1
fi
NEW_SERIAL="$(cert_serial)"
echo "renewed_serial=${NEW_SERIAL}"

if ! wait_until 120 3 demo_serves_current_secret; then
  echo "demo-app did not serve the renewed certificate serial" >&2
  exit 1
fi
if ! wait_until 30 2 stale_serves_serial "$INITIAL_SERIAL_HEX"; then
  echo "stale-tls-app did not keep serving the pre-renewal serial" >&2
  exit 1
fi

echo "Rotating Vault secret so env and subPath consumers become stale"
VAULT_TOKEN="$(vault_root_token)"
kubectl -n vault exec deploy/vault -- \
  env VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=/vault/tls/ca.crt VAULT_TOKEN="$VAULT_TOKEN" \
  vault kv put secret/demo-app api_key=v3-audit-key db_password=v3-audit-pass
if ! wait_until 60 3 secret_rotated_in_cluster; then
  echo "demo-app-credentials did not update after Vault rotation" >&2
  exit 1
fi

echo "Deploying in-cluster k8s-secret-audit exporter"
kubectl apply -k deploy/kustomize
kubectl -n k8s-secret-audit wait --for=condition=Available deployment/k8s-secret-audit --timeout=180s

echo "Running in-cluster audit Job"
kubectl -n k8s-secret-audit delete job k8s-secret-audit --ignore-not-found --wait=true
kubectl apply -f deploy/kustomize/audit-job.yaml
if ! kubectl -n k8s-secret-audit wait --for=condition=complete job/k8s-secret-audit --timeout=180s; then
  echo "in-cluster audit Job did not complete" >&2
  kubectl -n k8s-secret-audit logs job/k8s-secret-audit >&2 || true
  kubectl -n k8s-secret-audit describe job/k8s-secret-audit >&2 || true
  exit 1
fi
kubectl -n k8s-secret-audit logs job/k8s-secret-audit > "$ROOT_DIR/audit.json"
python3 - "$ROOT_DIR/audit.json" <<'PY'
import json
import sys

report = json.loads(open(sys.argv[1], encoding="utf-8").read())
findings = report["findings"]

def matches(rule, needle):
    return [
        item
        for item in findings
        if item["rule_id"] == rule and needle in item["resource_name"]
    ]

def demo_app_findings():
    selected = []
    for item in findings:
        kind = item["resource_kind"]
        name = item["resource_name"]
        if kind in {"Deployment", "Pod", "Service"} and (
            name == "demo-app" or name.startswith("demo-app-")
        ):
            selected.append(item)
    return selected

errors = []
if not matches("SUBPATH_SECRET_MOUNT", "stale-subpath-app"):
    errors.append("SUBPATH_SECRET_MOUNT was not reported for stale-subpath-app")
if not matches("PROJECTED_SECRET_SUBPATH", "stale-projected-app"):
    errors.append("PROJECTED_SECRET_SUBPATH was not reported for stale-projected-app")
if not matches("ENV_SECRET_NO_RELOAD", "stale-env-app"):
    errors.append("ENV_SECRET_NO_RELOAD was not reported for stale-env-app")
if not matches("POD_STALE_AFTER_SECRET_UPDATE", "stale-env-app") and not matches(
    "POD_STALE_AFTER_SECRET_UPDATE", "stale-subpath-app"
):
    errors.append("POD_STALE_AFTER_SECRET_UPDATE was not reported")
mismatch = matches("CERT_ENDPOINT_MISMATCH", "stale-tls-app")
if not mismatch:
    errors.append("CERT_ENDPOINT_MISMATCH was not reported for stale-tls-app")
else:
    details = mismatch[0].get("details") or {}
    if details.get("served_serial") and details.get("expected_serial"):
        if details["served_serial"] == details["expected_serial"]:
            errors.append("stale-tls-app serials matched after renewal")
healthy = demo_app_findings()
if healthy:
    errors.append("healthy demo-app had findings: " + json.dumps(healthy))

if errors:
    for error in errors:
        print(error, file=sys.stderr)
    print(json.dumps(findings, indent=2), file=sys.stderr)
    sys.exit(1)

print("audit assertions passed")
print("findings_total=%d" % len(findings))
PY

python3 - "$ROOT_DIR/audit.json" "$ROOT_DIR/audit.sarif" <<'PY'
import json
import sys
from pathlib import Path

from secret_audit.models import Finding, ScanReport
from secret_audit.formatters import format_sarif

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
findings = [
    Finding(
        rule_id=item["rule_id"],
        severity=item["severity"],
        namespace=item["namespace"],
        resource_kind=item["resource_kind"],
        resource_name=item["resource_name"],
        secret_name=item["secret_name"],
        message=item["message"],
        remediation=item["remediation"],
        details=item.get("details") or {},
    )
    for item in report["findings"]
]
scan = ScanReport(
    scanned_at=report["scanned_at"],
    namespaces=report["namespaces"],
    findings=findings,
    cert_expiry_seconds=report.get("cert_expiry_seconds") or {},
)
Path(sys.argv[2]).write_text(format_sarif(scan), encoding="utf-8")
PY

echo "Checking in-cluster exporter /metrics"
METRICS="$(
  kubectl -n k8s-secret-audit exec deploy/k8s-secret-audit -- \
    python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9108/metrics').read().decode())"
)"
printf '%s\n' "$METRICS" | grep -q "k8s_secret_audit_findings_total" || {
  echo "metrics output did not include k8s_secret_audit_findings_total" >&2
  printf '%s\n' "$METRICS" >&2
  exit 1
}
printf '%s\n' "$METRICS" | grep -q "k8s_secret_audit_cert_expiry_seconds" || {
  echo "metrics output did not include k8s_secret_audit_cert_expiry_seconds" >&2
  exit 1
}
printf '%s\n' "$METRICS" | grep -q "k8s_secret_audit_last_scan_timestamp_seconds" || {
  echo "metrics output did not include k8s_secret_audit_last_scan_timestamp_seconds" >&2
  exit 1
}

HEALTH="$(
  kubectl -n k8s-secret-audit exec deploy/k8s-secret-audit -- \
    python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9108/healthz').read().decode())"
)"
if [[ "$HEALTH" != "ok" ]]; then
  echo "exporter /healthz did not return ok" >&2
  exit 1
fi

echo "Audit verification passed"
