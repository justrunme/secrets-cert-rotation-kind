#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER_NAME="${CLUSTER_NAME:-secrets-lab}"
STALE_IMAGE="${STALE_IMAGE:-stale-tls-app:local}"
WORKDIR="$(mktemp -d)"
DEMO_PF_PID=""
STALE_PF_PID=""
EXPORTER_PID=""

cleanup() {
  if [[ -n "${EXPORTER_PID}" ]]; then
    kill "${EXPORTER_PID}" >/dev/null 2>&1 || true
    wait "${EXPORTER_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${DEMO_PF_PID}" ]]; then
    kill "${DEMO_PF_PID}" >/dev/null 2>&1 || true
    wait "${DEMO_PF_PID}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${STALE_PF_PID}" ]]; then
    kill "${STALE_PF_PID}" >/dev/null 2>&1 || true
    wait "${STALE_PF_PID}" >/dev/null 2>&1 || true
  fi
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
need curl

if command -v k8s-secret-audit >/dev/null 2>&1; then
  AUDIT_BIN=(k8s-secret-audit)
else
  AUDIT_BIN=(python3 -m secret_audit)
fi

cd "$ROOT_DIR"
export PYTHONPATH="${ROOT_DIR}/src${PYTHONPATH:+:${PYTHONPATH}}"
kubectl config use-context "kind-${CLUSTER_NAME}" >/dev/null

b64decode() {
  python3 -c "import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))"
}

cert_serial() {
  kubectl -n demo-app get secret demo-app-tls -o jsonpath='{.data.tls\.crt}' \
    | b64decode \
    | openssl x509 -serial -noout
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

port_open() {
  local port="$1"
  python3 -c "import socket,sys; s=socket.socket(); s.settimeout(1); r=s.connect_ex(('127.0.0.1', int(sys.argv[1]))); s.close(); sys.exit(0 if r==0 else 1)" "$port"
}

probe_serial() {
  local port="$1"
  python3 - "$port" <<'PY'
import socket
import ssl
import sys
from cryptography import x509

port = int(sys.argv[1])
context = ssl.create_default_context()
context.check_hostname = False
context.verify_mode = ssl.CERT_NONE
with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
    with context.wrap_socket(sock, server_hostname="127.0.0.1") as wrapped:
        der = wrapped.getpeercert(binary_form=True)
cert = x509.load_der_x509_certificate(der)
print(format(cert.serial_number, "X"))
PY
}

secret_serial_hex() {
  kubectl -n demo-app get secret demo-app-tls -o jsonpath='{.data.tls\.crt}' \
    | b64decode \
    | openssl x509 -noout -serial \
    | awk -F= '{print toupper($2)}'
}

demo_serves_current_secret() {
  local served secret
  served="$(probe_serial 18443)" || return 1
  secret="$(secret_serial_hex)" || return 1
  [[ "$served" == "$secret" ]]
}

stale_serves_serial() {
  local expected="$1"
  local served
  served="$(probe_serial 18444)" || return 1
  [[ "$served" == "$expected" ]]
}

echo "Building ${STALE_IMAGE}"
docker build -t "$STALE_IMAGE" stale-app
kind load docker-image "$STALE_IMAGE" --name "$CLUSTER_NAME"

echo "Deploying stale workload fixtures"
kubectl apply -f manifests/stale-fixtures/stale-workloads.yaml
kubectl -n demo-app wait --for=condition=Available deployment/stale-subpath-app --timeout=180s
kubectl -n demo-app wait --for=condition=Available deployment/stale-env-app --timeout=180s
kubectl -n demo-app wait --for=condition=Available deployment/stale-tls-app --timeout=180s
kubectl -n demo-app wait --for=condition=Ready pod -l app=stale-tls-app --timeout=180s

echo "Recording certificate serial before the audit renewal"
INITIAL_SERIAL="$(cert_serial)"
INITIAL_SERIAL_HEX="$(secret_serial_hex)"
echo "initial_serial=${INITIAL_SERIAL}"

kubectl -n demo-app port-forward svc/demo-app 18443:8443 >/tmp/demo-app-pf.log 2>&1 &
DEMO_PF_PID="$!"
kubectl -n demo-app port-forward svc/stale-tls-app 18444:8443 >/tmp/stale-tls-pf.log 2>&1 &
STALE_PF_PID="$!"

if ! wait_until 30 1 port_open 18443; then
  echo "port-forward for demo-app did not become ready" >&2
  cat /tmp/demo-app-pf.log >&2 || true
  exit 1
fi
if ! wait_until 30 1 port_open 18444; then
  echo "port-forward for stale-tls-app did not become ready" >&2
  cat /tmp/stale-tls-pf.log >&2 || true
  exit 1
fi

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
NEW_SERIAL_HEX="$(secret_serial_hex)"
echo "renewed_serial=${NEW_SERIAL}"

# Port-forwards can drop while pods remount Secrets. Restart them before probing.
kill "${DEMO_PF_PID}" >/dev/null 2>&1 || true
wait "${DEMO_PF_PID}" >/dev/null 2>&1 || true
kill "${STALE_PF_PID}" >/dev/null 2>&1 || true
wait "${STALE_PF_PID}" >/dev/null 2>&1 || true
kubectl -n demo-app port-forward svc/demo-app 18443:8443 >/tmp/demo-app-pf.log 2>&1 &
DEMO_PF_PID="$!"
kubectl -n demo-app port-forward svc/stale-tls-app 18444:8443 >/tmp/stale-tls-pf.log 2>&1 &
STALE_PF_PID="$!"
if ! wait_until 30 1 port_open 18443; then
  echo "port-forward for demo-app did not become ready after renewal" >&2
  exit 1
fi
if ! wait_until 30 1 port_open 18444; then
  echo "port-forward for stale-tls-app did not become ready after renewal" >&2
  exit 1
fi

if ! wait_until 120 3 demo_serves_current_secret; then
  echo "demo-app did not serve the renewed certificate serial" >&2
  exit 1
fi
if ! wait_until 30 2 stale_serves_serial "$INITIAL_SERIAL_HEX"; then
  echo "stale-tls-app did not keep serving the pre-renewal serial" >&2
  echo "served=$(probe_serial 18444 || true) expected_old=${INITIAL_SERIAL_HEX} secret_now=${NEW_SERIAL_HEX}" >&2
  exit 1
fi

AUDIT_ARGS=(
  --namespace demo-app
  --tls-target "demo-app/demo-app:8443=demo-app-tls@127.0.0.1:18443"
  --tls-target "demo-app/stale-tls-app:8443=demo-app-tls@127.0.0.1:18444"
)

echo "Running k8s-secret-audit table, json, and sarif reports"
"${AUDIT_BIN[@]}" "${AUDIT_ARGS[@]}" --format table --output "$WORKDIR/audit.table"
"${AUDIT_BIN[@]}" "${AUDIT_ARGS[@]}" --format json --output "$WORKDIR/audit.json"
"${AUDIT_BIN[@]}" "${AUDIT_ARGS[@]}" --format sarif --output "$ROOT_DIR/audit.sarif"
cat "$WORKDIR/audit.table"

python3 - "$WORKDIR/audit.json" "$ROOT_DIR/audit.sarif" <<'PY'
import json
import sys

report = json.loads(open(sys.argv[1], encoding="utf-8").read())
sarif = json.loads(open(sys.argv[2], encoding="utf-8").read())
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
if not matches("ENV_SECRET_NO_RELOAD", "stale-env-app"):
    errors.append("ENV_SECRET_NO_RELOAD was not reported for stale-env-app")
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

if sarif.get("version") != "2.1.0":
    errors.append("SARIF version is not 2.1.0")
if not sarif.get("runs"):
    errors.append("SARIF runs array is empty")

if errors:
    for error in errors:
        print(error, file=sys.stderr)
    print(json.dumps(findings, indent=2), file=sys.stderr)
    sys.exit(1)

print("audit assertions passed")
print("findings_total=%d" % len(findings))
PY

echo "Starting k8s-secret-audit exporter on port 9108"
"${AUDIT_BIN[@]}" "${AUDIT_ARGS[@]}" --serve --host 127.0.0.1 --port 9108 --interval 30 \
  >/tmp/k8s-secret-audit-exporter.log 2>&1 &
EXPORTER_PID="$!"

exporter_ready() {
  curl -fsS "http://127.0.0.1:9108/healthz" | grep -qx ok
}

if ! wait_until 40 1 exporter_ready; then
  echo "exporter /healthz did not become ready" >&2
  cat /tmp/k8s-secret-audit-exporter.log >&2 || true
  exit 1
fi

METRICS="$(curl -fsS "http://127.0.0.1:9108/metrics")"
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

kill "${EXPORTER_PID}" >/dev/null 2>&1 || true
wait "${EXPORTER_PID}" >/dev/null 2>&1 || true
EXPORTER_PID=""

echo "Audit verification passed"
