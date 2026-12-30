#!/usr/bin/env bash
set -euo pipefail

CLUSTER_NAME="${CLUSTER_NAME:-secrets-lab}"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

vault_root_token() {
  kubectl -n vault get secret vault-init -o jsonpath='{.data.root-token}' \
    | python3 -c 'import base64,sys; print(base64.b64decode(sys.stdin.read()).decode())'
}

VAULT_TOKEN="${VAULT_TOKEN:-$(vault_root_token)}"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

need kubectl
need openssl
need python3

kubectl config use-context "kind-${CLUSTER_NAME}" >/dev/null

b64decode() {
  python3 -c "import base64,sys; sys.stdout.buffer.write(base64.b64decode(sys.stdin.read()))"
}

cert_serial() {
  kubectl -n demo-app get secret demo-app-tls -o jsonpath='{.data.tls\.crt}' \
    | b64decode \
    | openssl x509 -serial -noout
}

secret_cert_sha256() {
  kubectl -n demo-app get secret demo-app-tls -o jsonpath='{.data.tls\.crt}' \
    | b64decode \
    | openssl dgst -sha256 | awk '{print $NF}'
}

write_pem_from_secret() {
  local namespace="$1"
  local secret="$2"
  local dest="$3"
  kubectl -n "$namespace" get secret "$secret" -o jsonpath='{.data.tls\.crt}' \
    | b64decode > "$dest"
}

app_status() {
  kubectl -n demo-app exec deploy/demo-app -- \
    python3 -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8080/status').read().decode())"
}

status_field() {
  local json="$1"
  local field="$2"
  python3 -c "import json,sys; print(json.loads(sys.argv[1])[sys.argv[2]])" "$json" "$field"
}

secret_data_hash() {
  kubectl -n demo-app get secret demo-app-credentials -o jsonpath='{.data}' \
    | openssl dgst -sha256 | awk '{print $NF}'
}

assert_no_raw_secrets() {
  local payload="$1"
  shift
  local value
  for value in "$@"; do
    if printf '%s' "$payload" | grep -F -q -- "$value"; then
      echo "raw secret value leaked in /status response" >&2
      exit 1
    fi
  done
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
  # Fallback: delete the issued Secret so cert-manager creates a new CertificateRequest.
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

fingerprint_updated() {
  local payload current
  payload="$(app_status)" || return 1
  current="$(status_field "$payload" secret_fingerprint_sha256)"
  [[ "$current" != "$INITIAL_FINGERPRINT" ]]
}

cert_hash_updated() {
  local payload current secret_sha
  kubectl -n demo-app get secret demo-app-tls >/dev/null 2>&1 || return 1
  secret_sha="$(secret_cert_sha256)" || return 1
  payload="$(app_status)" || return 1
  current="$(status_field "$payload" tls_cert_sha256)"
  [[ "$current" == "$secret_sha" || "$current" != "$INITIAL_CERT_SHA" ]]
}

dump_cert_diagnostics() {
  echo "certificate volume sync diagnostics" >&2
  kubectl -n demo-app get secret demo-app-tls -o wide >&2 || true
  kubectl -n demo-app get certificate demo-app-tls -o wide >&2 || true
  kubectl -n demo-app get certificaterequest >&2 || true
  echo "demo-app /status:" >&2
  app_status >&2 || echo "failed to read demo-app /status" >&2
}

echo "Recording initial certificate serial and secret fingerprint"
INITIAL_SERIAL="$(cert_serial)"
INITIAL_STATUS="$(app_status)"
INITIAL_FINGERPRINT="$(status_field "$INITIAL_STATUS" secret_fingerprint_sha256)"
INITIAL_SECRET_HASH="$(secret_data_hash)"
INITIAL_NOT_AFTER="$(status_field "$INITIAL_STATUS" tls_cert_not_after)"
INITIAL_CERT_SHA="$(status_field "$INITIAL_STATUS" tls_cert_sha256)"

assert_no_raw_secrets "$INITIAL_STATUS" \
  "v1-initial-key" "v1-initial-pass" "v2-rotated-key" "v2-rotated-pass"

echo "Triggering certificate renewal"
echo "initial_serial=${INITIAL_SERIAL}"
renew_certificate
kubectl -n demo-app wait --for=condition=Ready certificate/demo-app-tls --timeout=180s
if ! wait_until 120 3 certificate_renewed; then
  echo "certificate serial did not change after renewal" >&2
  dump_cert_diagnostics
  exit 1
fi
NEW_SERIAL="$(cert_serial)"
echo "renewed_serial=${NEW_SERIAL}"
kubectl -n demo-app wait --for=condition=Ready pod -l app=demo-app --timeout=180s
if ! wait_until 120 3 cert_hash_updated; then
  echo "demo-app /status certificate hash did not change after renewal" >&2
  dump_cert_diagnostics
  exit 1
fi

write_pem_from_secret cert-manager internal-ca-tls "$WORKDIR/ca.crt"
write_pem_from_secret demo-app demo-app-tls "$WORKDIR/tls.crt"
openssl verify -CAfile "$WORKDIR/ca.crt" "$WORKDIR/tls.crt"

if [[ "$NEW_SERIAL" == "$INITIAL_SERIAL" ]]; then
  echo "expected a new certificate serial" >&2
  exit 1
fi

echo "Rotating Vault secret secret/demo-app"
kubectl -n vault exec deploy/vault -- \
  env VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=/vault/tls/ca.crt VAULT_TOKEN="$VAULT_TOKEN" \
  vault kv put secret/demo-app api_key=v2-rotated-key db_password=v2-rotated-pass

if ! wait_until 45 3 secret_rotated_in_cluster; then
  echo "demo-app-credentials did not update within 45s" >&2
  exit 1
fi
NEW_SECRET_HASH="$(secret_data_hash)"
echo "secret_hash_old=${INITIAL_SECRET_HASH}"
echo "secret_hash_new=${NEW_SECRET_HASH}"
if ! wait_until 120 3 fingerprint_updated; then
  echo "demo-app /status fingerprint did not change within 120s" >&2
  echo "demo-app /status:" >&2
  app_status >&2 || echo "failed to read demo-app /status" >&2
  kubectl -n demo-app get secret demo-app-credentials -o wide >&2 || true
  exit 1
fi

FINAL_STATUS="$(app_status)"
FINAL_FINGERPRINT="$(status_field "$FINAL_STATUS" secret_fingerprint_sha256)"
FINAL_CERT_SHA="$(status_field "$FINAL_STATUS" tls_cert_sha256)"
FINAL_NOT_AFTER="$(status_field "$FINAL_STATUS" tls_cert_not_after)"
FINAL_KEYS="$(status_field "$FINAL_STATUS" secret_keys_present)"

assert_no_raw_secrets "$FINAL_STATUS" \
  "v1-initial-key" "v1-initial-pass" "v2-rotated-key" "v2-rotated-pass"

if [[ "$FINAL_FINGERPRINT" == "$INITIAL_FINGERPRINT" ]]; then
  echo "secret fingerprint did not change" >&2
  exit 1
fi

cat <<EOF
Verification summary
====================
cluster:                 kind-${CLUSTER_NAME}
certificate serial:      ${INITIAL_SERIAL} -> ${NEW_SERIAL}
certificate sha256:      ${INITIAL_CERT_SHA} -> ${FINAL_CERT_SHA}
certificate not_after:   ${INITIAL_NOT_AFTER} -> ${FINAL_NOT_AFTER}
ca verification:         openssl verify succeeded against internal-ca-tls
secret fingerprint:      ${INITIAL_FINGERPRINT} -> ${FINAL_FINGERPRINT}
secret keys present:     ${FINAL_KEYS}
raw secret values:       absent from /status
result:                  pass
EOF
