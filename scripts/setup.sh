#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER_NAME="${CLUSTER_NAME:-secrets-lab}"
CERT_MANAGER_VERSION="${CERT_MANAGER_VERSION:-v1.22.0}"
ESO_CHART_VERSION="${ESO_CHART_VERSION:-3.0.0}"
IMAGE_NAME="${IMAGE_NAME:-demo-app:local}"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

need docker
need kind
need kubectl
need helm
need openssl
need python3

cd "$ROOT_DIR"

if ! kind get clusters 2>/dev/null | grep -qx "$CLUSTER_NAME"; then
  kind create cluster --name "$CLUSTER_NAME" --config kind/cluster.yaml
else
  echo "kind cluster ${CLUSTER_NAME} already exists"
fi

kubectl cluster-info --context "kind-${CLUSTER_NAME}" >/dev/null
kubectl config use-context "kind-${CLUSTER_NAME}" >/dev/null

echo "Building ${IMAGE_NAME}"
docker build -t "$IMAGE_NAME" app
kind load docker-image "$IMAGE_NAME" --name "$CLUSTER_NAME"

echo "Installing cert-manager ${CERT_MANAGER_VERSION}"
kubectl apply -f "https://github.com/cert-manager/cert-manager/releases/download/${CERT_MANAGER_VERSION}/cert-manager.yaml"
kubectl -n cert-manager wait --for=condition=Available deployment --all --timeout=180s
kubectl -n cert-manager wait --for=condition=Ready pod -l app.kubernetes.io/instance=cert-manager --timeout=180s

echo "Installing External Secrets Operator chart ${ESO_CHART_VERSION}"
helm repo add external-secrets https://charts.external-secrets.io >/dev/null 2>&1 || true
helm repo update external-secrets
helm upgrade --install external-secrets external-secrets/external-secrets \
  --namespace external-secrets \
  --create-namespace \
  --version "$ESO_CHART_VERSION" \
  --set installCRDs=true \
  --wait \
  --timeout 5m
kubectl -n external-secrets wait --for=condition=Available deployment --all --timeout=180s

echo "Creating namespaces"
kubectl apply -f manifests/namespace.yaml

echo "Generating Vault CA and server certificate"
openssl genrsa -out "$WORKDIR/ca.key" 2048
openssl req -x509 -new -nodes -key "$WORKDIR/ca.key" -sha256 -days 365 \
  -subj "/CN=secrets-lab-vault-ca" -out "$WORKDIR/ca.crt"
openssl genrsa -out "$WORKDIR/tls.key" 2048
cat > "$WORKDIR/server.cnf" <<'EOF'
[req]
distinguished_name = req_distinguished_name
req_extensions = v3_req
prompt = no

[req_distinguished_name]
CN = vault.vault.svc

[v3_req]
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[alt_names]
DNS.1 = vault
DNS.2 = vault.vault.svc
DNS.3 = vault.vault.svc.cluster.local
DNS.4 = localhost
IP.1 = 127.0.0.1
EOF
openssl req -new -key "$WORKDIR/tls.key" -out "$WORKDIR/tls.csr" -config "$WORKDIR/server.cnf"
openssl x509 -req -in "$WORKDIR/tls.csr" -CA "$WORKDIR/ca.crt" -CAkey "$WORKDIR/ca.key" \
  -CAcreateserial -out "$WORKDIR/tls.crt" -days 365 -sha256 \
  -extfile "$WORKDIR/server.cnf" -extensions v3_req

kubectl -n vault create secret generic vault-tls \
  --from-file=tls.crt="$WORKDIR/tls.crt" \
  --from-file=tls.key="$WORKDIR/tls.key" \
  --from-file=ca.crt="$WORKDIR/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "Deploying Vault with TLS and file storage"
kubectl apply -f manifests/vault/vault-tls.yaml

echo "Waiting for the Vault pod to start"
deadline=$((SECONDS + 180))
until kubectl -n vault get pod -l app=vault -o jsonpath='{.items[0].status.containerStatuses[0].started}' 2>/dev/null | grep -qx true; do
  if (( SECONDS >= deadline )); then
    echo "Vault pod did not start" >&2
    kubectl -n vault get pods >&2 || true
    kubectl -n vault describe pod -l app=vault >&2 || true
    exit 1
  fi
  sleep 2
done

vault_exec() {
  kubectl -n vault exec deploy/vault -- \
    env VAULT_ADDR=https://127.0.0.1:8200 VAULT_CACERT=/vault/tls/ca.crt "$@"
}

echo "Initializing and unsealing Vault"
INIT_JSON="$WORKDIR/vault-init.json"
status_deadline=$((SECONDS + 60))
until vault_exec vault status -format=json > "$WORKDIR/vault-status.json" 2>/dev/null || [[ -s "$WORKDIR/vault-status.json" ]]; do
  if (( SECONDS >= status_deadline )); then
    echo "Vault status did not become readable" >&2
    kubectl -n vault logs deploy/vault >&2 || true
    exit 1
  fi
  sleep 2
done
initialized="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("initialized", False))' "$WORKDIR/vault-status.json")"

if [[ "$initialized" != "True" && "$initialized" != "true" ]]; then
  vault_exec vault operator init -key-shares=1 -key-threshold=1 -format=json > "$INIT_JSON"
  UNSEAL_KEY="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["unseal_keys_b64"][0])' "$INIT_JSON")"
  ROOT_TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["root_token"])' "$INIT_JSON")"
  kubectl -n vault create secret generic vault-init \
    --from-literal=unseal-key="$UNSEAL_KEY" \
    --from-literal=root-token="$ROOT_TOKEN" \
    --dry-run=client -o yaml | kubectl apply -f -
else
  UNSEAL_KEY="$(kubectl -n vault get secret vault-init -o jsonpath='{.data.unseal-key}' | python3 -c 'import base64,sys; print(base64.b64decode(sys.stdin.read()).decode())')"
  ROOT_TOKEN="$(kubectl -n vault get secret vault-init -o jsonpath='{.data.root-token}' | python3 -c 'import base64,sys; print(base64.b64decode(sys.stdin.read()).decode())')"
fi

vault_exec vault operator unseal "$UNSEAL_KEY" >/dev/null || true
kubectl -n vault wait --for=condition=Available deployment/vault --timeout=180s
kubectl -n vault wait --for=condition=Ready pod -l app=vault --timeout=180s

echo "Enabling KV v2 at secret/ and seeding demo-app"
vault_exec env VAULT_TOKEN="$ROOT_TOKEN" vault secrets enable -path=secret kv-v2 >/dev/null 2>&1 || true
vault_exec env VAULT_TOKEN="$ROOT_TOKEN" \
  vault kv put secret/demo-app api_key=v1-initial-key db_password=v1-initial-pass

kubectl -n demo-app create secret generic vault-ca \
  --from-file=ca.crt="$WORKDIR/ca.crt" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n demo-app create secret generic vault-token \
  --from-literal=token="$ROOT_TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -

echo "Applying cert-manager issuers and waiting for the internal CA"
if ! kubectl apply -f manifests/cert-manager/issuers.yaml; then
  kubectl -n cert-manager wait --for=condition=Ready pod -l app.kubernetes.io/instance=cert-manager --timeout=120s
  kubectl apply -f manifests/cert-manager/issuers.yaml
fi
kubectl -n cert-manager wait --for=condition=Ready certificate/internal-ca --timeout=180s
kubectl wait --for=condition=Ready clusterissuer/selfsigned-bootstrap --timeout=120s
kubectl wait --for=condition=Ready clusterissuer/internal-ca-issuer --timeout=120s

echo "Applying workload certificate, SecretStore, ExternalSecret, and demo-app"
kubectl apply -f manifests/cert-manager/workload-cert.yaml
kubectl apply -f manifests/external-secrets/secret-store.yaml
kubectl -n demo-app create secret generic vault-token \
  --from-literal=token="$ROOT_TOKEN" \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f manifests/external-secrets/external-secret.yaml
kubectl -n demo-app wait --for=condition=Ready certificate/demo-app-tls --timeout=180s
kubectl -n demo-app wait --for=condition=Ready secretstore/vault-backend --timeout=180s
kubectl -n demo-app wait --for=condition=Ready externalsecret/demo-app-credentials --timeout=180s
kubectl apply -f manifests/demo-app/deployment.yaml
kubectl -n demo-app wait --for=condition=Available deployment/demo-app --timeout=180s
kubectl -n demo-app wait --for=condition=Ready pod -l app=demo-app --timeout=180s

echo "Lab is ready"
kubectl -n demo-app get certificate,secretstore,externalsecret,pod
