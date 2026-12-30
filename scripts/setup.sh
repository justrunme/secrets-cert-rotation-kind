#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLUSTER_NAME="${CLUSTER_NAME:-secrets-lab}"
CERT_MANAGER_VERSION="${CERT_MANAGER_VERSION:-v1.22.0}"
ESO_CHART_VERSION="${ESO_CHART_VERSION:-3.0.0}"
VAULT_TOKEN="${VAULT_TOKEN:-lab-root-token}"
IMAGE_NAME="${IMAGE_NAME:-demo-app:local}"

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

echo "Creating namespaces and Vault"
kubectl apply -f manifests/namespace.yaml
kubectl apply -f manifests/vault/vault-dev.yaml
kubectl -n vault wait --for=condition=Available deployment/vault --timeout=180s
kubectl -n vault wait --for=condition=Ready pod -l app=vault --timeout=180s

echo "Seeding Vault KV secret secret/demo-app"
kubectl -n vault exec deploy/vault -- \
  env VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN="$VAULT_TOKEN" \
  vault kv put secret/demo-app api_key=v1-initial-key db_password=v1-initial-pass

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
kubectl apply -f manifests/external-secrets/external-secret.yaml
kubectl -n demo-app wait --for=condition=Ready certificate/demo-app-tls --timeout=180s
kubectl -n demo-app wait --for=condition=Ready secretstore/vault-backend --timeout=180s
kubectl -n demo-app wait --for=condition=Ready externalsecret/demo-app-credentials --timeout=180s
kubectl apply -f manifests/demo-app/deployment.yaml
kubectl -n demo-app wait --for=condition=Available deployment/demo-app --timeout=180s
kubectl -n demo-app wait --for=condition=Ready pod -l app=demo-app --timeout=180s

echo "Lab is ready"
kubectl -n demo-app get certificate,secretstore,externalsecret,pod
