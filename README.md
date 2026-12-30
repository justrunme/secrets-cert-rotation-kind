# Kubernetes stale secret and certificate detector

`k8s-secret-audit` v0.2.0 is a CLI, in-cluster Job, and Prometheus exporter that finds workloads still using stale Secrets or TLS certificates after rotation. This repository also keeps the kind lab with cert-manager, TLS Vault, and External Secrets Operator so you can watch a healthy reload path and a deliberately stale path on the same cluster.

## Why

Vault, External Secrets Operator, and cert-manager can rotate credentials and certificates on a timer. The process inside the pod often keeps the old value. A Secret mounted with `subPath` never updates. The same is true for a projected Secret volume mounted with `subPath`. Environment variables stay frozen until the container restarts. An HTTPS server that loads `tls.crt` once at startup keeps serving the previous serial after the Secret changes. A Secrets Store CSI volume does not refresh unless rotation is enabled. The Secret object looks current. The live workload does not.

`k8s-secret-audit` compares workload specs, Secret timestamps, Secret contents, and live TLS handshakes, then reports those stale consumers.

## Quickstart

```bash
python3 -m pip install -e .
k8s-secret-audit --namespace demo-app --skip-tls-probe
k8s-secret-audit --serve --port 9108 --interval 30 --namespace demo-app --skip-tls-probe
```

Python 3.10 or newer is required. The CLI reads kubeconfig by default and uses in-cluster credentials when `KUBERNETES_SERVICE_HOST` is set or `--in-cluster` is passed.

When the scanner runs inside the cluster it discovers Service DNS names of the form `<svc>.<ns>.svc.cluster.local:<port>` for Services backed by pods that mount `kubernetes.io/tls` Secrets. Port-forward is not required for that path.

For an out-of-cluster probe, pass an explicit target:

```bash
k8s-secret-audit --namespace demo-app \
  --tls-target demo-app/demo-app:8443=demo-app-tls@127.0.0.1:18443
```

`--tls-target` is repeatable. The format is `ns/svc:port=secret@host:port`.

## What it detects

| Rule | Severity | Condition |
| --- | --- | --- |
| `SUBPATH_SECRET_MOUNT` | high | A Secret volume is mounted with `subPath` or `subPathExpr`. kubelet does not refresh those mounts after rotation. |
| `PROJECTED_SECRET_SUBPATH` | high | A projected volume that includes a Secret source is mounted with `subPath` or `subPathExpr`. Directory projected mounts without `subPath` are not flagged. |
| `ENV_SECRET_NO_RELOAD` | medium | A workload reads a Secret through `env[].valueFrom.secretKeyRef` or `envFrom[].secretRef` and has no reloader or content-hash annotation. |
| `POD_STALE_AFTER_SECRET_UPDATE` | high | A pod that consumes a Secret through env, envFrom, or subPath started before the Secret last update timestamp. |
| `CSI_SECRET_NO_AUTOROTATION` | medium | A `secrets-store.csi.k8s.io` volume is mounted without `secrets-store.csi.k8s.io/autorotation=true` or a reloader annotation. |
| `CERT_ENDPOINT_MISMATCH` | critical | The certificate serial served by a TLS endpoint differs from the serial in the referenced `kubernetes.io/tls` Secret. |
| `CERT_EXPIRING_SOON` | high if 7 days or less, otherwise medium | A TLS Secret certificate is expired or expires within `--expiry-warn-days` (default 14). |

Secret update time is taken from `metadata.annotations["secret-audit/updated-at"]` when present, otherwise from the latest `managedFields[].time`, otherwise from `creationTimestamp`. The Secret `resourceVersion` is recorded on stale-pod findings.

Reload annotations that suppress `ENV_SECRET_NO_RELOAD`:

- `reloader.stakater.com/auto=true`
- `secret.reloader.stakater.com/reload`
- `wave.pusher.com/update-on-config-change=true`
- Helm checksum annotations `checksum/secret` and `checksum/config`

## Example output

Table output for a report with the original four rule types:

```
k8s-secret-audit scan at 2026-12-30T17:42:11Z
namespaces: demo-app

SEVERITY  RULE                    NAMESPACE  KIND        NAME               SECRET                MESSAGE
--------  ----------------------  ---------  ----------  -----------------  --------------------  -------
critical  CERT_ENDPOINT_MISMATCH  demo-app   Service     stale-tls-app      demo-app-tls          Service demo-app/stale-tls-app:8443 serves certificate serial 1111, Secret demo-app-tls has serial 2222.
high      CERT_EXPIRING_SOON      demo-app   Secret      demo-app-tls       demo-app-tls          TLS Secret demo-app/demo-app-tls serial 2222 expires soon.
high      SUBPATH_SECRET_MOUNT    demo-app   Deployment  stale-subpath-app  demo-app-credentials  Deployment demo-app/stale-subpath-app mounts Secret demo-app-credentials at /secrets/api_key with subPath.
medium    ENV_SECRET_NO_RELOAD    demo-app   Deployment  stale-env-app      demo-app-credentials  Deployment demo-app/stale-env-app reads Secret demo-app-credentials through environment variables and has no reloader annotation.

summary: critical=1 high=2 medium=1 low=0 total=4
```

`--format json` emits the full `ScanReport`, including `cert_expiry_seconds`. `--format sarif` emits SARIF v2.1.0. `--fail-on high` exits 2 when any finding is high or critical.

`--emit-events` creates Warning Kubernetes Events on affected resources for critical and high findings. If RBAC denies Event creation, the scan still completes and prints a warning.

## Prometheus exporter

```bash
k8s-secret-audit --serve --host 0.0.0.0 --port 9108 --interval 30 --all-namespaces
```

- `GET /healthz` returns `ok`
- `GET /metrics` exposes:
  - `k8s_secret_audit_findings_total{rule,severity,namespace}`
  - `k8s_secret_audit_cert_expiry_seconds{namespace,secret}`
  - `k8s_secret_audit_last_scan_timestamp_seconds`

The exporter rescans on `--interval` in a background thread.

## Container image

The repository Dockerfile builds a non-root `python:3.12-slim` image with entrypoint `k8s-secret-audit`. CI publishes `ghcr.io/<owner>/k8s-secret-audit` on pushes to `main` and on `v*` tags.

```bash
docker build -t k8s-secret-audit:local .
```

## In-cluster install

Kustomize:

```bash
kubectl apply -k deploy/kustomize
kubectl apply -f deploy/kustomize/audit-job.yaml
```

Helm:

```bash
helm upgrade --install k8s-secret-audit charts/k8s-secret-audit \
  --namespace k8s-secret-audit \
  --create-namespace
```

The Deployment runs as a non-root user with a read-only root filesystem, serves `/metrics` on port 9108, and carries Prometheus scrape annotations. RBAC is read-only `get` and `list` on pods, deployments, secrets, services, and certificates. Namespace `get` and `list` are included so `--all-namespaces` can enumerate scan targets. Event `create` and `patch` are optional and only needed for `--emit-events`.

## Architecture

```mermaid
flowchart LR
  Vault["Vault TLS file storage"]
  ESO["External Secrets Operator"]
  CM["cert-manager"]
  Creds["Secret demo-app-credentials"]
  TLS["Secret demo-app-tls"]
  Demo["demo-app"]
  StaleSub["stale-subpath-app"]
  StaleProj["stale-projected-app"]
  StaleEnv["stale-env-app"]
  StaleTLS["stale-tls-app"]
  Job["k8s-secret-audit Job"]
  Exp["k8s-secret-audit Deployment"]
  Prom["Prometheus"]

  Vault -->|"KV v2 over HTTPS"| ESO
  ESO --> Creds
  CM --> TLS
  Creds -->|"directory mount"| Demo
  TLS -->|"reload on accept"| Demo
  Creds -->|"subPath api_key"| StaleSub
  Creds -->|"projected subPath"| StaleProj
  Creds -->|"envFrom"| StaleEnv
  TLS -->|"cached at startup"| StaleTLS
  Job -->|"list workloads and Secrets"| Creds
  Job -->|"TLS handshake via Service DNS"| Demo
  Job -->|"TLS handshake via Service DNS"| StaleTLS
  Exp -->|"/metrics"| Prom
```

The healthy `demo-app` Deployment mounts `demo-app-credentials` as a directory at `/secrets` and reloads `/tls` when the certificate or key mtime changes. The stale fixtures cover subPath, projected subPath, envFrom, and cached TLS.

## Kind lab

The lab creates a multi-node kind cluster named `secrets-lab` with one control-plane node and two workers.

Prerequisites: Docker, kind, kubectl, helm 3, openssl, Python 3.10 or newer.

```bash
make up
make verify
make audit
make test
```

`make up` runs `scripts/setup.sh`. It installs cert-manager and External Secrets Operator, generates a Vault CA and server certificate, starts Vault with TLS and file storage, initializes and unseals Vault, enables KV v2 at `secret/`, seeds `secret/demo-app`, and waits for `demo-app`.

`make verify` runs `scripts/verify-rotation.sh`. It renews `demo-app-tls`, rotates the Vault values over HTTPS, and checks that `demo-app` `/status` shows the new certificate hash and Secret fingerprint.

`make audit` runs `scripts/verify-audit.sh`. It loads `k8s-secret-audit:local` and `stale-tls-app:local`, applies the stale fixtures, renews `demo-app-tls`, rotates the Vault Secret, then runs the auditor as an in-cluster Job with the read-only ServiceAccount. TLS probing uses Service DNS. The script asserts:

- `SUBPATH_SECRET_MOUNT` for `stale-subpath-app`
- `PROJECTED_SECRET_SUBPATH` for `stale-projected-app`
- `ENV_SECRET_NO_RELOAD` for `stale-env-app`
- `POD_STALE_AFTER_SECRET_UPDATE` after the Vault rotation
- `CERT_ENDPOINT_MISMATCH` for `stale-tls-app`
- no workload findings for `demo-app`

It also checks the in-cluster Deployment `/metrics` endpoint.

`make down` deletes the kind cluster.

## CLI flags

| Flag | Purpose |
| --- | --- |
| `--namespace` | Namespace to scan. Default is `default`. |
| `--all-namespaces` | Scan every namespace the credentials can list. |
| `--kubeconfig` | Path to a kubeconfig file. |
| `--in-cluster` | Force in-cluster credentials. Auto-detected from `KUBERNETES_SERVICE_HOST`. |
| `--expiry-warn-days` | Certificate warning window. Default 14. |
| `--tls-target` | Explicit probe address. Repeatable. |
| `--skip-tls-probe` | Skip live TLS handshakes. |
| `--emit-events` | Emit Warning Events for critical and high findings. |
| `--format` | `table`, `json`, or `sarif`. Default `table`. |
| `--output` | Write the report to a file. |
| `--fail-on` | Exit 2 on findings at this severity or higher. |
| `--serve` | Run the Prometheus exporter. |
| `--host` | Exporter bind address. Default `0.0.0.0`. |
| `--port` | Exporter port. Default 9108. |
| `--interval` | Exporter rescan interval in seconds. Default 30. |

## Known limits

- The scanner reads Deployments, Pods that are not owned by a ReplicaSet, Secrets, Services, and cert-manager `Certificate` objects when that CRD exists. StatefulSets, DaemonSets, Jobs, and CronJobs are out of scope for this release.
- `subPath` detection is based on the live spec. It does not exec into the container to compare file contents.
- Environment detection reports missing reload annotations. It cannot prove that a process rereads `os.environ` after a restart.
- `POD_STALE_AFTER_SECRET_UPDATE` compares pod start time with Secret timestamps. A controller that rewrites a Secret without changing `managedFields` time or the `secret-audit/updated-at` annotation can hide a rotation.
- CSI detection reads the volume driver and workload annotations. It does not list SecretProviderClass objects, so a class-level rotation setting is not inspected.
- Out-of-cluster TLS probes still need `--tls-target` or another path to the Service. In-cluster scans use cluster DNS.
- Probe TLS verification is disabled so lab certificates signed by a private CA can still be inspected. The check compares serial numbers.
- Certificate expiry parsing covers `kubernetes.io/tls` Secrets. The lab workload certificate lasts two hours, so `CERT_EXPIRING_SOON` is expected for `demo-app-tls`.
- Vault in the kind lab uses file storage, a generated root token, and a lab CA. That is enough to exercise TLS and rotation. It is not an HA production Vault deployment.
- kubelet Secret volume sync can take up to the configured sync period. The rotation verification script waits for that delay. The stale TLS fixture ignores later file updates even after kubelet writes the new certificate.

## Roadmap

- Scan StatefulSets, DaemonSets, Jobs, and CronJobs.
- Compare mounted Secret file hashes inside running containers when RBAC allows exec.
- Map Ingress and Gateway TLS listeners in addition to Services.
- Publish Prometheus recording rules for the exporter metrics.
