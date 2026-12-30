# Kubernetes stale secret and certificate detector

`k8s-secret-audit` is a CLI and Prometheus exporter that finds workloads still using stale Secrets or TLS certificates after rotation. This repository also keeps the kind lab with cert-manager, Vault, and External Secrets Operator so you can watch a healthy reload path and a deliberately stale path on the same cluster.

## Why

Vault, External Secrets Operator, and cert-manager can rotate credentials and certificates on a timer. The process inside the pod often keeps the old value. A Secret mounted with `subPath` never updates. Environment variables stay frozen until the container restarts. An HTTPS server that loads `tls.crt` once at startup keeps serving the previous serial after the Secret changes. The Secret object looks current. The live workload does not.

`k8s-secret-audit` compares workload specs, Secret contents, and live TLS handshakes, then reports those stale consumers.

## Quickstart

```bash
python3 -m pip install -e .
k8s-secret-audit --namespace demo-app --skip-tls-probe
k8s-secret-audit --namespace demo-app --format sarif --output audit.sarif --skip-tls-probe
k8s-secret-audit --serve --host 0.0.0.0 --port 9108 --interval 30 --namespace demo-app --skip-tls-probe
```

Python 3.10 or newer is required. The CLI reads kubeconfig by default and uses in-cluster credentials when it runs as a Pod.

To probe TLS through a port-forward:

```bash
kubectl -n demo-app port-forward svc/demo-app 18443:8443
k8s-secret-audit --namespace demo-app \
  --tls-target demo-app/demo-app:8443=demo-app-tls@127.0.0.1:18443
```

`--tls-target` is repeatable. The format is `ns/svc:port=secret@host:port`.

## What it detects

| Rule | Severity | Condition |
| --- | --- | --- |
| `SUBPATH_SECRET_MOUNT` | high | A Secret volume is mounted with `subPath` or `subPathExpr`. kubelet does not refresh those mounts after rotation. |
| `ENV_SECRET_NO_RELOAD` | medium | A workload reads a Secret through `env[].valueFrom.secretKeyRef` or `envFrom[].secretRef` and has no reloader or content-hash annotation. |
| `CERT_ENDPOINT_MISMATCH` | critical | The certificate serial served by a TLS endpoint differs from the serial in the referenced `kubernetes.io/tls` Secret. |
| `CERT_EXPIRING_SOON` | high if 7 days or less, otherwise medium | A TLS Secret certificate is expired or expires within `--expiry-warn-days` (default 14). |

Reloader annotations that suppress `ENV_SECRET_NO_RELOAD`:

- `reloader.stakater.com/auto=true`
- `secret.reloader.stakater.com/reload`
- a ConfigMap or Secret checksum or hash annotation on the workload or pod template

## Example output

Table output produced by `format_table` for a report with the four rule types:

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

The same report as SARIF v2.1.0, showing the mismatch result from `format_sarif`:

```json
{
  "ruleId": "CERT_ENDPOINT_MISMATCH",
  "level": "error",
  "message": {
    "text": "Service demo-app/stale-tls-app:8443 serves certificate serial 1111, Secret demo-app-tls has serial 2222."
  },
  "logicalLocations": [
    {
      "name": "stale-tls-app",
      "fullyQualifiedName": "demo-app/Service/stale-tls-app",
      "kind": "service"
    }
  ]
}
```

A full SARIF document also includes `$schema`, `"version": "2.1.0"`, and `runs[0].tool.driver.rules` for every detector.

`--format json` emits the full `ScanReport`, including `cert_expiry_seconds`. `--fail-on high` exits 2 when any finding is high or critical.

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

## Architecture

```mermaid
flowchart LR
  Vault["Vault"]
  ESO["External Secrets Operator"]
  CM["cert-manager"]
  Creds["Secret demo-app-credentials"]
  TLS["Secret demo-app-tls"]
  Demo["demo-app"]
  StaleSub["stale-subpath-app"]
  StaleEnv["stale-env-app"]
  StaleTLS["stale-tls-app"]
  CLI["k8s-secret-audit"]
  Prom["Prometheus"]

  Vault -->|"KV v2"| ESO
  ESO --> Creds
  CM --> TLS
  Creds -->|"directory mount"| Demo
  TLS -->|"reload on accept"| Demo
  Creds -->|"subPath api_key"| StaleSub
  Creds -->|"envFrom"| StaleEnv
  TLS -->|"cached at startup"| StaleTLS
  CLI -->|"list Deployments, Pods, Secrets, Services"| Creds
  CLI -->|"TLS handshake"| Demo
  CLI -->|"TLS handshake"| StaleTLS
  CLI -->|"/metrics"| Prom
```

The healthy `demo-app` Deployment mounts `demo-app-credentials` as a directory at `/secrets` and reloads `/tls` when the certificate or key mtime changes. The stale fixtures cover the three failure modes the detectors look for.

## Kind lab

The lab still creates a single-node kind cluster named `secrets-lab`.

Prerequisites: Docker, kind, kubectl, helm 3, openssl, Python 3.10 or newer.

```bash
make up
make verify
make audit
make test
```

`make up` runs `scripts/setup.sh`. It installs cert-manager and External Secrets Operator, starts Vault in development mode, seeds `secret/demo-app`, and waits for `demo-app`.

`make verify` runs `scripts/verify-rotation.sh`. It renews `demo-app-tls`, rotates the Vault values, and checks that `demo-app` `/status` shows the new certificate hash and Secret fingerprint.

`make audit` runs `scripts/verify-audit.sh`. It loads `stale-tls-app:local`, applies `manifests/stale-fixtures/stale-workloads.yaml`, renews `demo-app-tls` again, then asserts:

- `SUBPATH_SECRET_MOUNT` for `stale-subpath-app`
- `ENV_SECRET_NO_RELOAD` for `stale-env-app`
- `CERT_ENDPOINT_MISMATCH` for `stale-tls-app`
- no workload findings for `demo-app`

It also starts the exporter and checks `/metrics`.

`make down` deletes the kind cluster.

## CLI flags

| Flag | Purpose |
| --- | --- |
| `--namespace` | Namespace to scan. Default is `default`. |
| `--all-namespaces` | Scan every namespace the credentials can list. |
| `--kubeconfig` | Path to a kubeconfig file. |
| `--expiry-warn-days` | Certificate warning window. Default 14. |
| `--tls-target` | Explicit probe address. Repeatable. |
| `--skip-tls-probe` | Skip live TLS handshakes. |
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
- TLS probes need a network path to the Service, or an explicit `--tls-target`. From a laptop, ClusterIP addresses usually need a port-forward.
- Probe TLS verification is disabled so lab certificates signed by a private CA can still be inspected. The check compares serial numbers.
- Certificate expiry parsing covers `kubernetes.io/tls` Secrets. The lab workload certificate lasts two hours, so `CERT_EXPIRING_SOON` is expected for `demo-app-tls`.
- Vault in the kind lab runs in development mode. The root token is a lab fixture.
- kubelet Secret volume sync can take up to the configured sync period. The rotation verification script waits for that delay. The stale TLS fixture ignores later file updates even after kubelet writes the new certificate.

## Roadmap

- Scan StatefulSets, DaemonSets, Jobs, and CronJobs.
- Compare mounted Secret file hashes inside running containers when RBAC allows exec.
- Publish a container image and a small set of Prometheus recording rules.
- Map Ingress and Gateway TLS listeners in addition to Services.
