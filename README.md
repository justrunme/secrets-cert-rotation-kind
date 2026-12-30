# Kubernetes secrets and certificate rotation lab

This repository is a local kind lab for secret injection, secret rotation, and TLS certificate issuance. HashiCorp Vault stores application credentials. External Secrets Operator copies those credentials into a Kubernetes Secret. cert-manager issues and renews the workload certificate. A small demo service mounts both secrets and reports fingerprints.

## Architecture

```mermaid
flowchart LR
  Vault["Vault dev mode"]
  ESO["External Secrets Operator"]
  CM["cert-manager"]
  CA["internal CA"]
  Creds["Secret demo-app-credentials"]
  TLS["Secret demo-app-tls"]
  App["demo-app"]

  Vault -->|"KV v2 secret/demo-app"| ESO
  ESO -->|"refresh every 10s"| Creds
  CM --> CA
  CA -->|"Certificate demo-app-tls"| TLS
  Creds -->|"mount /secrets"| App
  TLS -->|"mount /tls"| App
```

Vault runs in development mode in the `vault` namespace. The SecretStore in `demo-app` authenticates with the lab root token and reads KV v2 at mount `secret`. External Secrets Operator writes `api_key` and `db_password` into `demo-app-credentials`.

cert-manager uses a self-signed ClusterIssuer to create an internal CA Certificate in the `cert-manager` namespace. The `internal-ca-issuer` ClusterIssuer then signs the `demo-app-tls` Certificate. That certificate lasts two hours and is marked for renewal one hour before expiry.

The demo app serves HTTP on port 8080 and HTTPS on port 8443. `GET /status` reads `/tls/tls.crt` and the files under `/secrets` on every request and returns the current certificate hash, certificate expiry, secret key names, and a SHA-256 fingerprint of the mounted secret files. Raw secret values stay out of that response.

## Prerequisites

- Docker
- kind v0.33 or compatible
- kubectl
- helm 3
- openssl
- Python 3.9 or newer
- make

Install the Python test dependencies with `python3 -m pip install -r requirements-dev.txt`.

## Quickstart

```bash
make up
make verify
make test
```

`make up` creates the kind cluster if needed, builds `demo-app:local`, installs cert-manager v1.22.0 and External Secrets Operator chart 3.0.0, starts Vault, seeds `secret/demo-app`, and waits until the Certificate, ExternalSecret, and demo-app pod are Ready.

`make down` deletes the kind cluster. `make clean` also removes the local demo-app image and pytest cache.

## Verification

`make verify` talks to the live cluster and checks both rotation paths.

1. Record the current `demo-app-tls` serial number and the `secret_fingerprint_sha256` value from `/status`.
2. Renew the certificate with `cmctl renew`. The script installs `cmctl` when it is missing. If that install fails, it deletes the TLS Secret so cert-manager issues a new CertificateRequest. Wait until the Certificate is Ready, then wait until the `demo-app-tls` Secret serial differs from the initial serial. After that, poll up to 120 seconds for `/status` `tls_cert_sha256` to match the new Secret, which covers kubelet Secret volume sync. Verify the new certificate against the internal CA.
3. Write new values to Vault at `secret/demo-app`. Wait up to 45 seconds for External Secrets Operator to update the Kubernetes Secret, then poll up to 120 seconds for the mounted fingerprint in `/status` to change. Confirm that `/status` still omits the raw secret values.

The script prints a verification summary with the old and new serial numbers and fingerprints.

Unit tests in `tests/test_manifests.py` parse every YAML file under `manifests/` and `kind/`, check the demo-app security context, Certificate lifetime fields, ExternalSecret refresh interval, and the `/status` response from `app/server.py`.

## Known limits

- Vault runs in development mode. Storage is in memory, and a Vault pod restart wipes the seeded secret.
- The Vault root token is stored in a Kubernetes Secret named `vault-token`. That arrangement is for this lab only.
- The cluster is a single kind node. There is no control plane redundancy.
- Certificates chain to a lab CA. Clients outside the cluster do not trust that CA by default.
- Mounted Secret files update after kubelet refreshes the volume. Kubelet uses a default sync period of 60 seconds, so the verification script waits up to 120 seconds for the new certificate hash and secret fingerprint to appear in the pod.
- The workload certificate lifetime is two hours so the renewBefore setting is easy to inspect. Verification still triggers renewal directly.
- GitHub Actions runs the full kind path on `ubuntu-latest`. Local runs need a working Docker daemon.
