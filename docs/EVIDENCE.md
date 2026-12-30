# Evidence

This file records GitHub Actions CI results from 2026-12-30.

## Run details

- Date: 2026-12-30
- Environment: GitHub Actions ubuntu-latest, kind single-node Kubernetes cluster, cert-manager, HashiCorp Vault 1.17 (dev mode), External Secrets Operator
- CI run URL: https://github.com/justrunme/secrets-cert-rotation-kind/actions/runs/52791918768

## Jobs

- unit: success (11 passed in 1.38s)
- e2e: success

## Unit and manifest tests

Command:

```bash
python -m pytest tests/ -q
```

Output:

```
11 passed in 1.38s
```

## Kind cluster setup

The e2e job status was success. Setup command output was not included in the verified log excerpt.

Command:

```bash
bash scripts/setup.sh
```

## Rotation verification

Command:

```bash
bash scripts/verify-rotation.sh
```

Output:

```
initial_serial=serial=539F8B52DCA7AE15BB7C1309377A5D8B7CD7C9EE
renewed_serial=serial=61CC29602753B617D85F4CB64DCD81EE88E7C838
secret_hash_old=d18fff6d7ded797b25221b98072896ccba2c80b959edda8f654a65d33d142120
secret_hash_new=aa709dc179726fa228a8401323e68dc1bd39159726c3260877c5ff412ed58bc0
certificate serial: serial=539F8B52DCA7AE15BB7C1309377A5D8B7CD7C9EE -> serial=61CC29602753B617D85F4CB64DCD81EE88E7C838
secret fingerprint: 6a2c7e33fe7e2f53997ccb964e965a5f281e144f8b0b27b4f46cb07ab64aec7e -> 445e25886842d10f2d3e3f4126f8ccd36f0c09bdfc62ab06dc3fc143498b4fe6
```

## Scope

Vault runs in dev mode with a lab token and cert-manager uses an internal self-signed CA. Production deployments require HA Vault with Kubernetes auth and an external PKI or ACME issuer.

## v0.1.0 verification

This section records the verified GitHub Actions CI results for v0.1.0 from 2026-12-30.

- Release / PR: v0.1.0 (PR #1: https://github.com/justrunme/secrets-cert-rotation-kind/pull/1)
- Date: 2026-12-30
- Environment: GitHub Actions ubuntu-latest, kind single-node cluster, cert-manager, Vault 1.17 (dev mode), External Secrets Operator, k8s-secret-audit v0.1.0
- CI Run URL: https://github.com/justrunme/secrets-cert-rotation-kind/actions/runs/52807755314

### Jobs

- unit: success (21 passed in 2.83s)
- e2e: success (5m43s)

### Live kind stale secret and certificate audit findings

Command: `scripts/verify-audit.sh`

- critical CERT_ENDPOINT_MISMATCH on Service demo-app/stale-tls-app:8443 (served serial 772C92A118CEEBF1405FC667D4D309C070143A99 vs Secret demo-app-tls serial 1B61810D317878AFC9934A6C45E8D07A015DCB6A)
- high CERT_EXPIRING_SOON on Secret demo-app/demo-app-tls (0.1 days remaining on 2h lab cert)
- high SUBPATH_SECRET_MOUNT on Deployment demo-app/stale-subpath-app (/secrets/api_key)
- medium ENV_SECRET_NO_RELOAD on Deployment demo-app/stale-env-app
- Healthy Deployment demo-app: 0 findings
- SARIF v2.1.0 artifact audit-sarif uploaded (1858 bytes)
- Prometheus --serve /metrics endpoint verified with k8s_secret_audit_findings_total

### Scope note

Verified on a single-node kind cluster with Vault dev mode and internal self-signed CA; TLS probing from outside the cluster used --tls-target port-forward mappings.

## v0.2.0

v0.2.0 CI output is not recorded in this file yet. Record the real GitHub Actions results after that workflow has run. Do not treat the v0.1.0 numbers above as v0.2.0 evidence.
