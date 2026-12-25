# redhat-showcase

Red Hat-native OpenShift reference platform (**OrderFlow**) paired with a live **OpenShift Namespace Compliance Auditor (`oc-audit`)** — built 100% on **UBI 9**, **`restricted-v3`** (`hostUsers: false`), zero-trust **`NetworkPolicy`**, **Kustomize**, and **Tekton CI/CD**.

```mermaid
flowchart LR
    User["HTTPS Client"] --> R1["Route: orderflow (edge TLS + Redirect)"]
    User --> R2["Route: oc-audit (edge TLS + Redirect)"]
    R1 --> API["orderflow-api x2 (UBI 9, restricted-v3, RO rootfs, PDB, HPA)"]
    WK["orderflow-worker (UBI 9, restricted-v3, RO rootfs)"] -->|"HTTP POST /internal/process"| API
    R2 --> AUD["oc-audit (read-only SA, scores live namespace)"]
    AUD -.->|"Role: get/list only"| API
    CI["Tekton: clone -> test -> build -> smoke-test"] --> API
    CI --> WK
    CI --> AUD
```

## Components
- [`orderflow/`](orderflow/) — Go/Python-free lightweight UBI 9 order-processing API + background worker with `/healthz`, `/readyz`, `/metrics`, graceful `SIGTERM`, and unit tests.
- [`oc-audit/`](oc-audit/) — Namespace compliance auditor scoring deployments, services, routes, PDBs, and NetworkPolicies against Red Hat OpenShift security best practices, with copy-paste remediation patches.
- [`tekton/`](tekton/) — OpenShift Pipelines (`tekton.dev/v1`) CI/CD with fail-fast test gating and smoke tests.

## Quickstart (Any OpenShift 4.x Cluster)
```bash
# 1. Deploy OrderFlow + oc-audit (requires only namespace-level RBAC)
oc apply -k orderflow/k8s/
oc apply -k oc-audit/k8s/

# 2. Verify server-side admission without creating resources
oc apply -k orderflow/k8s/ --dry-run=server
oc apply -k oc-audit/k8s/ --dry-run=server

# 3. Verify both HTTPS Routes
curl -sf "https://$(oc get route orderflow-api -o jsonpath='{.spec.host}')/healthz"
curl -sf "https://$(oc get route oc-audit -o jsonpath='{.spec.host}')/healthz"
```

## Security Posture
| Control | `orderflow-api` | `orderflow-worker` | `oc-audit` |
| --- | --- | --- | --- |
| Base image | `ubi9/python-311` | `ubi9/python-311` | `ubi9/python-311` |
| SCC | `restricted-v3` (`hostUsers: false`) | `restricted-v3` (`hostUsers: false`) | `restricted-v3` (`hostUsers: false`) |
| Root filesystem | `readOnlyRootFilesystem: true` | `readOnlyRootFilesystem: true` | `readOnlyRootFilesystem: true` |
| Capabilities | `drop: [ALL]` | `drop: [ALL]` | `drop: [ALL]` |
| SA token | `automountServiceAccountToken: false` | `automountServiceAccountToken: false` | Dedicated read-only `Role` |
| Route TLS | `edge` + `Redirect` | none (internal only) | `edge` + `Redirect` |
