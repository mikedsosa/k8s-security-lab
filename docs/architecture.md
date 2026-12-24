# Architecture

The lab is three offline checkers plus the sample data they run against. Nothing needs a cluster, a container runtime or network access.

```mermaid
flowchart LR
  subgraph Inputs
    M1[manifests/insecure<br/>before state]
    M2[manifests/hardened<br/>after state]
    D[containers/*/Dockerfile]
    G[scripts/generate_synthetic_audit.py] --> L[audit-logs/synthetic<br/>events.jsonl + expected.json]
  end
  subgraph k8slab[k8slab Python package]
    MA[manifest_audit<br/>KSL-001..042]
    DA[dockerfile_audit<br/>KSL-050..053]
    AD[audit_detect<br/>AUD-001..007]
  end
  M1 --> MA
  M2 --> MA
  D --> DA
  L --> AD
  MA --> F[Findings<br/>text or JSON, exit 1 on findings]
  DA --> F
  AD --> A[Alerts<br/>text or JSON]
  F --> CI[pytest suite / CI gate]
  A --> CI
  A --> RB[docs/runbook.md<br/>triage and response]
```

## Where each control sits in a real pipeline

```mermaid
flowchart LR
  Dev[Developer commit] --> PR[PR checks<br/>k8slab manifests + dockerfile]
  PR --> Build[Image build<br/>digest-pinned base, non-root USER]
  Build --> Deploy[kubectl / GitOps apply]
  Deploy --> PSA[Pod Security Admission<br/>namespace label enforce=restricted]
  PSA --> Run[Running workloads<br/>default-deny NetworkPolicy, scoped RBAC]
  Run --> Audit[API server audit log<br/>cluster/audit-policy.yaml]
  Audit --> Detect[k8slab audit-log<br/>AUD detections]
  Detect --> IR[Runbook response]
```

The static checks shift problems left so they fail a pull request. Pod Security Admission is the in-cluster backstop for the Pod Security Standards controls. The audit-log detections cover what static checks cannot see: what identities actually did at runtime.

## Optional local cluster

`cluster/kind-config.yaml` and `cluster/audit-policy.yaml` describe a local kind cluster with audit logging turned on. They were not run as part of this repo's verification (the build machine has no container runtime). See the [runbook](runbook.md#4-optional-live-local-cluster-not-part-of-the-offline-verification) for the optional steps.

---

[Back to README](../README.md) | Architecture | [Threat model](threat-model.md) | [Control mapping](control-mapping.md) | [Runbook](runbook.md)
