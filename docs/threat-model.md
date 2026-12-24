# Threat model

Scope: one Kubernetes cluster running a small web and API app plus a nightly batch job, as described by `manifests/`. Method: STRIDE-style walk through the trust boundaries, then map each threat to a preventive control (static check or admission) and a detective control (audit-log detection).

## Assets
- Cluster control plane (API server, etcd contents including Secrets)
- Worker nodes and the kubelet API
- Application workloads and their data
- ServiceAccount tokens and RBAC bindings

## Trust boundaries
1. User or CI pipeline -> API server (authentication and RBAC)
2. Pod -> node (container isolation: securityContext, Pod Security Standards)
3. Pod -> pod and pod -> outside world (NetworkPolicy)
4. Pod -> API server (mounted ServiceAccount token)
5. Image registry -> cluster (supply chain)

## Threats and controls

| # | Threat (STRIDE) | Example in this lab | Preventive control | Detective control |
|---|---|---|---|---|
| T1 | Elevation of privilege: container to node | `node-debug-agent` is privileged with hostPID and a hostPath of / | KSL-001, 002, 003, 005, 010, 012; PSA enforce=restricted (KSL-040) | AUD-002 |
| T2 | Elevation of privilege: RBAC abuse | wildcard ClusterRole, cluster-admin binding, impersonate | KSL-030, 031, 034 | AUD-004 |
| T3 | Information disclosure: Secrets read | ClusterRole with list/watch on secrets | KSL-032; secrets as files (KSL-025) | AUD-005 |
| T4 | Elevation of privilege: kubelet API via nodes/proxy | `node-metrics-reader` grants nodes/proxy | KSL-033 | AUD-001 |
| T5 | Spoofing: stolen ServiceAccount token | tokens auto-mounted into every pod | KSL-023, 024; projected short-lived token for the one pod that needs it | AUD-007 (permission probing) |
| T6 | Spoofing: anonymous access | binding to system:anonymous | KSL-036 | AUD-006 |
| T7 | Tampering: interactive changes in running pods | support role can exec | KSL-035; writable root filesystem (KSL-020) | AUD-003 |
| T8 | Lateral movement and exfiltration over the network | allow-all NetworkPolicy, no default deny | KSL-041, 042 | out of scope (needs CNI flow logs) |
| T9 | Tampering: supply chain | `:latest` tags, remote ADD, secrets in image layers | KSL-022, 050-053 | out of scope (needs registry or admission signature checks) |
| T10 | Denial of service: noisy neighbor | no CPU or memory limits | KSL-021 | out of scope (needs metrics) |

## Assumptions and residual risk
- The control plane itself is assumed hardened (API server flags, etcd encryption, node OS). Those are out of scope here.
- Static checks only see what is in the repo. Anything applied by hand bypasses them, which is why PSA enforcement and audit detections are layered behind them.
- Audit detections depend on the audit policy. If pods and bindings are not logged at Request level, AUD-002 and AUD-004 go blind.
- Direct calls to the kubelet on port 10250 that do not go through the API server do not appear in API server audit logs, so AUD-001 only covers the nodes/proxy path.
- Detections are tested against synthetic data only. Thresholds and allowlists need tuning against real cluster traffic.

---

[Back to README](../README.md) | [Architecture](architecture.md) | Threat model | [Control mapping](control-mapping.md) | [Runbook](runbook.md)
