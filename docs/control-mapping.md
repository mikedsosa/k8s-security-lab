# Control mapping

Each lab rule mapped to the Kubernetes Pod Security Standards (PSS), the CIS Kubernetes Benchmark (section 5, Policies) and the NSA/CISA Kubernetes Hardening Guide. CIS references use recommendation titles rather than numbers because numbering shifts between benchmark versions; confirm against the version you are assessing.

Sources:
- Kubernetes Pod Security Standards: https://kubernetes.io/docs/concepts/security/pod-security-standards/
- CIS Kubernetes Benchmark: https://www.cisecurity.org/benchmark/kubernetes
- NSA/CISA Kubernetes Hardening Guide (v1.2, August 2022): https://media.defense.gov/2022/Aug/29/2003066362/-1/-1/0/CTR_KUBERNETES_HARDENING_GUIDANCE_1.2_20220829.PDF

| Rule | Check | PSS | CIS Kubernetes Benchmark (title) | NSA/CISA guide section |
|---|---|---|---|---|
| KSL-001 | Privileged container | Baseline: Privileged Containers | Minimize the admission of privileged containers | Pod security: Hardening container environments |
| KSL-002 | hostNetwork, hostPID, hostIPC | Baseline: Host Namespaces | Minimize the admission of containers wishing to share the host process ID / IPC / network namespace | Pod security: Pod security enforcement |
| KSL-003 | hostPath volume | Baseline: HostPath Volumes | Minimize the admission of HostPath volumes | Pod security: Pod security enforcement |
| KSL-004 | hostPort | Baseline: Host Ports | Minimize the admission of containers which use HostPorts | Network separation and hardening |
| KSL-005 | Added capabilities | Restricted: Capabilities (baseline also limits the add list) | Minimize the admission of containers with added capabilities (v1.8 to v1.11; merged into 'Minimize the admission of containers with capabilities assigned' from v1.12) | Pod security: Hardening container environments |
| KSL-010 | allowPrivilegeEscalation | Restricted: Privilege Escalation | Minimize the admission of containers with allowPrivilegeEscalation | Pod security: "Non-root" containers and "rootless" container engines |
| KSL-011 | runAsNonRoot | Restricted: Running as Non-root | Minimize the admission of root containers | Pod security: "Non-root" containers and "rootless" container engines |
| KSL-012 | runAsUser 0 | Restricted: Running as Non-root user | Minimize the admission of root containers | Pod security: "Non-root" containers and "rootless" container engines |
| KSL-013 | seccompProfile | Restricted: Seccomp | Ensure that the seccomp profile is set to docker/default (RuntimeDefault) in your pod definitions | Pod security: Hardening container environments |
| KSL-014 | Drop ALL capabilities | Restricted: Capabilities | Minimize the admission of containers with capabilities assigned | Pod security: Hardening container environments |
| KSL-015 | Volume types | Restricted: Volume Types | - | Pod security: Pod security enforcement |
| KSL-020 | readOnlyRootFilesystem | not in PSS | - | Pod security: Immutable container file systems |
| KSL-021 | CPU and memory limits | not in PSS | - | Network separation and hardening: Resource policies |
| KSL-022 | Image digest pinning | not in PSS | - | Pod security: Building secure container images |
| KSL-023 | Token auto-mount | not in PSS | Ensure that Service Account Tokens are only mounted where necessary | Pod security: Protecting Pod service account tokens |
| KSL-024 | Default ServiceAccount | not in PSS | Ensure that default service accounts are not actively used | Authentication and authorization |
| KSL-025 | Literal secret in env | not in PSS | Prefer using secrets as files over secrets as environment variables | Secrets |
| KSL-026 | Default namespace | not in PSS | The default namespace should not be used | Network separation and hardening: Namespaces |
| KSL-030 | RBAC wildcards | - | Minimize wildcard use in Roles and ClusterRoles | Authentication and authorization |
| KSL-031 | cluster-admin binding | - | Ensure that the cluster-admin role is only used where required | Authentication and authorization |
| KSL-032 | Secrets read access | - | Minimize access to secrets | Authentication and authorization |
| KSL-033 | nodes/proxy | - | Minimize access to the proxy sub-resource of nodes (present since v1.7) | Authentication and authorization |
| KSL-034 | escalate, bind, impersonate | - | Limit use of the Bind, Impersonate and Escalate permissions in the Kubernetes cluster | Authentication and authorization |
| KSL-035 | pods/exec, pods/attach | - | - (see Kubernetes RBAC good practices) | Authentication and authorization |
| KSL-036 | Anonymous / all-authenticated bindings | - | - (see API server anonymous-auth recommendations) | Authentication and authorization |
| KSL-040 | PSA enforce=restricted label | Enforced through Pod Security Admission | Ensure that the cluster has at least one active policy control mechanism in place | Pod security: Pod security enforcement |
| KSL-041 | Default-deny NetworkPolicy | - | Ensure that all Namespaces have Network Policies defined | Network separation and hardening: Network policies |
| KSL-042 | Allow-all NetworkPolicy rule | - | Ensure that all Namespaces have Network Policies defined | Network separation and hardening: Network policies |
| KSL-050 | Dockerfile runs as root | - | - | Pod security: "Non-root" containers and "rootless" container engines |
| KSL-051 | Unpinned base image | - | - | Pod security: Building secure container images |
| KSL-052 | Remote ADD | - | - | Pod security: Building secure container images |
| KSL-053 | Secret in ENV/ARG | - | - | Pod security: Building secure container images |
| AUD-001..007 | Audit-log detections | - | Logging recommendations (control plane section) | Audit logging and threat detection |

Note: the lab also treats `get` on pods/exec and pods/attach as risky (KSL-035, AUD-003), because WebSocket exec and attach connections are opened with a GET upgrade request, which maps to the `get` verb. Since Kubernetes 1.35, the AuthorizePodWebsocketUpgradeCreatePermission feature gate (on by default, locked on in 1.38) also requires `create` for these requests, so `get` alone is not enough on those versions. Confirm the behavior for your cluster version.

---

[Back to README](../README.md) | [Architecture](architecture.md) | [Threat model](threat-model.md) | Control mapping | [Runbook](runbook.md)
