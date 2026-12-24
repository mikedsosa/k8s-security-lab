# Kubernetes and Container Security Lab (offline)

A hands-on, fully offline lab for hardening Kubernetes workloads and detecting attacks against a cluster. It pairs intentionally misconfigured ("before") manifests with hardened ("after") versions, a policy-as-code validator that tells them apart, Dockerfile checks, and detections over Kubernetes API server audit logs. Everything runs with Python and PyYAML. No cluster, container runtime, cloud account or network access is needed.

## Problem

Kubernetes defaults favor getting things running over keeping them contained. A single manifest can hand a container the node (privileged, hostPID, hostPath of `/`), and a single RBAC rule can hand an identity the cluster (wildcards, cluster-admin, nodes/proxy, impersonate). Teams need two things: a way to catch those mistakes before they ship, and a way to spot abuse in the audit log when something slips through.

## Start here (about 5 minutes)

1. Read the [threat model](docs/threat-model.md) for the ten threats the lab covers and which controls address each one.
2. Compare `manifests/insecure/` with `manifests/hardened/` side by side.
3. Run the commands under [Usage](#usage) and check the output against [Results](#results).
4. Follow the [runbook](docs/runbook.md) to see how each detection would be triaged and contained.

## Approach

| Layer | What the lab does | Where |
|---|---|---|
| Prevent (pull request) | 28 manifest rules covering the Pod Security Standards `restricted` profile, RBAC least privilege, ServiceAccount token hygiene, NetworkPolicy default deny and extra hardening | `src/k8slab/manifest_audit.py` |
| Prevent (image build) | 4 Dockerfile rules: non-root USER, digest-pinned base, no remote ADD, no secrets in ENV/ARG | `src/k8slab/dockerfile_audit.py` |
| Prevent (cluster) | Namespace labels for Pod Security Admission `enforce: restricted`, default-deny NetworkPolicies, scoped RBAC | `manifests/hardened/` |
| Detect (runtime) | 7 audit-log detections: nodes/proxy, risky pod creation, exec/attach, cluster-admin binding, cluster-wide Secrets list, anonymous access, forbidden-request bursts | `src/k8slab/audit_detect.py` |
| Respond | Triage questions and containment steps per detection | `docs/runbook.md` |

Supporting docs:
- [docs/architecture.md](docs/architecture.md) - Mermaid diagrams of the lab and where each control sits in a delivery pipeline
- [docs/threat-model.md](docs/threat-model.md) - STRIDE-style threats, preventive and detective controls, residual risk
- [docs/control-mapping.md](docs/control-mapping.md) - every rule mapped to the Pod Security Standards, CIS Kubernetes Benchmark and NSA/CISA Kubernetes Hardening Guide
- [docs/runbook.md](docs/runbook.md) - running the checks, fixing findings, responding to detections, optional live kind cluster

## Repository layout

```
manifests/insecure/     before state: privileged DaemonSet, root web app in default ns, wildcard RBAC, allow-all NetworkPolicy
manifests/hardened/     after state: PSA restricted namespace, per-workload ServiceAccounts, scoped RBAC, default deny + explicit allows
containers/             insecure and hardened Dockerfiles
audit-logs/synthetic/   generated audit events (benign baseline + attack-style sequence) and expected alerts
scripts/                deterministic synthetic audit log generator
cluster/                OPTIONAL kind cluster config and API server audit policy (not run in this repo's verification)
src/k8slab/             the checkers and CLI
tests/                  pytest suite
results/                captured output from the verification run
```

## Setup (offline)

Requires Python 3.10 or later and PyYAML. pytest is only needed for the test suite. Installing the dependencies needs package access once; after that, every check runs without network access, a cluster or a container runtime.

```bash
python3 -m pip install -e ".[test]"
# or, without installing the package:
export PYTHONPATH=src
```

## Usage

```bash
k8slab manifests manifests/insecure            # findings, exit code 1
k8slab manifests manifests/hardened            # 0 findings, exit code 0
k8slab dockerfile containers/insecure/Dockerfile containers/hardened/Dockerfile
k8slab audit-log audit-logs/synthetic/events.jsonl
k8slab manifests --json path/to/your/manifests # JSON for CI
python3 -m pytest -q
```

(Without installing, use `python3 -m k8slab` in place of `k8slab`.)

Exit codes: `manifests` and `dockerfile` return 1 when there are findings and 0 when clean. `audit-log` returns 1 when any alert fires and 0 otherwise. That makes each command usable as a CI gate, which is how [.github/workflows/ci.yml](.github/workflows/ci.yml) uses them.

## Results

Observed on the build machine with Python 3.13.5, PyYAML 6.0.3 and pytest 9.2.0. Full output is in [results/](results/).

| Check | Command | Observed |
|---|---|---|
| Test suite | `python3 -m pytest -v` | 103 passed, 0 failed |
| Insecure manifests | `k8slab manifests manifests/insecure` | 53 findings across all 28 manifest rules (critical 3, high 21, medium 20, low 9), exit 1 |
| Hardened manifests | `k8slab manifests manifests/hardened` | 0 findings, exit 0 |
| Insecure Dockerfile | `k8slab dockerfile containers/insecure/Dockerfile` | 4 findings (KSL-050 to 053) |
| Hardened Dockerfile | `k8slab dockerfile containers/hardened/Dockerfile` | 0 findings |
| Synthetic audit log | `k8slab audit-log audit-logs/synthetic/events.jsonl` | 7 alerts, one per detection, matching `expected.json` exactly; 0 alerts on the benign baseline |

Sample of the insecure-manifest output:

```
KSL-001 [critical] DaemonSet lab-insecure/node-debug-agent: container 'agent' privileged: true
KSL-002 [high] DaemonSet lab-insecure/node-debug-agent: hostNetwork: true
KSL-002 [high] DaemonSet lab-insecure/node-debug-agent: hostPID: true
KSL-002 [high] DaemonSet lab-insecure/node-debug-agent: hostIPC: true
```

Synthetic audit-log output:

```
AUD-005 [high] 2026-01-05T14:06:40.040000Z system:serviceaccount:lab-insecure:report-export: list secrets cluster-wide -> 200 (auditID 00000000-0000-4000-8000-000000000019)
AUD-001 [high] 2026-01-05T14:07:00.040000Z system:serviceaccount:lab-insecure:report-export: get /api/v1/nodes/lab-worker-1/proxy/pods -> 200 (auditID 00000000-0000-4000-8000-000000000020)
AUD-002 [high] 2026-01-05T14:07:30.040000Z system:serviceaccount:lab-insecure:report-export: pod lab-insecure/debug-node hostPID, hostPath:root, privileged:debug -> 201 (auditID 00000000-0000-4000-8000-000000000021)
AUD-003 [medium] 2026-01-05T14:08:00.040000Z system:serviceaccount:lab-insecure:report-export: exec into lab-insecure/web-0 -> 101 (auditID 00000000-0000-4000-8000-000000000022)
AUD-004 [critical] 2026-01-05T14:08:30.040000Z system:serviceaccount:lab-insecure:report-export: create clusterrolebindings/lab-backup-operator roleRef=cluster-admin -> 201 (auditID 00000000-0000-4000-8000-000000000023)
AUD-006 [critical] 2026-01-05T14:09:00.040000Z system:anonymous: get /api/v1/nodes -> 200 (auditID 00000000-0000-4000-8000-000000000024)
AUD-007 [medium] 2026-01-05T14:05:16.040000Z system:serviceaccount:lab-insecure:web: 5 forbidden requests within 60s (auditID 00000000-0000-4000-8000-000000000017)

7 alert(s)
```

What the tests check:
- every manifest rule fires on the insecure set, and the hardened set has zero findings
- each pod-security rule in isolation, by mutating one field of a known-good pod (22 cases), across Deployment, StatefulSet, DaemonSet, Job and CronJob shapes and init containers
- RBAC rules, bindings, Pod Security Admission labels, split ingress and egress deny policies, and allow-all NetworkPolicy rules
- tuning cases that must not fire: NET_BIND_SERVICE, secretKeyRef, `*_FILE` env pointers, named Secret access, ServiceAccount-level token opt-out, namespaced Secret lists, allowlisted controllers, health endpoints, RequestReceived duplicates, and slow forbidden requests
- detections match the synthetic ground truth exactly, and the generator is deterministic
- CLI exit codes for every command, and the committed output in `results/` still matches what the current code prints
- relative links in the README and docs resolve, every doc links back to the README, and no doc uses em or en dashes

Two false positives surfaced while building this and were fixed with regression tests: a `DB_PASSWORD_FILE` path pointer was flagged as a literal secret, and a forbidden list of Secrets in one namespace was first generated without its namespace and read as cluster-wide.

## Limitations

- Results come from synthetic data and sample manifests. Detection thresholds (5 forbidden requests in 60 seconds) and allowlists need tuning against real cluster traffic.
- Image references in the hardened manifests and Dockerfile are placeholders (`registry.example.internal`, all-zero digests). Replace them with your own digest-pinned images.
- The validator is a teaching tool, not a replacement for Pod Security Admission or a full policy engine (Kyverno, OPA Gatekeeper, kube-linter). It checks what is in the files and does not resolve Helm templates or Kustomize overlays.
- The optional kind cluster config and live steps in the runbook have not been run in this repo's verification; the build machine has no container runtime.
- API server audit logs do not show direct kubelet calls that bypass the API server, so AUD-001 covers only the nodes/proxy path.

## Continuous integration

[.github/workflows/ci.yml](.github/workflows/ci.yml) runs on every push and pull request on Python 3.10, 3.12 and 3.13. It installs the package, runs the full pytest suite, runs each CLI check and asserts its exit code, and regenerates the synthetic audit log to confirm it is byte-for-byte deterministic.

## License

Code is MIT ([LICENSE](LICENSE)). Documentation and checklists are CC BY 4.0 ([LICENSE-docs.md](LICENSE-docs.md)).
