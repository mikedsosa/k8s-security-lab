# Operator runbook

For a platform or security engineer running the lab checks and responding to its detections.

## 1. Run the checks (offline)

```bash
python3 -m pip install -e ".[test]"        # or: pip install pyyaml pytest
k8slab manifests manifests/hardened          # expect: 0 findings, exit 0
k8slab manifests manifests/insecure          # expect: findings, exit 1
k8slab dockerfile containers/*/Dockerfile
k8slab audit-log audit-logs/synthetic/events.jsonl
python3 -m pytest -q
```

Use `--json` for machine-readable output. Exit code 1 means findings or alerts, so the commands work as a CI gate.

## 2. Fixing manifest findings

| Finding | Fix |
|---|---|
| KSL-001 to 015 | Start from the pattern in `manifests/hardened/workloads.yaml`: pod-level runAsNonRoot, numeric runAsUser, seccompProfile RuntimeDefault; container-level allowPrivilegeEscalation false, capabilities drop ALL. Remove host namespaces, hostPath and hostPort. If a workload truly needs node access (for example a CNI or log agent), isolate it in its own namespace with a documented exception and an owner. |
| KSL-020 | Set readOnlyRootFilesystem true and mount an emptyDir for paths the app writes (for example /tmp). |
| KSL-021 | Set CPU and memory limits from observed usage. |
| KSL-022 | Pin images by digest (`image@sha256:...`). Let your update tooling bump digests. |
| KSL-023, 024 | One ServiceAccount per workload with automountServiceAccountToken false. If the pod calls the API, mount a projected token with an audience and expirationSeconds. |
| KSL-025 | Mount the Secret as a file or use secretKeyRef. Rotate any credential that was ever committed. |
| KSL-030 to 036 | Replace wildcards with explicit verbs and resources, use namespaced Roles, add resourceNames for Secrets, and remove nodes/proxy, escalate, bind, impersonate and exec unless there is a named owner and a reason. Never bind system:anonymous or system:authenticated. |
| KSL-040 | Label the namespace `pod-security.kubernetes.io/enforce: restricted` (start with warn and audit labels to see what would break). |
| KSL-041, 042 | Apply a default-deny policy for Ingress and Egress, then add narrow allows (DNS, app-to-app on named ports). |

## 3. Responding to detections

General first steps for any alert:
1. Record the auditID, user, source IP, user agent and timestamp.
2. Decide whether the identity is a human, a ServiceAccount or anonymous.
3. Look for other events from the same identity in the 30 minutes before and after.
4. If a ServiceAccount token is suspected stolen, identify the pod that owns it.

| Detection | Likely meaning | Triage questions | Containment |
|---|---|---|---|
| AUD-001 nodes/proxy | Direct kubelet API access (pod listing, possibly exec) through the API server | Is this a known monitoring agent? Which node? | Remove nodes/proxy from the role. Review kubelet access on the node. |
| AUD-002 risky pod created | Possible container breakout attempt or an unreviewed debug pod | Who created it? Was the namespace missing PSA enforcement? | Delete the pod, cordon the node if it ran, label the namespace enforce=restricted. |
| AUD-003 exec/attach | Hands-on-keyboard activity in a container | Was there a change ticket? Which command (requestURI)? | Remove exec rights from the role, capture the pod for forensics before deleting. |
| AUD-004 cluster-admin binding | Persistence or privilege escalation | Was the creator expected to manage RBAC? | Delete the binding, revoke the creator's access, review all bindings created by that identity. |
| AUD-005 cluster-wide secrets list | Credential harvesting | Did the request succeed (code 200)? | Revoke the identity, rotate Secrets it could read, fix the role (KSL-032). |
| AUD-006 anonymous allowed | Unauthenticated access to the API | Which binding grants it? | Remove the binding (KSL-036). Confirm anonymous auth settings on the API server. |
| AUD-007 forbidden burst | Permission discovery, often with a stolen token | Is this a new deployment with missing RBAC, or probing? | If probing: delete the token owner's pod, rotate the ServiceAccount, keep watching for follow-on success. |

After containment: write a short timeline, record root cause and the control that would have prevented it, and add a regression test (a manifest or synthetic audit event) to this repo.

## 4. Optional: live local cluster (not part of the offline verification)

Requires Docker or Podman, kind and kubectl on your own machine. Untested in this repo's build environment.

```bash
kind create cluster --name k8s-security-lab --config cluster/kind-config.yaml
kubectl apply -f manifests/hardened/namespace.yaml
kubectl apply -f manifests/hardened/ --dry-run=server   # PSA and schema validation by the real API server
# Apply the insecure set to a throwaway cluster only:
kubectl apply -f manifests/insecure/namespace.yaml
kubectl apply -f manifests/insecure/ --dry-run=server
docker exec k8s-security-lab-control-plane cat /var/log/kubernetes/kube-apiserver-audit.log > live-audit.jsonl
k8slab audit-log live-audit.jsonl
kind delete cluster --name k8s-security-lab
```

---

[Back to README](../README.md) | [Architecture](architecture.md) | [Threat model](threat-model.md) | [Control mapping](control-mapping.md) | Runbook
