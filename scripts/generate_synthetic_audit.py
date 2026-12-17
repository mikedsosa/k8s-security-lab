"""Generate the synthetic Kubernetes audit log used by the detection tests.

Deterministic: running it twice produces identical files. All identities, IPs
(RFC 5737 documentation ranges) and object names are made up for the lab.
Writes audit-logs/synthetic/events.jsonl and audit-logs/synthetic/expected.json.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "audit-logs" / "synthetic"
T0 = datetime(2026, 1, 5, 14, 0, 0, tzinfo=timezone.utc)

events: list[dict] = []
expected: list[dict] = []
_n = 0


def ev(sec, user, verb, uri, resource=None, ns=None, name=None, sub=None, code=200,
       groups=None, body=None, label=None, group="", scenario=""):
    """Append RequestReceived + ResponseComplete for one request. label = expected detection ID."""
    global _n
    _n += 1
    audit_id = f"00000000-0000-4000-8000-{_n:012d}"
    ts = T0 + timedelta(seconds=sec)
    base = {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Request" if body else "Metadata",
        "auditID": audit_id, "requestURI": uri, "verb": verb,
        "user": {"username": user, "groups": groups or ["system:authenticated"]},
        "sourceIPs": ["198.51.100.10" if user.startswith("system:serviceaccount") else "192.0.2.25"],
        "userAgent": "kubectl/v1.31.0" if not user.startswith("system:") else "lab-agent/0.1",
        "requestReceivedTimestamp": ts.isoformat().replace("+00:00", "Z"),
    }
    if resource:
        ref = {"resource": resource, "apiVersion": "v1"}
        if group:
            ref["apiGroup"] = group
        if ns:
            ref["namespace"] = ns
        if name:
            ref["name"] = name
        if sub:
            ref["subresource"] = sub
        base["objectRef"] = ref
    if body:
        base["requestObject"] = body
    events.append({**base, "stage": "RequestReceived", "stageTimestamp": base["requestReceivedTimestamp"]})
    done = ts + timedelta(milliseconds=40)
    events.append({**base, "stage": "ResponseComplete", "stageTimestamp": done.isoformat().replace("+00:00", "Z"),
                   "responseStatus": {"metadata": {}, "code": code},
                   "annotations": {"authorization.k8s.io/decision": "allow" if code < 400 else "forbid"}})
    if label:
        expected.append({"detection_id": label, "audit_id": audit_id, "scenario": scenario})
    return audit_id


SA = "system:serviceaccount:lab-insecure:report-export"

# ---- Benign baseline (should raise nothing) ----
ev(0, "dev-user-1", "list", "/api/v1/namespaces/lab-hardened/pods", "pods", "lab-hardened")
ev(5, "system:serviceaccount:lab-hardened:api", "get", "/api/v1/namespaces/lab-hardened/configmaps/api-settings",
   "configmaps", "lab-hardened", "api-settings")
ev(8, "system:anonymous", "get", "/healthz", groups=["system:unauthenticated"])
ev(9, "system:anonymous", "get", "/readyz", groups=["system:unauthenticated"])
ev(12, "system:kube-controller-manager", "list", "/api/v1/secrets?limit=500", "secrets")
ev(15, "system:node:lab-worker-1", "patch", "/api/v1/nodes/lab-worker-1/status", "nodes", name="lab-worker-1", sub="status")
ev(20, "dev-user-1", "create", "/api/v1/namespaces/lab-hardened/pods", "pods", "lab-hardened", "web-debug-copy", code=201,
   body={"kind": "Pod", "metadata": {"name": "web-debug-copy"}, "spec": {"containers": [
       {"name": "web", "image": "registry.example.internal/lab/web", "securityContext": {"allowPrivilegeEscalation": False}}]}})
ev(25, "system:serviceaccount:lab-hardened:web", "get", "/api/v1/namespaces/lab-hardened/secrets/web-db-credentials",
   "secrets", "lab-hardened", "web-db-credentials")
ev(30, "dev-user-1", "create", "/apis/rbac.authorization.k8s.io/v1/namespaces/lab-hardened/rolebindings", "rolebindings",
   "lab-hardened", "support-readonly", code=201, group="rbac.authorization.k8s.io",
   body={"kind": "RoleBinding", "roleRef": {"kind": "Role", "name": "support-readonly"}})
for i in range(3):  # a few forbidden calls, below the burst threshold
    ev(40 + i, "dev-user-2", "get", "/api/v1/namespaces/kube-system/pods", "pods", "kube-system", code=403)

# ---- Attack-style scenario on lab-insecure (each should raise exactly one alert) ----
# 1. Stolen report-export token probes permissions: 6 forbidden calls in under a minute -> AUD-007 on the 5th
probe = ["/api/v1/namespaces/kube-system/secrets", "/api/v1/nodes", "/apis/apps/v1/daemonsets",
         "/api/v1/namespaces/kube-system/configmaps", "/apis/rbac.authorization.k8s.io/v1/clusterroles",
         "/api/v1/persistentvolumes"]
for i, uri in enumerate(probe):
    parts = uri.split("/")
    probe_ns = parts[parts.index("namespaces") + 1] if "namespaces" in parts else None
    ev(300 + i * 4, "system:serviceaccount:lab-insecure:web", "list", uri, parts[-1], probe_ns, code=403,
       label="AUD-007" if i == 4 else None, scenario="permission probing with a stolen token")
# 2. Cluster-wide Secrets list
ev(400, SA, "list", "/api/v1/secrets", "secrets", label="AUD-005", scenario="cluster-wide secrets enumeration")
# 3. kubelet API through nodes/proxy
ev(420, SA, "get", "/api/v1/nodes/lab-worker-1/proxy/pods", "nodes", name="lab-worker-1", sub="proxy",
   label="AUD-001", scenario="kubelet API via nodes/proxy")
# 4. Privileged hostPath pod
ev(450, SA, "create", "/api/v1/namespaces/lab-insecure/pods", "pods", "lab-insecure", code=201,
   body={"kind": "Pod", "metadata": {"name": "debug-node"}, "spec": {
       "hostPID": True, "volumes": [{"name": "root", "hostPath": {"path": "/"}}],
       "containers": [{"name": "debug", "image": "busybox", "securityContext": {"privileged": True}}]}},
   label="AUD-002", scenario="privileged hostPath pod created")
# 5. exec into a running pod
ev(480, SA, "create", "/api/v1/namespaces/lab-insecure/pods/web-0/exec?command=sh&stdin=true&tty=true", "pods",
   "lab-insecure", "web-0", sub="exec", code=101, label="AUD-003", scenario="interactive exec into a pod")
# 6. Persistence: bind a new identity to cluster-admin
ev(510, SA, "create", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", "clusterrolebindings",
   name="lab-backup-operator", code=201, group="rbac.authorization.k8s.io",
   body={"kind": "ClusterRoleBinding", "metadata": {"name": "lab-backup-operator"},
         "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
         "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "lab-insecure"}]},
   label="AUD-004", scenario="cluster-admin binding for persistence")
# 7. Anonymous access allowed because of the anonymous-node-metrics binding
ev(540, "system:anonymous", "get", "/api/v1/nodes", "nodes", groups=["system:unauthenticated"],
   label="AUD-006", scenario="anonymous request allowed")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / "events.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for e in events:
            fh.write(json.dumps(e, sort_keys=True) + "\n")
    (OUT / "expected.json").write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(events)} events ({len(events) // 2} requests) and {len(expected)} expected alerts to {OUT}")


if __name__ == "__main__":
    main()
