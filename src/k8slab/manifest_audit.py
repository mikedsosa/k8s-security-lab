"""Static security checks for Kubernetes manifests.

Runs fully offline against YAML files. No cluster, no network, no admission
controller. Rules cover the Pod Security Standards "restricted" profile, RBAC
least privilege, ServiceAccount token hygiene, NetworkPolicy default deny and a
few extra hardening checks that sit outside the Pod Security Standards.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable

import yaml

WORKLOAD_KINDS = {
    "Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
    "ReplicationController", "Job", "CronJob",
}
# Volume types allowed by the Pod Security Standards "restricted" profile.
RESTRICTED_VOLUME_TYPES = {
    "configMap", "csi", "downwardAPI", "emptyDir", "ephemeral",
    "persistentVolumeClaim", "projected", "secret",
}
# Capabilities the "baseline" profile allows to be added. "restricted" allows only NET_BIND_SERVICE.
BASELINE_CAPS = {
    "AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD",
    "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT",
}
SECRET_ENV_HINT = re.compile(r"(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY)", re.I)
# Names like DB_PASSWORD_FILE point at a mounted file, which is the recommended pattern.
FILE_POINTER_SUFFIX = re.compile(r"_(FILE|PATH|DIR)$", re.I)
DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
BROAD_GROUPS = {"system:anonymous", "system:unauthenticated", "system:authenticated"}
READ_VERBS = {"get", "list", "watch", "*"}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str


RULES: dict[str, Rule] = {r.id: r for r in [
    # Pod Security Standards - baseline controls
    Rule("KSL-001", "Privileged container", "critical", "pss-baseline"),
    Rule("KSL-002", "Host namespaces shared (hostNetwork, hostPID or hostIPC)", "high", "pss-baseline"),
    Rule("KSL-003", "hostPath volume mounted", "high", "pss-baseline"),
    Rule("KSL-004", "hostPort exposed", "medium", "pss-baseline"),
    Rule("KSL-005", "Capability added beyond NET_BIND_SERVICE", "high", "pss-restricted"),
    # Pod Security Standards - restricted controls
    Rule("KSL-010", "allowPrivilegeEscalation is not false", "high", "pss-restricted"),
    Rule("KSL-011", "runAsNonRoot is not true", "high", "pss-restricted"),
    Rule("KSL-012", "Runs as UID 0", "high", "pss-restricted"),
    Rule("KSL-013", "seccompProfile is not RuntimeDefault or Localhost", "medium", "pss-restricted"),
    Rule("KSL-014", "Capabilities do not drop ALL", "medium", "pss-restricted"),
    Rule("KSL-015", "Volume type not allowed by the restricted profile", "medium", "pss-restricted"),
    # Extra hardening outside the Pod Security Standards
    Rule("KSL-020", "Root filesystem is writable", "low", "hardening"),
    Rule("KSL-021", "Missing CPU or memory limits", "low", "hardening"),
    Rule("KSL-022", "Image not pinned by digest", "medium", "supply-chain"),
    Rule("KSL-023", "ServiceAccount token auto-mounted", "medium", "identity"),
    Rule("KSL-024", "Uses the default ServiceAccount", "low", "identity"),
    Rule("KSL-025", "Secret-like value set as a literal env var", "high", "secrets"),
    Rule("KSL-026", "Workload in the default namespace", "low", "hardening"),
    # RBAC
    Rule("KSL-030", "Wildcard in RBAC rule (verbs, resources or apiGroups)", "high", "rbac"),
    Rule("KSL-031", "Binding to cluster-admin", "critical", "rbac"),
    Rule("KSL-032", "Read access to Secrets without resourceNames", "high", "rbac"),
    Rule("KSL-033", "Access to nodes/proxy", "high", "rbac"),
    Rule("KSL-034", "Privilege-escalation verb (escalate, bind or impersonate)", "high", "rbac"),
    Rule("KSL-035", "Can exec or attach into pods", "medium", "rbac"),
    Rule("KSL-036", "Binding grants rights to anonymous or all authenticated users", "critical", "rbac"),
    # Namespace and network
    Rule("KSL-040", "Namespace does not enforce Pod Security Standard restricted", "medium", "namespace"),
    Rule("KSL-041", "Namespace has no default-deny NetworkPolicy for ingress and egress", "medium", "network"),
    Rule("KSL-042", "NetworkPolicy rule allows all peers on all ports", "medium", "network"),
]}


@dataclass
class Finding:
    rule_id: str
    severity: str
    kind: str
    namespace: str
    name: str
    detail: str
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_documents(paths: Iterable[str | Path]) -> list[tuple[dict[str, Any], str]]:
    """Load every YAML document from files or directories (recursively, *.yaml / *.yml)."""
    docs: list[tuple[dict[str, Any], str]] = []
    for p in paths:
        p = Path(p)
        files = sorted([*p.rglob("*.yaml"), *p.rglob("*.yml")]) if p.is_dir() else [p]
        for f in files:
            with f.open(encoding="utf-8") as fh:
                for doc in yaml.safe_load_all(fh):
                    if isinstance(doc, dict) and doc.get("kind"):
                        if doc["kind"] == "List":
                            docs.extend((item, str(f)) for item in doc.get("items") or [])
                        else:
                            docs.append((doc, str(f)))
    return docs


def _meta(doc: dict[str, Any]) -> tuple[str, str]:
    md = doc.get("metadata") or {}
    return md.get("namespace") or "default", md.get("name") or "<unnamed>"


def pod_spec(doc: dict[str, Any]) -> dict[str, Any]:
    kind, spec = doc.get("kind"), doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec")) or {}
    return ((spec.get("template") or {}).get("spec")) or {}


def _containers(spec: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for key in ("initContainers", "containers", "ephemeralContainers"):
        out.extend(spec.get(key) or [])
    return out


class _Collector:
    def __init__(self) -> None:
        self.findings: list[Finding] = []

    def add(self, rule_id: str, doc: dict[str, Any], detail: str, source: str) -> None:
        ns, name = _meta(doc)
        if doc.get("kind") in {"Namespace", "ClusterRole", "ClusterRoleBinding"}:
            ns = "-"
        self.findings.append(Finding(rule_id, RULES[rule_id].severity, doc.get("kind", "?"), ns, name, detail, source))


def _check_workload(doc, src, sa_automount: dict[tuple[str, str], Any], c: _Collector) -> None:
    spec = pod_spec(doc)
    ns, _ = _meta(doc)
    psc = spec.get("securityContext") or {}

    if ns == "default":
        c.add("KSL-026", doc, "metadata.namespace is missing or 'default'", src)
    for field in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(field) is True:
            c.add("KSL-002", doc, f"{field}: true", src)
    for vol in spec.get("volumes") or []:
        vtype = next((k for k in vol if k != "name"), None)
        if vtype == "hostPath":
            c.add("KSL-003", doc, f"volume '{vol.get('name')}' hostPath {vol['hostPath'].get('path')}", src)
        elif vtype and vtype not in RESTRICTED_VOLUME_TYPES:
            c.add("KSL-015", doc, f"volume '{vol.get('name')}' uses type {vtype}", src)
    if psc.get("runAsUser") == 0:
        c.add("KSL-012", doc, "pod securityContext.runAsUser: 0", src)

    sa = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
    if sa == "default":
        c.add("KSL-024", doc, "serviceAccountName is unset or 'default'", src)
    pod_automount = spec.get("automountServiceAccountToken")
    if pod_automount is not False and not (pod_automount is None and sa_automount.get((ns, sa)) is False):
        c.add("KSL-023", doc, f"automountServiceAccountToken not false on pod or ServiceAccount '{sa}'", src)

    for ctr in _containers(spec):
        cname = ctr.get("name", "?")
        sc = ctr.get("securityContext") or {}
        caps = sc.get("capabilities") or {}
        if sc.get("privileged") is True:
            c.add("KSL-001", doc, f"container '{cname}' privileged: true", src)
        added = [str(x).upper().removeprefix("CAP_") for x in caps.get("add") or []]
        bad = [x for x in added if x != "NET_BIND_SERVICE"]
        if bad:
            outside = [x for x in bad if x not in BASELINE_CAPS]
            note = f" (also outside baseline: {', '.join(outside)})" if outside else ""
            c.add("KSL-005", doc, f"container '{cname}' adds {', '.join(bad)}{note}", src)
        drops = [str(x).upper() for x in caps.get("drop") or []]
        if "ALL" not in drops:
            c.add("KSL-014", doc, f"container '{cname}' does not drop ALL capabilities", src)
        if sc.get("allowPrivilegeEscalation") is not False:
            c.add("KSL-010", doc, f"container '{cname}' allowPrivilegeEscalation is {sc.get('allowPrivilegeEscalation')!r}", src)
        non_root = sc.get("runAsNonRoot", psc.get("runAsNonRoot"))
        if non_root is not True:
            c.add("KSL-011", doc, f"container '{cname}' runAsNonRoot is {non_root!r}", src)
        if sc.get("runAsUser") == 0:
            c.add("KSL-012", doc, f"container '{cname}' securityContext.runAsUser: 0", src)
        seccomp = (sc.get("seccompProfile") or psc.get("seccompProfile") or {}).get("type")
        if seccomp not in ("RuntimeDefault", "Localhost"):
            c.add("KSL-013", doc, f"container '{cname}' seccompProfile.type is {seccomp!r}", src)
        for port in ctr.get("ports") or []:
            if port.get("hostPort"):
                c.add("KSL-004", doc, f"container '{cname}' hostPort {port['hostPort']}", src)
        if sc.get("readOnlyRootFilesystem") is not True:
            c.add("KSL-020", doc, f"container '{cname}' readOnlyRootFilesystem is not true", src)
        limits = (ctr.get("resources") or {}).get("limits") or {}
        missing = [r for r in ("cpu", "memory") if r not in limits]
        if missing:
            c.add("KSL-021", doc, f"container '{cname}' missing limits: {', '.join(missing)}", src)
        image = str(ctr.get("image", ""))
        if not DIGEST_RE.search(image):
            c.add("KSL-022", doc, f"container '{cname}' image '{image}' has no @sha256 digest", src)
        for env in ctr.get("env") or []:
            env_name = str(env.get("name", ""))
            if "value" in env and SECRET_ENV_HINT.search(env_name) and not FILE_POINTER_SUFFIX.search(env_name):
                c.add("KSL-025", doc, f"container '{cname}' env {env['name']} has a literal value; use a Secret volume or secretKeyRef", src)


def _check_role(doc, src, c: _Collector) -> None:
    for i, rule in enumerate(doc.get("rules") or []):
        verbs = {str(v).lower() for v in rule.get("verbs") or []}
        resources = {str(r) for r in rule.get("resources") or []}
        groups = {str(g) for g in rule.get("apiGroups") or []}
        where = f"rules[{i}]"
        if "*" in verbs or "*" in resources or "*" in groups:
            c.add("KSL-030", doc, f"{where} uses '*' (verbs={sorted(verbs)}, resources={sorted(resources)}, apiGroups={sorted(groups)})", src)
        if (resources & {"secrets", "*"}) and (verbs & READ_VERBS) and not rule.get("resourceNames"):
            c.add("KSL-032", doc, f"{where} can {sorted(verbs & READ_VERBS)} secrets without resourceNames", src)
        if resources & {"nodes/proxy", "nodes/*", "*"} and verbs:
            c.add("KSL-033", doc, f"{where} grants {sorted(verbs)} on nodes/proxy", src)
        esc = verbs & {"escalate", "bind", "impersonate", "*"}
        if esc and (resources or groups):
            c.add("KSL-034", doc, f"{where} grants {sorted(esc)}", src)
        if resources & {"pods/exec", "pods/attach", "pods/*", "*"} and verbs & {"create", "get", "*"}:
            c.add("KSL-035", doc, f"{where} grants {sorted(verbs & {'create', 'get', '*'})} on pods/exec or pods/attach", src)


def _check_binding(doc, src, c: _Collector) -> None:
    ref = doc.get("roleRef") or {}
    if ref.get("kind") == "ClusterRole" and ref.get("name") == "cluster-admin":
        c.add("KSL-031", doc, "roleRef is ClusterRole/cluster-admin", src)
    for s in doc.get("subjects") or []:
        if s.get("name") in BROAD_GROUPS or (s.get("kind") == "User" and s.get("name") == "system:anonymous"):
            c.add("KSL-036", doc, f"subject {s.get('kind')}/{s.get('name')}", src)


def _netpol_rule_is_open(rule: dict[str, Any], peer_key: str) -> bool:
    return not rule.get(peer_key) and not rule.get("ports")


def _check_namespaces(docs, c: _Collector) -> None:
    denied: dict[str, set[str]] = {}
    for doc, src in docs:
        if doc.get("kind") != "NetworkPolicy":
            continue
        ns, _ = _meta(doc)
        spec = doc.get("spec") or {}
        types = set(spec.get("policyTypes") or ["Ingress"])
        for direction, key, peer in (("Ingress", "ingress", "from"), ("Egress", "egress", "to")):
            rules = spec.get(key) or []
            if spec.get("podSelector") == {} and direction in types and not rules:
                denied.setdefault(ns, set()).add(direction)
            for i, r in enumerate(rules):
                if direction in types and _netpol_rule_is_open(r or {}, peer):
                    c.add("KSL-042", doc, f"{key}[{i}] has no '{peer}' peers and no ports (allows everything)", src)
    for doc, src in docs:
        if doc.get("kind") != "Namespace":
            continue
        _, name = _meta(doc)
        labels = (doc.get("metadata") or {}).get("labels") or {}
        if labels.get("pod-security.kubernetes.io/enforce") != "restricted":
            c.add("KSL-040", doc, f"label pod-security.kubernetes.io/enforce is {labels.get('pod-security.kubernetes.io/enforce')!r}", src)
        missing = {"Ingress", "Egress"} - denied.get(name, set())
        if missing:
            c.add("KSL-041", doc, f"no empty-podSelector deny policy for: {', '.join(sorted(missing))}", src)


def audit_documents(docs: list[tuple[dict[str, Any], str]]) -> list[Finding]:
    c = _Collector()
    sa_automount = {
        _meta(d): d.get("automountServiceAccountToken")
        for d, _ in docs if d.get("kind") == "ServiceAccount"
    }
    for doc, src in docs:
        kind = doc.get("kind")
        if kind in WORKLOAD_KINDS:
            _check_workload(doc, src, sa_automount, c)
        elif kind in ("Role", "ClusterRole"):
            _check_role(doc, src, c)
        elif kind in ("RoleBinding", "ClusterRoleBinding"):
            _check_binding(doc, src, c)
    _check_namespaces(docs, c)
    return c.findings


def audit_paths(paths: Iterable[str | Path]) -> list[Finding]:
    return audit_documents(load_documents(paths))
