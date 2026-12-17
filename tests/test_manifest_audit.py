"""Manifest validator tests: every rule fires on the insecure set, nothing fires on the hardened set."""
from __future__ import annotations

import copy

import pytest
import yaml

from k8slab.manifest_audit import RULES, audit_documents, audit_paths


def run(yaml_text: str):
    docs = [(d, "inline") for d in yaml.safe_load_all(yaml_text) if d]
    return audit_documents(docs)


def ids(findings):
    return {f.rule_id for f in findings}


GOOD_POD = """
apiVersion: v1
kind: Pod
metadata: {name: good, namespace: app}
spec:
  serviceAccountName: app
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: c
      image: registry.example.internal/app@sha256:""" + "a" * 64 + """
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
      resources:
        limits: {cpu: 100m, memory: 64Mi}
"""


def mutate(fn):
    doc = yaml.safe_load(GOOD_POD)
    fn(doc)
    return audit_documents([(doc, "inline")])


def test_hardened_set_has_zero_findings(root):
    findings = audit_paths([root / "manifests" / "hardened"])
    assert findings == [], "\n".join(f"{f.rule_id} {f.kind}/{f.name}: {f.detail}" for f in findings)


def test_insecure_set_triggers_every_manifest_rule(root):
    found = ids(audit_paths([root / "manifests" / "insecure"]))
    assert found == set(RULES), f"missing: {sorted(set(RULES) - found)}"


def test_good_pod_baseline_is_clean():
    assert run(GOOD_POD) == []


@pytest.mark.parametrize("rule,change", [
    ("KSL-001", lambda d: d["spec"]["containers"][0]["securityContext"].update(privileged=True)),
    ("KSL-002", lambda d: d["spec"].update(hostNetwork=True)),
    ("KSL-002", lambda d: d["spec"].update(hostPID=True)),
    ("KSL-002", lambda d: d["spec"].update(hostIPC=True)),
    ("KSL-003", lambda d: d["spec"].update(volumes=[{"name": "h", "hostPath": {"path": "/var/run"}}])),
    ("KSL-004", lambda d: d["spec"]["containers"][0].update(ports=[{"containerPort": 80, "hostPort": 80}])),
    ("KSL-005", lambda d: d["spec"]["containers"][0]["securityContext"]["capabilities"].update(add=["SYS_ADMIN"])),
    ("KSL-005", lambda d: d["spec"]["containers"][0]["securityContext"]["capabilities"].update(add=["CHOWN"])),
    ("KSL-010", lambda d: d["spec"]["containers"][0]["securityContext"].pop("allowPrivilegeEscalation")),
    ("KSL-011", lambda d: d["spec"]["securityContext"].pop("runAsNonRoot")),
    ("KSL-012", lambda d: d["spec"]["containers"][0]["securityContext"].update(runAsUser=0)),
    ("KSL-013", lambda d: d["spec"]["securityContext"].update(seccompProfile={"type": "Unconfined"})),
    ("KSL-013", lambda d: d["spec"]["securityContext"].pop("seccompProfile")),
    ("KSL-014", lambda d: d["spec"]["containers"][0]["securityContext"].pop("capabilities")),
    ("KSL-015", lambda d: d["spec"].update(volumes=[{"name": "n", "nfs": {"server": "x", "path": "/"}}])),
    ("KSL-020", lambda d: d["spec"]["containers"][0]["securityContext"].pop("readOnlyRootFilesystem")),
    ("KSL-021", lambda d: d["spec"]["containers"][0]["resources"]["limits"].pop("memory")),
    ("KSL-022", lambda d: d["spec"]["containers"][0].update(image="nginx:latest")),
    ("KSL-023", lambda d: d["spec"].pop("automountServiceAccountToken")),
    ("KSL-024", lambda d: d["spec"].pop("serviceAccountName")),
    ("KSL-025", lambda d: d["spec"]["containers"][0].update(env=[{"name": "API_TOKEN", "value": "x"}])),
    ("KSL-026", lambda d: d["metadata"].pop("namespace")),
])
def test_single_pod_rule(rule, change):
    assert rule in ids(mutate(change))


def test_add_net_bind_service_only_is_allowed():
    found = mutate(lambda d: d["spec"]["containers"][0]["securityContext"]["capabilities"].update(add=["NET_BIND_SERVICE"]))
    assert "KSL-005" not in ids(found)


def test_container_level_overrides_pod_level_run_as_non_root():
    found = mutate(lambda d: d["spec"]["containers"][0]["securityContext"].update(runAsNonRoot=False))
    assert "KSL-011" in ids(found)


def test_secret_file_pointer_env_is_not_flagged():
    found = mutate(lambda d: d["spec"]["containers"][0].update(env=[{"name": "DB_PASSWORD_FILE", "value": "/run/secrets/db"}]))
    assert "KSL-025" not in ids(found)


def test_secret_key_ref_env_is_not_flagged():
    found = mutate(lambda d: d["spec"]["containers"][0].update(
        env=[{"name": "DB_PASSWORD", "valueFrom": {"secretKeyRef": {"name": "db", "key": "password"}}}]))
    assert "KSL-025" not in ids(found)


def test_serviceaccount_level_automount_false_satisfies_token_rule():
    pod = yaml.safe_load(GOOD_POD)
    pod["spec"].pop("automountServiceAccountToken")
    sa = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "app", "namespace": "app"},
          "automountServiceAccountToken": False}
    assert "KSL-023" not in ids(audit_documents([(pod, "i"), (sa, "i")]))


def test_pod_true_overrides_serviceaccount_false():
    pod = yaml.safe_load(GOOD_POD)
    pod["spec"]["automountServiceAccountToken"] = True
    sa = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "app", "namespace": "app"},
          "automountServiceAccountToken": False}
    assert "KSL-023" in ids(audit_documents([(pod, "i"), (sa, "i")]))


@pytest.mark.parametrize("kind,wrap", [
    ("Deployment", lambda s: {"template": {"spec": s}}),
    ("StatefulSet", lambda s: {"template": {"spec": s}}),
    ("DaemonSet", lambda s: {"template": {"spec": s}}),
    ("Job", lambda s: {"template": {"spec": s}}),
    ("CronJob", lambda s: {"jobTemplate": {"spec": {"template": {"spec": s}}}}),
])
def test_pod_spec_found_in_every_workload_kind(kind, wrap):
    spec = yaml.safe_load(GOOD_POD)["spec"]
    spec["containers"][0]["securityContext"]["privileged"] = True
    doc = {"kind": kind, "metadata": {"name": "w", "namespace": "app"}, "spec": wrap(copy.deepcopy(spec))}
    assert "KSL-001" in ids(audit_documents([(doc, "i")]))


def test_init_containers_are_checked():
    def change(d):
        init = copy.deepcopy(d["spec"]["containers"][0])
        init["name"] = "init"
        init["securityContext"]["privileged"] = True
        d["spec"]["initContainers"] = [init]
    assert "KSL-001" in ids(mutate(change))


ROLE = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {{name: r}}
rules:
  - apiGroups: [{group}]
    resources: [{resources}]
    verbs: [{verbs}]
"""


@pytest.mark.parametrize("rule,group,resources,verbs", [
    ("KSL-030", '"*"', '"pods"', '"get"'),
    ("KSL-030", '""', '"*"', '"get"'),
    ("KSL-030", '""', '"pods"', '"*"'),
    ("KSL-032", '""', '"secrets"', '"list"'),
    ("KSL-033", '""', '"nodes/proxy"', '"get"'),
    ("KSL-034", '"rbac.authorization.k8s.io"', '"clusterroles"', '"escalate"'),
    ("KSL-034", '"rbac.authorization.k8s.io"', '"clusterroles"', '"bind"'),
    ("KSL-034", '""', '"users"', '"impersonate"'),
    ("KSL-035", '""', '"pods/exec"', '"create"'),
    ("KSL-035", '""', '"pods/attach"', '"get"'),
])
def test_rbac_rules(rule, group, resources, verbs):
    assert rule in ids(run(ROLE.format(group=group, resources=resources, verbs=verbs)))


def test_named_secret_read_is_allowed():
    text = ROLE.format(group='""', resources='"secrets"', verbs='"get"').replace(
        "verbs:", 'resourceNames: ["one-secret"]\n    verbs:')
    assert run(text) == []


def test_plain_read_only_role_is_clean():
    assert run(ROLE.format(group='""', resources='"pods", "pods/log"', verbs='"get", "list"')) == []


def binding(role, kind, name):
    return yaml.safe_dump({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding",
                           "metadata": {"name": "b"}, "roleRef": {"kind": "ClusterRole", "name": role},
                           "subjects": [{"kind": kind, "name": name}]})


def test_cluster_admin_binding():
    assert ids(run(binding("cluster-admin", "Group", "ops"))) == {"KSL-031"}


@pytest.mark.parametrize("kind,name", [("User", "system:anonymous"), ("Group", "system:unauthenticated"),
                                       ("Group", "system:authenticated")])
def test_broad_subject_binding(kind, name):
    assert "KSL-036" in ids(run(binding("view", kind, name)))


NS = """
apiVersion: v1
kind: Namespace
metadata:
  name: app
  labels: {labels}
"""
DENY = """
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: deny, namespace: app}}
spec:
  podSelector: {{}}
  policyTypes: [{types}]
"""


def test_namespace_without_psa_or_deny():
    assert ids(run(NS.format(labels="{}"))) == {"KSL-040", "KSL-041"}


def test_namespace_with_psa_and_full_deny_is_clean():
    text = NS.format(labels="{pod-security.kubernetes.io/enforce: restricted}") + DENY.format(types='"Ingress", "Egress"')
    assert run(text) == []


def test_ingress_only_deny_still_flags_egress():
    text = NS.format(labels="{pod-security.kubernetes.io/enforce: restricted}") + DENY.format(types='"Ingress"')
    found = run(text)
    assert ids(found) == {"KSL-041"} and "Egress" in found[0].detail


def test_split_ingress_and_egress_deny_policies_count_together():
    text = (NS.format(labels="{pod-security.kubernetes.io/enforce: restricted}")
            + DENY.format(types='"Ingress"') + DENY.format(types='"Egress"').replace("name: deny", "name: deny-egress"))
    assert run(text) == []


def test_baseline_psa_label_is_not_enough():
    assert "KSL-040" in ids(run(NS.format(labels="{pod-security.kubernetes.io/enforce: baseline}")))


def test_allow_all_rules_flagged_but_scoped_rules_not():
    text = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: p, namespace: app}
spec:
  podSelector: {matchLabels: {app: web}}
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - {}
    - from: [{podSelector: {matchLabels: {app: lb}}}]
  egress:
    - ports: [{port: 53, protocol: UDP}]
"""
    found = run(text)
    assert [f.rule_id for f in found] == ["KSL-042"] and "ingress[0]" in found[0].detail
