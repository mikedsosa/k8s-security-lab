"""Detection tests against the synthetic audit log and small hand-built events."""
from __future__ import annotations

import json
import subprocess
import sys

import pytest

from k8slab.audit_detect import DETECTIONS, detect, load_events


@pytest.fixture
def synthetic(root):
    events = load_events(root / "audit-logs" / "synthetic" / "events.jsonl")
    expected = json.loads((root / "audit-logs" / "synthetic" / "expected.json").read_text())
    return events, expected


def test_synthetic_alerts_match_ground_truth_exactly(synthetic):
    events, expected = synthetic
    got = sorted((a.detection_id, a.audit_id) for a in detect(events))
    want = sorted((e["detection_id"], e["audit_id"]) for e in expected)
    assert got == want


def test_every_detection_is_exercised(synthetic):
    _, expected = synthetic
    assert {e["detection_id"] for e in expected} == set(DETECTIONS)


def test_generator_is_deterministic(root, tmp_path):
    before = (root / "audit-logs" / "synthetic" / "events.jsonl").read_bytes()
    subprocess.run([sys.executable, str(root / "scripts" / "generate_synthetic_audit.py")], check=True, capture_output=True)
    assert (root / "audit-logs" / "synthetic" / "events.jsonl").read_bytes() == before


def evt(**kw):
    base = {"stage": "ResponseComplete", "auditID": "x", "verb": "get", "requestURI": "/api/v1/pods",
            "user": {"username": "dev-user-1"}, "responseStatus": {"code": 200},
            "stageTimestamp": "2026-01-05T00:00:00Z"}
    base.update(kw)
    return base


def test_request_received_stage_is_ignored():
    e = evt(objectRef={"resource": "nodes", "subresource": "proxy"})
    assert len(detect([e])) == 1
    assert detect([{**e, "stage": "RequestReceived"}]) == []


def test_health_endpoints_for_anonymous_are_ignored():
    assert detect([evt(user={"username": "system:anonymous"}, requestURI="/livez")]) == []
    assert [a.detection_id for a in detect([evt(user={"username": "system:anonymous"}, requestURI="/api")])] == ["AUD-006"]


def test_anonymous_denied_is_not_an_allowed_access_alert():
    assert detect([evt(user={"username": "system:anonymous"}, requestURI="/api", responseStatus={"code": 403})]) == []


def test_namespaced_secret_list_is_not_cluster_wide():
    e = evt(verb="list", objectRef={"resource": "secrets", "namespace": "app"})
    assert detect([e]) == []


def test_allowlisted_controller_secret_list():
    e = evt(verb="list", objectRef={"resource": "secrets"}, user={"username": "system:kube-controller-manager"})
    assert detect([e]) == []


def test_rolebinding_to_cluster_admin_also_detected():
    e = evt(verb="create", objectRef={"resource": "rolebindings", "namespace": "app"},
            requestObject={"roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}})
    assert [a.detection_id for a in detect([e])] == ["AUD-004"]


def test_safe_pod_create_not_flagged():
    e = evt(verb="create", objectRef={"resource": "pods", "namespace": "app"},
            requestObject={"spec": {"containers": [{"name": "c", "securityContext": {"privileged": False}}]}})
    assert detect([e]) == []


def _forbidden(n, spacing):
    return [evt(auditID=f"f{i}", responseStatus={"code": 403},
                stageTimestamp=f"2026-01-05T00:{(i * spacing) // 60:02d}:{(i * spacing) % 60:02d}Z") for i in range(n)]


def test_forbidden_burst_threshold():
    assert detect(_forbidden(4, 5)) == []
    alerts = detect(_forbidden(5, 5))
    assert [a.audit_id for a in alerts] == ["f4"]


def test_forbidden_burst_alerts_once_per_window():
    assert len(detect(_forbidden(9, 5))) == 1


def test_slow_forbidden_requests_do_not_alert():
    assert detect(_forbidden(10, 30)) == []


def test_cli_exit_codes(root):
    hardened = subprocess.run([sys.executable, "-m", "k8slab", "manifests", str(root / "manifests" / "hardened")],
                              capture_output=True, text=True, cwd=root, env={"PYTHONPATH": str(root / "src")})
    insecure = subprocess.run([sys.executable, "-m", "k8slab", "manifests", "--json", str(root / "manifests" / "insecure")],
                              capture_output=True, text=True, cwd=root, env={"PYTHONPATH": str(root / "src")})
    assert hardened.returncode == 0
    assert insecure.returncode == 1 and len(json.loads(insecure.stdout)) > 0
