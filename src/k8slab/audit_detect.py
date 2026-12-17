"""Detections over Kubernetes API server audit logs (audit.k8s.io/v1 Event, JSON lines).

Only ResponseComplete events are evaluated so each request is counted once
(RequestReceived and ResponseStarted duplicates are skipped). Detections that
inspect requestObject need the audit policy to log at Request or
RequestResponse level for those resources (see cluster/audit-policy.yaml).
"""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

DETECTIONS = {
    "AUD-001": ("nodes/proxy access (kubelet API through the API server)", "high"),
    "AUD-002": ("Pod created with privileged, host-namespace or hostPath settings", "high"),
    "AUD-003": ("exec or attach into a pod", "medium"),
    "AUD-004": ("Binding to cluster-admin created or changed", "critical"),
    "AUD-005": ("Cluster-wide Secrets list or watch by a non-system identity", "high"),
    "AUD-006": ("Anonymous request allowed on a non-health endpoint", "critical"),
    "AUD-007": ("Burst of forbidden (403) requests from one identity", "medium"),
}
HEALTH_URIS = ("/healthz", "/livez", "/readyz", "/version")
# Identities expected to list Secrets cluster-wide in a normal cluster. Tune per environment.
SECRET_LIST_ALLOWLIST_PREFIXES = ("system:kube-controller-manager", "system:serviceaccount:kube-system:")
FORBIDDEN_THRESHOLD = 5
FORBIDDEN_WINDOW_SECONDS = 60


@dataclass
class Alert:
    detection_id: str
    severity: str
    audit_id: str
    user: str
    timestamp: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_events(path: str | Path) -> list[dict[str, Any]]:
    events = []
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def _ts(e: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(str(e.get("stageTimestamp") or e.get("requestReceivedTimestamp")).replace("Z", "+00:00"))


def _risky_pod(obj: dict[str, Any]) -> list[str]:
    spec = (obj or {}).get("spec") or {}
    reasons = [f for f in ("hostNetwork", "hostPID", "hostIPC") if spec.get(f) is True]
    reasons += [f"hostPath:{v.get('name')}" for v in spec.get("volumes") or [] if "hostPath" in v]
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for c in spec.get(key) or []:
            if ((c.get("securityContext") or {}).get("privileged")) is True:
                reasons.append(f"privileged:{c.get('name')}")
    return reasons


def detect(events: Iterable[dict[str, Any]]) -> list[Alert]:
    alerts: list[Alert] = []
    forbidden: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def add(det: str, e: dict[str, Any], summary: str) -> None:
        alerts.append(Alert(det, DETECTIONS[det][1], e.get("auditID", ""), (e.get("user") or {}).get("username", ""),
                            str(e.get("stageTimestamp", "")), summary))

    for e in events:
        if e.get("stage") != "ResponseComplete":
            continue
        ref = e.get("objectRef") or {}
        res, sub, verb = ref.get("resource"), ref.get("subresource"), e.get("verb")
        user = (e.get("user") or {}).get("username", "")
        code = int((e.get("responseStatus") or {}).get("code", 0))
        ns = ref.get("namespace")

        if res == "nodes" and sub == "proxy":
            add("AUD-001", e, f"{verb} {e.get('requestURI')} -> {code}")
        if res == "pods" and not sub and verb == "create":
            reasons = _risky_pod(e.get("requestObject") or {})
            if reasons:
                add("AUD-002", e, f"pod {ns}/{ref.get('name') or (e.get('requestObject') or {}).get('metadata', {}).get('name')} {', '.join(reasons)} -> {code}")
        if res == "pods" and sub in ("exec", "attach") and verb in ("create", "get"):
            add("AUD-003", e, f"{sub} into {ns}/{ref.get('name')} -> {code}")
        if res in ("clusterrolebindings", "rolebindings") and verb in ("create", "update", "patch"):
            role = ((e.get("requestObject") or {}).get("roleRef") or {}).get("name")
            if role == "cluster-admin":
                add("AUD-004", e, f"{verb} {res}/{ref.get('name')} roleRef=cluster-admin -> {code}")
        if res == "secrets" and verb in ("list", "watch") and not ns and not user.startswith(SECRET_LIST_ALLOWLIST_PREFIXES):
            add("AUD-005", e, f"{verb} secrets cluster-wide -> {code}")
        if user == "system:anonymous" and code < 400 and not str(e.get("requestURI", "")).startswith(HEALTH_URIS):
            add("AUD-006", e, f"{verb} {e.get('requestURI')} -> {code}")
        if code == 403:
            forbidden[user].append(e)

    for user, evs in forbidden.items():
        evs.sort(key=_ts)
        start = 0
        fired_until = None
        for end in range(len(evs)):
            while (_ts(evs[end]) - _ts(evs[start])).total_seconds() > FORBIDDEN_WINDOW_SECONDS:
                start += 1
            if end - start + 1 >= FORBIDDEN_THRESHOLD and (fired_until is None or _ts(evs[end]) > fired_until):
                window = evs[start:end + 1]
                add("AUD-007", evs[end], f"{len(window)} forbidden requests within {FORBIDDEN_WINDOW_SECONDS}s")
                # suppress repeat alerts for the rest of this window
                fired_until = _ts(window[0]) + timedelta(seconds=FORBIDDEN_WINDOW_SECONDS)
    return alerts
