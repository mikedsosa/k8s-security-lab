"""Command line entry point: python -m k8slab <command> ..."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from .audit_detect import detect, load_events
from .dockerfile_audit import audit_dockerfile
from .manifest_audit import audit_paths

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _print_findings(findings, as_json: bool) -> None:
    if as_json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
        return
    for f in sorted(findings, key=lambda f: (SEV_ORDER.get(f.severity, 9), f.rule_id, f.kind, f.name)):
        print(f"{f.rule_id} [{f.severity}] {f.kind} {f.namespace}/{f.name}: {f.detail}")
    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{k}={counts[k]}" for k in SEV_ORDER if counts[k])
    print(f"\n{len(findings)} finding(s), {len({f.rule_id for f in findings})} distinct rule(s)" + (f" ({summary})" if summary else ""))


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="k8slab", description="Offline Kubernetes and container security checks")
    sub = p.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("manifests", help="audit Kubernetes YAML files or folders")
    m.add_argument("paths", nargs="+")
    d = sub.add_parser("dockerfile", help="audit one or more Dockerfiles")
    d.add_argument("paths", nargs="+")
    a = sub.add_parser("audit-log", help="run detections over an audit log (JSON lines)")
    a.add_argument("path")
    for sp in (m, d, a):
        sp.add_argument("--json", action="store_true", help="machine-readable output")
    args = p.parse_args(argv)

    if args.cmd == "manifests":
        findings = audit_paths(args.paths)
        _print_findings(findings, args.json)
        return 1 if findings else 0
    if args.cmd == "dockerfile":
        findings = [f for path in args.paths for f in audit_dockerfile(path)]
        _print_findings(findings, args.json)
        return 1 if findings else 0
    alerts = detect(load_events(args.path))
    if args.json:
        print(json.dumps([x.to_dict() for x in alerts], indent=2))
    else:
        for x in alerts:
            print(f"{x.detection_id} [{x.severity}] {x.timestamp} {x.user}: {x.summary} (auditID {x.audit_id})")
        print(f"\n{len(alerts)} alert(s)")
    return 1 if alerts else 0


if __name__ == "__main__":
    sys.exit(main())
