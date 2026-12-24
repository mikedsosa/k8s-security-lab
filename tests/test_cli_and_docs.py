"""CLI, captured-results, and documentation consistency checks.

These guard the exit codes used as a CI gate, keep the committed output in
results/ in sync with the current code, and keep the docs free of broken
relative links and typographic dashes.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from k8slab.audit_detect import DETECTIONS
from k8slab.manifest_audit import RULES


def cli(root: Path, *args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=str(root / "src"))
    return subprocess.run([sys.executable, "-m", "k8slab", *args], capture_output=True, text=True, cwd=root, env=env)


CASES = [
    (("manifests", "manifests/insecure"), 1, "results/manifests-insecure.txt"),
    (("manifests", "manifests/hardened"), 0, "results/manifests-hardened.txt"),
    (("dockerfile", "containers/insecure/Dockerfile"), 1, "results/dockerfile-insecure.txt"),
    (("dockerfile", "containers/hardened/Dockerfile"), 0, "results/dockerfile-hardened.txt"),
    (("audit-log", "audit-logs/synthetic/events.jsonl"), 1, "results/audit-log-synthetic.txt"),
]


@pytest.mark.parametrize("args,code,captured", CASES)
def test_cli_exit_codes_and_captured_output(root, args, code, captured):
    r = cli(root, *args)
    assert r.returncode == code
    assert r.stdout == (root / captured).read_text()


def test_cli_audit_log_benign_only_exits_zero(root, tmp_path):
    from k8slab.audit_detect import detect, load_events

    events = load_events(root / "audit-logs/synthetic/events.jsonl")
    benign = [e for e in events if not detect([e])]
    # Drop forbidden (403) responses too, so no burst can form across events.
    benign = [e for e in benign if (e.get("responseStatus") or {}).get("code") != 403]
    assert benign and detect(benign) == []
    p = tmp_path / "benign.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in benign) + "\n")
    r = cli(root, "audit-log", str(p))
    assert r.returncode == 0
    assert r.stdout.strip() == "0 alert(s)"


def test_cli_json_output_matches_text_counts(root):
    r = cli(root, "manifests", "--json", "manifests/insecure")
    assert r.returncode == 1
    findings = json.loads(r.stdout)
    assert len(findings) == 53
    assert len({f["rule_id"] for f in findings}) == 28
    r = cli(root, "audit-log", "--json", "audit-logs/synthetic/events.jsonl")
    assert r.returncode == 1
    assert len(json.loads(r.stdout)) == 7


def test_cli_without_command_is_usage_error(root):
    assert cli(root).returncode == 2


def test_manifest_rule_count_matches_readme(root):
    assert len(RULES) == 28
    assert len(DETECTIONS) == 7
    readme = (root / "README.md").read_text()
    assert f"{len(RULES)} manifest rules" in readme
    assert f"{len(DETECTIONS)} audit-log detections" in readme


LINK = re.compile(r"\]\(([^)]+)\)")
DOC_FILES = ["README.md", "LICENSE-docs.md"] + sorted(
    str(p.relative_to(Path(__file__).resolve().parent.parent)) for p in (Path(__file__).resolve().parent.parent / "docs").glob("*.md")
)


@pytest.mark.parametrize("doc", DOC_FILES)
def test_relative_links_resolve(root, doc):
    base = (root / doc).parent
    for target in LINK.findall((root / doc).read_text()):
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        assert (base / target.split("#")[0]).exists(), f"{doc}: broken link {target}"


@pytest.mark.parametrize("doc", DOC_FILES)
def test_no_typographic_dashes(root, doc):
    text = (root / doc).read_text()
    assert "\u2013" not in text and "\u2014" not in text, f"{doc}: em or en dash found"


def test_docs_link_back_to_each_other(root):
    for doc in DOC_FILES:
        if doc.startswith("docs/"):
            text = (root / doc).read_text()
            assert "(../README.md)" in text, f"{doc}: missing link back to README"
