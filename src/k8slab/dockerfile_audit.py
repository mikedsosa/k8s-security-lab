"""Small, dependency-free Dockerfile hardening checks."""
from __future__ import annotations

import re
from pathlib import Path

from .manifest_audit import SECRET_ENV_HINT, Finding

DOCKERFILE_RULES = {
    "KSL-050": ("Final stage runs as root (no USER, or USER root/0)", "high"),
    "KSL-051": ("Base image not pinned by digest", "medium"),
    "KSL-052": ("ADD fetches a remote URL", "medium"),
    "KSL-053": ("Secret-like value baked into ENV or ARG", "high"),
}
_DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def _logical_lines(text: str) -> list[tuple[int, str]]:
    out, buf, start = [], "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if not buf:
            start = n
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append((start, (buf + line).strip()))
        buf = ""
    if buf:
        out.append((start, buf.strip()))
    return out


def audit_dockerfile(path: str | Path) -> list[Finding]:
    path = Path(path)
    findings: list[Finding] = []
    stages: set[str] = set()
    final_user: str | None = None

    def add(rule: str, line: int, detail: str) -> None:
        findings.append(Finding(rule, DOCKERFILE_RULES[rule][1], "Dockerfile", "-", path.name, f"line {line}: {detail}", str(path)))

    for line_no, line in _logical_lines(path.read_text(encoding="utf-8")):
        instr, _, rest = line.partition(" ")
        instr, rest = instr.upper(), rest.strip()
        if instr == "FROM":
            parts = [p for p in rest.split() if not p.startswith("--")]
            image = parts[0] if parts else ""
            if len(parts) >= 3 and parts[1].upper() == "AS":
                stages.add(parts[2].lower())
            final_user = None  # each stage starts as root unless USER is set
            if image.lower() != "scratch" and image.lower() not in stages and not _DIGEST.search(image):
                add("KSL-051", line_no, f"FROM {image}")
        elif instr == "USER":
            final_user = rest.split(":")[0]
        elif instr == "ADD" and re.search(r"https?://", rest):
            add("KSL-052", line_no, "use curl/wget with checksum verification, or COPY a verified artifact")
        elif instr in ("ENV", "ARG"):
            for m in re.finditer(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\S+)", rest):
                if SECRET_ENV_HINT.search(m.group(1)):
                    add("KSL-053", line_no, f"{instr} {m.group(1)} has a value; pass secrets at runtime or with BuildKit secret mounts")
    if final_user is None or final_user in ("root", "0"):
        add("KSL-050", 0, f"final USER is {final_user!r}")
    return findings
