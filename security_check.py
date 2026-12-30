#!/usr/bin/env python3
"""Reusable, dependency-free security check for Chainguard Checks.

Scans a repository for high-signal mistakes that are cheap to catch before
merge: committed secrets, committed .env files, unpinned container bases,
root containers, unpinned GitHub Actions, write-all workflow permissions,
pull_request_target, and curl-pipe-shell installs.

Exit code 0 = clean, 1 = findings, 2 = usage error. Findings are printed
as Chainguard/GitHub annotations plus a Markdown sandbox summary, so the
same script works locally, in Chainguard Checks, and in GitHub Actions.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
SELF_FILES = {"security_check.py", "test_security_check.py"}
PLACEHOLDERS = ("example", "placeholder", "changeme", "your-", "xxxx", "<", "${", "os.environ", "getenv")

SECRET_PATTERNS = [
    ("secret/private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("secret/aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("secret/github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")),
    ("secret/slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("secret/generic-assignment", re.compile(
        r"(?i)\b(?:password|passwd|api[_-]?key|secret|access[_-]?token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
]
CURL_PIPE_SHELL = re.compile(r"(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b")
DOCKER_FROM = re.compile(r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)")
DOCKER_USER = re.compile(r"(?im)^\s*USER\s+(\S+)")
WORKFLOW_USES = re.compile(r"(?m)^\s*-?\s*uses:\s*([^\s#]+)")
SHA_PIN = re.compile(r"@[0-9a-f]{40}$")


@dataclass
class Finding:
    rule: str
    path: str
    line: int
    message: str
    severity: str = "error"


def load_allowlist(root: Path, explicit: Path | None) -> list[str]:
    path = explicit or root / ".security-check-allowlist"
    if not path.is_file():
        return []
    return [ln.strip() for ln in path.read_text(errors="ignore").splitlines()
            if ln.strip() and not ln.strip().startswith("#")]


def allowed(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or rel == p for p in patterns)


def line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def scan_file(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    name = path.name
    if name == ".env" or (name.startswith(".env.") and not name.endswith((".example", ".sample", ".template"))):
        findings.append(Finding("secret/dotenv-committed", rel, 1,
                                "Committed .env file; keep secrets out of git and commit only .env.example."))
    try:
        raw = path.read_bytes()
    except OSError:
        return findings
    if b"\x00" in raw[:8192] or len(raw) > 2_000_000:
        return findings
    text = raw.decode("utf-8", errors="ignore")
    for rule, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(1) if match.groups() else match.group(0)
            if any(marker in value.lower() for marker in PLACEHOLDERS):
                continue
            findings.append(Finding(rule, rel, line_of(text, match.start()),
                                    "Possible committed secret; revoke it, remove it from history, and use a secret store."))
    for match in CURL_PIPE_SHELL.finditer(text):
        findings.append(Finding("supply-chain/curl-pipe-shell", rel, line_of(text, match.start()),
                                "Piping a download straight into a shell runs unreviewed code; pin and verify a checksum instead."))
    if name == "Dockerfile" or name.startswith("Dockerfile."):
        for match in DOCKER_FROM.finditer(text):
            image = match.group(1)
            if image != "scratch" and "@sha256:" not in image and (":" not in image.rsplit("/", 1)[-1] or image.endswith(":latest")):
                findings.append(Finding("container/unpinned-base", rel, line_of(text, match.start()),
                                        f"Base image '{image}' is unpinned; use a specific tag, ideally a digest (Chainguard images are a good default)."))
        users = DOCKER_USER.findall(text)
        if not users or users[-1] in {"root", "0", "0:0"}:
            findings.append(Finding("container/runs-as-root", rel, 1,
                                    "Final image has no non-root USER; add a dedicated non-root user."))
    if ".github/workflows/" in f"/{rel}" and path.suffix in {".yml", ".yaml"}:
        for match in WORKFLOW_USES.finditer(text):
            uses = match.group(1).strip("'\"")
            if not uses.startswith(("./", "docker://")) and not SHA_PIN.search(uses):
                findings.append(Finding("ci/unpinned-action", rel, line_of(text, match.start()),
                                        f"Action '{uses}' is not pinned to a full commit SHA."))
        if re.search(r"(?m)^\s*permissions:\s*write-all\s*$", text):
            findings.append(Finding("ci/write-all-permissions", rel, 1,
                                    "Workflow grants write-all permissions; grant the least privilege needed."))
        if "pull_request_target" in text:
            findings.append(Finding("ci/pull-request-target", rel, 1,
                                    "pull_request_target runs with secrets in the base-repo context; review carefully and never check out untrusted head code."))
    return findings


def scan(root: Path, allowlist: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for path in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if not path.is_file() or path.name in SELF_FILES:
            continue
        rel = path.relative_to(root).as_posix()
        if allowed(rel, allowlist):
            continue
        findings.extend(scan_file(path, rel))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reusable security check (secrets, containers, CI).")
    parser.add_argument("root", nargs="?", default=".", help="Repository to scan (default: .)")
    parser.add_argument("--allowlist", type=Path, help="File of glob patterns to skip, one per line")
    parser.add_argument("--format", choices=["annotations", "json"], default="annotations")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    if not root.is_dir():
        parser.error(f"not a directory: {root}")
    findings = scan(root, load_allowlist(root, args.allowlist))
    if args.format == "json":
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        for f in findings:
            print(f"::{f.severity} file={f.path},line={f.line},title={f.rule}::{f.message}")
        print("::sandbox-summary::")
        print("## Security check")
        if findings:
            print(f"{len(findings)} finding(s). Fix them, or allowlist a reviewed false positive in `.security-check-allowlist`.\n")
            for f in findings:
                print(f"- `{f.rule}` - `{f.path}:{f.line}` - {f.message}")
        else:
            print("No findings: no committed secrets, .env files, unpinned bases/actions, root containers, or curl-pipe-shell installs detected.")
        print("::end-sandbox-summary::")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
