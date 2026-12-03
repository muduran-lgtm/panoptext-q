#!/usr/bin/env python3
"""
Panoptext.Q - Built-in Secret, Key & Sensitive Data Scanner
===========================================================
Blocks commits containing private keys, certificates, KEKs, API keys,
Argon2 hashes, forbidden secret files, real internal hostnames/IPs, or
personal filesystem paths. Used by `.githooks/pre-commit`, `.pre-commit-config.yaml`,
and GitHub Actions CI.

Usage:
  python3 scripts/secret_scan.py --staged        # Scan staged git files (pre-commit)
  python3 scripts/secret_scan.py --all           # Scan all tracked/working files
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from typing import List, Tuple


FORBIDDEN_BASENAMES = {
    "cert.pem",
    "key.pem",
    "kms_vault.json",
    "kms_master.kek",
    "users.json",
    "sessions.json",
    "license.json",
    "llm_config.json",
    ".env",
    "server.log",
    "mldsa-ca.key",
}

FORBIDDEN_EXTENSIONS = {
    ".pem", ".key", ".p12", ".pfx", ".kek", ".jks", ".crt", ".csr", ".crl", ".db", ".sqlite", ".sqlite3",
}

# Patterns that must NEVER appear in committed source/config files
SECRET_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("Private Key Block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("X.509 Certificate Block", re.compile(r"-----BEGIN CERTIFICATE-----")),
    ("Inline Master KEK Material", re.compile(r'"master_kek_b64"\s*:\s*"[A-Za-z0-9+/=]{20,}"')),
    ("Google / Gemini API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35}|AQ\.[0-9A-Za-z\-_]{30,})\b")),
    ("OpenAI / Anthropic / Generic Secret Key", re.compile(r"\b(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Argon2id Password Hash Literal", re.compile(r"\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+")),
    ("Hardcoded Default Password Literal", re.compile(r'PASSWORD_HASHER\.hash\("Password1"\)|PanoptextQ@2026')),
    ("Internal Lab IP Range (192.168.31.x)", re.compile(r"\b192\.168\.31\.\d{1,3}\b")),
    ("Internal Lab Hostname (qass1test)", re.compile(r"\bqass1test\b", re.IGNORECASE)),
    ("Personal Home Directory Path", re.compile(r"/home/[a-zA-Z0-9._-]+/(https-server|panoptextq)")),
]

# Files that are allowed to define regex rules referencing pattern names
SELF_ALLOWLIST = {
    "scripts/secret_scan.py",
    "test_security_hardening.py",
}


def get_staged_files(repo_root: str) -> List[str]:
    out = subprocess.check_output(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACM"],
        cwd=repo_root,
        text=True,
    )
    return [line.strip() for line in out.splitlines() if line.strip()]


def get_all_repo_files(repo_root: str) -> List[str]:
    if os.path.isdir(os.path.join(repo_root, ".git")):
        try:
            out = subprocess.check_output(
                ["git", "ls-files", "--cached", "--others", "--exclude-standard"],
                cwd=repo_root,
                text=True,
            )
            return sorted(line.strip() for line in out.splitlines() if line.strip())
        except Exception:
            pass
    results = []
    skip_dirs = {".git", "__pycache__", ".venv", "venv", "build", "dist", "ca", "certs"}
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            rel = os.path.relpath(os.path.join(root, fname), repo_root).replace("\\", "/")
            results.append(rel)
    return sorted(results)


def scan_files(repo_root: str, rel_paths: List[str]) -> List[str]:
    findings: List[str] = []

    for rel in rel_paths:
        rel_norm = rel.replace("\\", "/")
        base = os.path.basename(rel_norm)
        _, ext = os.path.splitext(base.lower())

        # Allow clean templates in default_configs/
        is_default_cfg = rel_norm.startswith("default_configs/")
        if base in FORBIDDEN_BASENAMES and not (is_default_cfg and base == "llm_config.json"):
            findings.append(f"[FORBIDDEN_FILE] {rel_norm}: secret/runtime file must not be committed.")
            continue

        if ext in FORBIDDEN_EXTENSIONS:
            findings.append(f"[FORBIDDEN_EXT] {rel_norm}: key/cert/database extension '{ext}' must not be committed.")
            continue

        if rel_norm in SELF_ALLOWLIST:
            continue

        abs_path = os.path.join(repo_root, rel_norm)
        if not os.path.isfile(abs_path):
            continue

        # Skip large binary files
        if os.path.getsize(abs_path) > 5 * 1024 * 1024:
            continue

        try:
            with open(abs_path, "r", encoding="utf-8", errors="ignore") as f:
                for lineno, line in enumerate(f, start=1):
                    for label, regex in SECRET_PATTERNS:
                        if regex.search(line):
                            findings.append(f"[{label}] {rel_norm}:{lineno}")
        except OSError:
            continue

    return findings


def run_external_scanners(repo_root: str, staged: bool) -> List[str]:
    """Invokes gitleaks or trufflehog automatically if available on PATH."""
    findings: List[str] = []
    gitleaks = shutil.which("gitleaks")
    if gitleaks:
        cmd = [gitleaks, "protect", "--staged", "--no-banner"] if staged else [gitleaks, "detect", "--source", repo_root, "--no-git", "--no-banner"]
        proc = subprocess.run(cmd, cwd=repo_root, capture_output=True, text=True)
        if proc.returncode != 0:
            findings.append(f"[gitleaks] Secrets detected:\n{proc.stdout}\n{proc.stderr}")
    return findings


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Panoptext.Q Secret & Sensitive Data Scanner")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--staged", action="store_true", help="Scan git staged files (for pre-commit)")
    group.add_argument("--all", action="store_true", help="Scan all repository working files")
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    args = parser.parse_args(argv)

    repo_root = os.path.abspath(args.repo)
    files = get_staged_files(repo_root) if args.staged else get_all_repo_files(repo_root)
    findings = scan_files(repo_root, files)
    findings.extend(run_external_scanners(repo_root, staged=args.staged))

    if findings:
        sys.stderr.write("SECRET SCAN FAILED — Commit/Build blocked:\n")
        for item in findings:
            sys.stderr.write(f"  - {item}\n")
        return 1

    print(f"[OK] Secret scan passed ({len(files)} files checked, 0 findings).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
