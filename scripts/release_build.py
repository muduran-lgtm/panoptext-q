#!/usr/bin/env python3
"""
Panoptext.Q - Deterministic Reproducible Release Builder, SBOM/CBOM & Signer
============================================================================
Produces bit-for-bit reproducible `.tar.gz` and `.zip` release archives using
SOURCE_DATE_EPOCH, along with:
  - CycloneDX 1.6 SBOM (Software Bill of Materials)
  - CycloneDX 1.6 CBOM (Cryptography Bill of Materials)
  - SHA256SUMS manifest
  - Optional GPG (`--sign-gpg`) and Cosign (`--sign-cosign`) signatures

Usage:
  SOURCE_DATE_EPOCH=1767225600 python3 scripts/release_build.py --version 2.3.0 --verify-reproducible
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from typing import Dict, List, Tuple


RELEASE_FILES = [
    "LICENSE",
    "NOTICE",
    "README.md",
    "SECURITY.md",
    "THREAT_MODEL.md",
    ".env.example",
    ".gitignore",
    ".pre-commit-config.yaml",
    "requirements.txt",
    "server.py",
    "crypto_profiles.py",
    "crypto_risk_model.py",
    "kek_providers.py",
    "llm_providers.py",
    "token_manager.py",
    "cert_manager.py",
    "mldsa_ca.py",
    "ct_monitor.py",
    "bgp_monitor.py",
    "license_manager.py",
    "install.sh",
    "uninstall.sh",
    "panoptextq.service",
    "openssl_pqc.cnf",
    "default_configs/bgp_config.json",
    "default_configs/ct_config.json",
    "default_configs/llm_config.json",
    "default_configs/network_topology.json",
    "default_configs/pdf_template_config.json",
    "default_configs/scanned_assets.json",
    "default_configs/scheduled_tasks.json",
    "default_configs/syslog_config.json",
    "scripts/secret_scan.py",
    "scripts/check_crypto_deps.py",
    "scripts/release_build.py",
]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def get_source_date_epoch() -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw:
        return int(raw)
    try:
        out = subprocess.check_output(["git", "log", "-1", "--format=%ct"], text=True, stderr=subprocess.DEVNULL).strip()
        if out:
            return int(out)
    except Exception:
        pass
    return 1767225600  # 2026-01-01T00:00:00Z fallback


def collect_release_files(repo_root: str) -> List[str]:
    found = []
    for rel in sorted(RELEASE_FILES):
        abs_p = os.path.join(repo_root, rel)
        if os.path.isfile(abs_p):
            found.append(rel)
    return found


def build_reproducible_tar_gz(
    repo_root: str,
    rel_files: List[str],
    out_path: str,
    root_prefix: str,
    epoch: int,
) -> str:
    """Creates a byte-for-byte reproducible .tar.gz archive."""
    raw_tar_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_tar_buf, mode="w", format=tarfile.GNU_FORMAT) as tf:
        for rel in sorted(rel_files):
            abs_p = os.path.join(repo_root, rel)
            with open(abs_p, "rb") as src:
                data = src.read()
            ti = tarfile.TarInfo(name=f"{root_prefix}/{rel}")
            ti.size = len(data)
            ti.mtime = epoch
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            ti.mode = 0o755 if rel.endswith(".sh") or rel.startswith("scripts/") else 0o644
            tf.addfile(ti, io.BytesIO(data))

    # Deterministic gzip wrapper with filename="" and mtime=0
    with open(out_path, "wb") as out_f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out_f, mtime=0, compresslevel=9) as gz:
            gz.write(raw_tar_buf.getvalue())
    return sha256_file(out_path)


def build_reproducible_zip(
    repo_root: str,
    rel_files: List[str],
    out_path: str,
    root_prefix: str,
    epoch: int,
) -> str:
    """Creates a byte-for-byte reproducible .zip archive."""
    dt = datetime.fromtimestamp(epoch, tz=timezone.utc)
    zip_date = (max(1980, dt.year), dt.month, dt.day, dt.hour, dt.minute, dt.second)

    with zipfile.ZipFile(out_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in sorted(rel_files):
            abs_p = os.path.join(repo_root, rel)
            with open(abs_p, "rb") as src:
                data = src.read()
            zi = zipfile.ZipInfo(filename=f"{root_prefix}/{rel}", date_time=zip_date)
            zi.compress_type = zipfile.ZIP_DEFLATED
            perm = 0o755 if rel.endswith(".sh") or rel.startswith("scripts/") else 0o644
            zi.external_attr = (perm & 0xFFFF) << 16
            zf.writestr(zi, data)
    return sha256_file(out_path)


def generate_sbom_cdx(repo_root: str, rel_files: List[str], version: str, epoch: int) -> dict:
    """Generates a deterministic CycloneDX 1.6 SBOM for Panoptext.Q."""
    ts = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, f'panoptextq-sbom-{version}-{epoch}')}"

    try:
        import cryptography
        crypto_ver = cryptography.__version__
    except Exception:
        crypto_ver = "unknown"

    try:
        openssl_ver = subprocess.check_output(["openssl", "version"], text=True).strip()
    except Exception:
        openssl_ver = "unknown"

    file_components = []
    for rel in sorted(rel_files):
        abs_p = os.path.join(repo_root, rel)
        file_components.append({
            "type": "file",
            "bom-ref": f"file:{rel}",
            "name": rel,
            "hashes": [{"alg": "SHA-256", "content": sha256_file(abs_p)}],
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/panoptextq@{version}",
                "name": "Panoptext.Q",
                "version": version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": f"pkg:pypi/cryptography@{crypto_ver}",
                "name": "cryptography",
                "version": crypto_ver,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {
                "type": "library",
                "bom-ref": "pkg:generic/openssl",
                "name": "OpenSSL",
                "version": openssl_ver,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            {
                "type": "library",
                "bom-ref": "pkg:generic/libsodium",
                "name": "libsodium",
                "version": "system-mandatory",
                "licenses": [{"license": {"id": "ISC"}}],
            },
            *file_components,
        ],
    }


def generate_self_cbom_cdx(version: str, epoch: int) -> dict:
    """Generates a deterministic CycloneDX 1.6 CBOM of Panoptext.Q's own crypto primitives."""
    ts = datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    serial = f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, f'panoptextq-cbom-{version}-{epoch}')}"

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/panoptextq@{version}",
                "name": "Panoptext.Q",
                "version": version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:tls-1.3",
                "name": "TLSv1.3",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": "1.3",
                        "cipherSuites": [
                            {"name": "TLS_AES_256_GCM_SHA384"},
                            {"name": "TLS_CHACHA20_POLY1305_SHA256"},
                        ],
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:kem:x25519mlkem768",
                "name": "X25519MLKEM768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "nistQuantumSecurityLevel": 3,
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:kem:mlkem1024",
                "name": "ML-KEM-1024 / SecP384r1MLKEM1024",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "nistQuantumSecurityLevel": 5,
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:sig:ml-dsa-65",
                "name": "ML-DSA-65 / ML-DSA-87 (FIPS 204 Internal CA & mTLS)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "nistQuantumSecurityLevel": 5,
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:sig:ecdsa-sha384",
                "name": "ecdsa-with-SHA384 (secp384r1)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "curve": "secp384r1",
                        "classicalSecurityLevel": 192,
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:aead:aes-256-gcm",
                "name": "AES-256-GCM (Envelope DEK/KEK Wrapping)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "mode": "gcm",
                        "classicalSecurityLevel": 256,
                        "nistQuantumSecurityLevel": 5,
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:kdf:argon2id",
                "name": "Argon2id (RFC 9106 via mandatory libsodium)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kdf",
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto:hash:sha-256",
                "name": "SHA-256 (Server-side Token Hashing)",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "hash",
                        "classicalSecurityLevel": 256,
                    },
                },
            },
        ],
    }


def build_all(repo_root: str, version: str, out_dir: str, epoch: int) -> Dict[str, str]:
    os.makedirs(out_dir, exist_ok=True)
    rel_files = collect_release_files(repo_root)
    prefix = f"panoptextq-{version}"

    tar_path = os.path.join(out_dir, f"{prefix}.tar.gz")
    zip_path = os.path.join(out_dir, f"{prefix}.zip")
    sbom_path = os.path.join(out_dir, f"{prefix}-sbom.cdx.json")
    cbom_path = os.path.join(out_dir, f"{prefix}-cbom.cdx.json")

    hashes: Dict[str, str] = {}
    hashes[os.path.basename(tar_path)] = build_reproducible_tar_gz(repo_root, rel_files, tar_path, prefix, epoch)
    hashes[os.path.basename(zip_path)] = build_reproducible_zip(repo_root, rel_files, zip_path, prefix, epoch)

    sbom = generate_sbom_cdx(repo_root, rel_files, version, epoch)
    with open(sbom_path, "w", encoding="utf-8") as f:
        json.dump(sbom, f, indent=2, sort_keys=True, ensure_ascii=False)
        f.write("\n")
    hashes[os.path.basename(sbom_path)] = sha256_file(sbom_path)

    cbom = generate_self_cbom_cdx(version, epoch)
    with open(cbom_path, "w", encoding="utf-8") as f:
        json.dump(cbom, f, indent=2, sort_keys=True, ensure_ascii=False)
        f.write("\n")
    hashes[os.path.basename(cbom_path)] = sha256_file(cbom_path)

    sums_path = os.path.join(out_dir, "SHA256SUMS")
    with open(sums_path, "w", encoding="utf-8") as f:
        for fname in sorted(hashes.keys()):
            f.write(f"{hashes[fname]}  {fname}\n")
    return hashes


def sign_artifacts(out_dir: str, use_gpg: bool = False, use_cosign: bool = False, gpg_key: str = "") -> List[str]:
    signed = []
    targets = [
        os.path.join(out_dir, f)
        for f in sorted(os.listdir(out_dir))
        if f == "SHA256SUMS" or f.endswith((".tar.gz", ".zip", ".cdx.json"))
    ]
    if use_gpg:
        gpg_bin = shutil.which("gpg")
        if not gpg_bin:
            raise RuntimeError("gpg not found in PATH.")
        for t in targets:
            cmd = [gpg_bin, "--armor", "--detach-sign", "--yes"]
            if gpg_key:
                cmd.extend(["--local-user", gpg_key])
            cmd.append(t)
            subprocess.check_call(cmd)
            signed.append(t + ".asc")

    if use_cosign:
        cosign_bin = shutil.which("cosign")
        if not cosign_bin:
            raise RuntimeError("cosign not found in PATH.")
        for t in targets:
            bundle_path = t + ".bundle"
            subprocess.check_call([cosign_bin, "sign-blob", "--yes", "--bundle", bundle_path, t])
            signed.append(bundle_path)

    return signed


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Panoptext.Q Reproducible Release Builder")
    parser.add_argument("--version", required=True, help="Release version string (e.g., 2.3.0)")
    parser.add_argument("--out-dir", default="./dist")
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--verify-reproducible", action="store_true")
    parser.add_argument("--sign-gpg", action="store_true")
    parser.add_argument("--gpg-key", default="")
    parser.add_argument("--sign-cosign", action="store_true")
    args = parser.parse_args(argv)

    epoch = get_source_date_epoch()
    repo_root = os.path.abspath(args.repo)
    out_dir = os.path.abspath(args.out_dir)

    hashes1 = build_all(repo_root, args.version, out_dir, epoch)

    if args.verify_reproducible:
        with tempfile.TemporaryDirectory() as tmp_dir:
            hashes2 = build_all(repo_root, args.version, tmp_dir, epoch)
            if hashes1 != hashes2:
                sys.stderr.write("REPRODUCIBILITY CHECK FAILED: two builds produced different hashes!\n")
                sys.stderr.write(f"Build 1: {hashes1}\nBuild 2: {hashes2}\n")
                return 1
        print("[OK] Reproducible build verified: two independent builds are bit-for-bit identical.")

    if args.sign_gpg or args.sign_cosign:
        signed = sign_artifacts(out_dir, use_gpg=args.sign_gpg, use_cosign=args.sign_cosign, gpg_key=args.gpg_key)
        print(f"[OK] Signed {len(signed)} artifact(s).")

    print(json.dumps({"version": args.version, "source_date_epoch": epoch, "sha256": hashes1}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
