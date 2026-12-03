#!/usr/bin/env python3
"""
Panoptext.Q - Optional ML-DSA Internal CA Tool (OpenSSL 3.5 / NIST FIPS 204)
============================================================================
Provides an internal post-quantum Certificate Authority using OpenSSL 3.5's
native ML-DSA (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`) signature algorithms for:
  - Internal PQC TLS server certificates
  - Agent & API client certificates for mutual TLS (mTLS)
  - Verification and revocation tracking (CRL)

Usage:
  python3 mldsa_ca.py init-ca --ca-dir ./ca --alg ML-DSA-65
  python3 mldsa_ca.py issue-server --ca-dir ./ca --cn panoptextq.local --san DNS:localhost,IP:127.0.0.1 --out-dir ./certs
  python3 mldsa_ca.py issue-agent --ca-dir ./ca --agent-id sensor-01 --out-dir ./certs
  python3 mldsa_ca.py verify --ca-dir ./ca --cert ./certs/sensor-01.crt
  python3 mldsa_ca.py revoke --ca-dir ./ca --cert ./certs/sensor-01.crt
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import List, Optional, Tuple


SUPPORTED_MLDSA_ALGORITHMS = ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")


def check_openssl_mldsa_support(openssl_bin: str = "openssl") -> Tuple[bool, str]:
    """Checks whether the installed OpenSSL binary supports native FIPS 204 ML-DSA."""
    resolved = shutil.which(openssl_bin) or openssl_bin
    try:
        ver = subprocess.check_output([resolved, "version"], text=True, stderr=subprocess.STDOUT).strip()
        sigs = subprocess.check_output(
            [resolved, "list", "-signature-algorithms"],
            text=True,
            stderr=subprocess.STDOUT,
        )
        if "ML-DSA-65" in sigs and "ML-DSA-87" in sigs:
            return True, ver
        return False, f"{ver} (ML-DSA algorithms not advertised; OpenSSL 3.5+ required)"
    except Exception as exc:
        return False, f"OpenSSL check failed: {exc}"


def _run_openssl(args: List[str], openssl_bin: str = "openssl") -> str:
    cmd = [openssl_bin] + args
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"OpenSSL command failed ({' '.join(cmd)}): {proc.stderr.strip() or proc.stdout.strip()}"
        )
    return proc.stdout


class MLDSACertificateAuthority:
    """Internal Post-Quantum Certificate Authority backed by OpenSSL 3.5 ML-DSA."""

    def __init__(self, ca_dir: str, algorithm: str = "ML-DSA-65", openssl_bin: str = "openssl"):
        if algorithm not in SUPPORTED_MLDSA_ALGORITHMS:
            raise ValueError(
                f"Unsupported ML-DSA algorithm '{algorithm}'. Choose from: {', '.join(SUPPORTED_MLDSA_ALGORITHMS)}"
            )
        self.ca_dir = os.path.abspath(ca_dir)
        self.algorithm = algorithm
        self.openssl_bin = openssl_bin

        self.ca_key_path = os.path.join(self.ca_dir, "mldsa-ca.key")
        self.ca_cert_path = os.path.join(self.ca_dir, "mldsa-ca.crt")
        self.serial_path = os.path.join(self.ca_dir, "serial")
        self.index_path = os.path.join(self.ca_dir, "index.txt")
        self.crl_path = os.path.join(self.ca_dir, "mldsa-ca.crl")
        self.meta_path = os.path.join(self.ca_dir, "ca_metadata.json")
        self.issued_dir = os.path.join(self.ca_dir, "issued")
        self.ca_conf_path = os.path.join(self.ca_dir, "openssl_ca.cnf")

    def _ensure_support(self) -> None:
        ok, info = check_openssl_mldsa_support(self.openssl_bin)
        if not ok:
            raise RuntimeError(f"ML-DSA internal CA requires OpenSSL 3.5+: {info}")

    def _write_ca_conf(self) -> None:
        conf = f"""[ca]
default_ca = CA_default

[CA_default]
dir               = {self.ca_dir}
certs             = $dir/issued
new_certs_dir     = $dir/issued
database          = $dir/index.txt
serial            = $dir/serial
certificate       = $dir/mldsa-ca.crt
private_key       = $dir/mldsa-ca.key
default_days      = 365
default_crl_days  = 30
default_md        = default
policy            = policy_loose
unique_subject    = no
copy_extensions   = copy

[policy_loose]
commonName              = supplied
organizationName        = optional
organizationalUnitName  = optional
countryName             = optional
"""
        with open(self.ca_conf_path, "w", encoding="utf-8") as f:
            f.write(conf)

    def _load_meta(self) -> dict:
        if os.path.exists(self.meta_path):
            with open(self.meta_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {"algorithm": self.algorithm, "issued": [], "revoked": []}

    def _save_meta(self, meta: dict) -> None:
        with open(self.meta_path, "w", encoding="utf-8") as f:
            json.dump(meta, f, indent=2, ensure_ascii=False)

    def is_initialized(self) -> bool:
        return os.path.exists(self.ca_key_path) and os.path.exists(self.ca_cert_path)

    def init_ca(
        self,
        common_name: str = "Panoptext.Q Internal ML-DSA Root CA",
        organization: str = "Panoptext.Q Post-Quantum PKI",
        days: int = 3650,
        force: bool = False,
    ) -> dict:
        self._ensure_support()
        os.makedirs(self.ca_dir, mode=0o700, exist_ok=True)
        os.makedirs(self.issued_dir, mode=0o755, exist_ok=True)

        if self.is_initialized() and not force:
            return {
                "status": "existing",
                "ca_cert": self.ca_cert_path,
                "ca_key": self.ca_key_path,
                "algorithm": self._load_meta().get("algorithm", self.algorithm),
            }

        # 1. Generate ML-DSA Root CA private key
        _run_openssl(
            ["genpkey", "-algorithm", self.algorithm, "-out", self.ca_key_path],
            self.openssl_bin,
        )
        os.chmod(self.ca_key_path, 0o600)

        # 2. Generate self-signed Root CA X.509v3 certificate
        subj = f"/CN={common_name}/O={organization}"
        _run_openssl(
            [
                "req", "-new", "-x509",
                "-key", self.ca_key_path,
                "-out", self.ca_cert_path,
                "-days", str(days),
                "-subj", subj,
                "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash",
            ],
            self.openssl_bin,
        )
        os.chmod(self.ca_cert_path, 0o644)

        # 3. Initialize OpenSSL CA database files
        with open(self.index_path, "w", encoding="utf-8") as f:
            f.write("")
        with open(self.serial_path, "w", encoding="utf-8") as f:
            f.write(secrets.token_hex(8).upper() + "\n")
        self._write_ca_conf()

        meta = {
            "common_name": common_name,
            "organization": organization,
            "algorithm": self.algorithm,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "ca_cert": self.ca_cert_path,
            "issued": [],
            "revoked": [],
        }
        self._save_meta(meta)
        return {
            "status": "initialized",
            "ca_cert": self.ca_cert_path,
            "ca_key": self.ca_key_path,
            "algorithm": self.algorithm,
        }

    def _issue_leaf(
        self,
        common_name: str,
        out_dir: str,
        file_prefix: str,
        eku: str,
        sans: Optional[List[str]] = None,
        days: int = 365,
        role: str = "server",
    ) -> dict:
        self._ensure_support()
        if not self.is_initialized():
            raise RuntimeError(f"ML-DSA CA not initialized in {self.ca_dir}. Run init-ca first.")

        os.makedirs(out_dir, exist_ok=True)
        key_path = os.path.join(out_dir, f"{file_prefix}.key")
        cert_path = os.path.join(out_dir, f"{file_prefix}.crt")
        csr_path = os.path.join(out_dir, f"{file_prefix}.csr")

        # 1. Generate leaf ML-DSA key
        _run_openssl(["genpkey", "-algorithm", self.algorithm, "-out", key_path], self.openssl_bin)
        os.chmod(key_path, 0o600)

        # 2. Create CSR
        subj = f"/CN={common_name}/O=Panoptext.Q {role.title()}"
        _run_openssl(["req", "-new", "-key", key_path, "-out", csr_path, "-subj", subj], self.openssl_bin)

        # 3. Build leaf extensions file
        ext_lines = [
            "basicConstraints=critical,CA:FALSE",
            "keyUsage=critical,digitalSignature",
            f"extendedKeyUsage={eku}",
            "subjectKeyIdentifier=hash",
            "authorityKeyIdentifier=keyid,issuer",
        ]
        if sans:
            ext_lines.append("subjectAltName=" + ",".join(sans))

        with tempfile.NamedTemporaryFile("w", suffix=".ext", delete=False, encoding="utf-8") as ext_f:
            ext_f.write("\n".join(ext_lines) + "\n")
            ext_path = ext_f.name

        try:
            self._write_ca_conf()
            _run_openssl(
                [
                    "ca", "-batch",
                    "-config", self.ca_conf_path,
                    "-in", csr_path,
                    "-out", cert_path,
                    "-days", str(days),
                    "-extfile", ext_path,
                    "-notext",
                ],
                self.openssl_bin,
            )
            os.chmod(cert_path, 0o644)
        finally:
            for p in (ext_path, csr_path):
                if os.path.exists(p):
                    try:
                        os.unlink(p)
                    except OSError:
                        pass

        serial_out = _run_openssl(["x509", "-in", cert_path, "-noout", "-serial"], self.openssl_bin).strip()
        serial_hex = serial_out.split("=", 1)[-1].strip()
        fp_out = _run_openssl(
            ["x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256"],
            self.openssl_bin,
        ).strip()
        fingerprint = fp_out.split("=", 1)[-1].strip()

        record = {
            "role": role,
            "common_name": common_name,
            "sans": sans or [],
            "algorithm": self.algorithm,
            "serial": serial_hex,
            "sha256_fingerprint": fingerprint,
            "cert_path": os.path.abspath(cert_path),
            "key_path": os.path.abspath(key_path),
            "ca_cert_path": self.ca_cert_path,
            "issued_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "days": days,
        }
        meta = self._load_meta()
        meta.setdefault("issued", []).append(record)
        self._save_meta(meta)
        return record

    def issue_server_cert(
        self,
        common_name: str = "panoptextq.local",
        sans: Optional[List[str]] = None,
        out_dir: Optional[str] = None,
        days: int = 365,
        file_prefix: str = "server-mldsa",
    ) -> dict:
        effective_sans = sans or [f"DNS:{common_name}", "DNS:localhost", "IP:127.0.0.1"]
        target_dir = out_dir or os.path.join(self.ca_dir, "certs")
        return self._issue_leaf(
            common_name=common_name,
            out_dir=target_dir,
            file_prefix=file_prefix,
            eku="serverAuth",
            sans=effective_sans,
            days=days,
            role="server",
        )

    def issue_agent_cert(
        self,
        agent_id: str,
        out_dir: Optional[str] = None,
        days: int = 365,
        extra_sans: Optional[List[str]] = None,
    ) -> dict:
        safe_name = "".join(c if (c.isalnum() or c in "-_.") else "_" for c in agent_id).strip("._") or "agent"
        sans = [f"URI:urn:panoptextq:agent:{safe_name}"]
        if extra_sans:
            sans.extend(extra_sans)
        target_dir = out_dir or os.path.join(self.ca_dir, "agents")
        return self._issue_leaf(
            common_name=agent_id,
            out_dir=target_dir,
            file_prefix=f"agent-{safe_name}",
            eku="clientAuth",
            sans=sans,
            days=days,
            role="agent",
        )

    def verify_cert(self, cert_path: str, check_crl: bool = False) -> Tuple[bool, str]:
        self._ensure_support()
        args = ["verify", "-CAfile", self.ca_cert_path]
        if check_crl and os.path.exists(self.crl_path):
            args.extend(["-crl_check", "-CRLfile", self.crl_path])
        args.append(cert_path)
        proc = subprocess.run([self.openssl_bin] + args, capture_output=True, text=True)
        out = (proc.stdout + " " + proc.stderr).strip()
        return proc.returncode == 0, out

    def revoke_cert(self, cert_path: str) -> dict:
        self._ensure_support()
        self._write_ca_conf()
        _run_openssl(
            ["ca", "-batch", "-config", self.ca_conf_path, "-revoke", cert_path],
            self.openssl_bin,
        )
        crl_path = self.generate_crl()
        meta = self._load_meta()
        meta.setdefault("revoked", []).append({
            "cert_path": os.path.abspath(cert_path),
            "revoked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        })
        self._save_meta(meta)
        return {"status": "revoked", "cert_path": os.path.abspath(cert_path), "crl_path": crl_path}

    def generate_crl(self) -> str:
        self._ensure_support()
        self._write_ca_conf()
        _run_openssl(
            ["ca", "-batch", "-config", self.ca_conf_path, "-gencrl", "-out", self.crl_path],
            self.openssl_bin,
        )
        os.chmod(self.crl_path, 0o644)
        return self.crl_path

    def list_issued(self) -> List[dict]:
        return list(self._load_meta().get("issued", []))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Panoptext.Q Optional ML-DSA Internal CA Tool (OpenSSL 3.5 / FIPS 204)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init-ca", help="Initialize an internal ML-DSA Root CA")
    p_init.add_argument("--ca-dir", default="./ca")
    p_init.add_argument("--alg", default="ML-DSA-65", choices=SUPPORTED_MLDSA_ALGORITHMS)
    p_init.add_argument("--cn", default="Panoptext.Q Internal ML-DSA Root CA")
    p_init.add_argument("--days", type=int, default=3650)
    p_init.add_argument("--force", action="store_true")

    p_srv = sub.add_parser("issue-server", help="Issue an ML-DSA TLS server certificate")
    p_srv.add_argument("--ca-dir", default="./ca")
    p_srv.add_argument("--alg", default="ML-DSA-65", choices=SUPPORTED_MLDSA_ALGORITHMS)
    p_srv.add_argument("--cn", default="panoptextq.local")
    p_srv.add_argument("--san", default="DNS:localhost,DNS:panoptextq.local,IP:127.0.0.1")
    p_srv.add_argument("--out-dir", default="./certs")
    p_srv.add_argument("--days", type=int, default=365)

    p_agt = sub.add_parser("issue-agent", help="Issue an ML-DSA client/agent certificate for mTLS")
    p_agt.add_argument("--ca-dir", default="./ca")
    p_agt.add_argument("--alg", default="ML-DSA-65", choices=SUPPORTED_MLDSA_ALGORITHMS)
    p_agt.add_argument("--agent-id", required=True)
    p_agt.add_argument("--out-dir", default="./certs")
    p_agt.add_argument("--days", type=int, default=365)

    p_ver = sub.add_parser("verify", help="Verify a certificate against the ML-DSA CA")
    p_ver.add_argument("--ca-dir", default="./ca")
    p_ver.add_argument("--cert", required=True)
    p_ver.add_argument("--check-crl", action="store_true")

    p_rev = sub.add_parser("revoke", help="Revoke a certificate and regenerate the CRL")
    p_rev.add_argument("--ca-dir", default="./ca")
    p_rev.add_argument("--cert", required=True)

    p_list = sub.add_parser("list", help="List issued certificates")
    p_list.add_argument("--ca-dir", default="./ca")

    args = parser.parse_args(argv)
    ca = MLDSACertificateAuthority(ca_dir=args.ca_dir, algorithm=getattr(args, "alg", "ML-DSA-65"))

    if args.command == "init-ca":
        res = ca.init_ca(common_name=args.cn, days=args.days, force=args.force)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "issue-server":
        sans = [s.strip() for s in args.san.split(",") if s.strip()]
        res = ca.issue_server_cert(common_name=args.cn, sans=sans, out_dir=args.out_dir, days=args.days)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "issue-agent":
        res = ca.issue_agent_cert(agent_id=args.agent_id, out_dir=args.out_dir, days=args.days)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "verify":
        ok, msg = ca.verify_cert(args.cert, check_crl=args.check_crl)
        print(json.dumps({"valid": ok, "detail": msg}, indent=2))
        return 0 if ok else 1
    if args.command == "revoke":
        res = ca.revoke_cert(args.cert)
        print(json.dumps(res, indent=2))
        return 0
    if args.command == "list":
        print(json.dumps(ca.list_issued(), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
