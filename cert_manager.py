#!/usr/bin/env python3
"""
Panoptext.Q - TLS Certificate Lifecycle & Source Manager
========================================================
Ensures certificates and private keys are NEVER stored in the repository and
are generated on first run or loaded from the configured certificate source.

Supported certificate sources (`PANOPTEXTQ_CERT_SOURCE`):
  - `self-signed` : Auto-generates ECDSA P-384 (`secp384r1`) certificate signed
                    strictly with `ecdsa-with-SHA384` on first run.
  - `custom-ca`   : Uses user-supplied certificate, key, and optional CA bundle
                    (`PANOPTEXTQ_CERT_FILE`, `PANOPTEXTQ_KEY_FILE`, `PANOPTEXTQ_CA_FILE`).
  - `acme`        : Integrates with ACME clients (`certbot` or `acme.sh`) to
                    provision/load CA-issued certificates automatically.
  - `ml-dsa`      : Uses an internal FIPS 204 ML-DSA CA (`mldsa_ca.py`, OpenSSL 3.5+)
                    for PQC server certificates and optional Agent/API mTLS.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
from typing import List, Optional, Tuple

import mldsa_ca


VALID_CERT_SOURCES = ("self-signed", "custom-ca", "acme", "ml-dsa")


def _default_sans(cn: str) -> List[str]:
    sans = ["DNS:localhost", "IP:127.0.0.1"]
    if cn and cn != "localhost":
        entry = f"DNS:{cn}"
        if entry not in sans:
            sans.append(entry)
    extra = os.environ.get("PANOPTEXTQ_CERT_SANS", "").strip()
    if extra:
        for item in extra.split(","):
            item = item.strip()
            if item and item not in sans:
                sans.append(item)
    return sans


def generate_self_signed_ecdsa_sha384(
    cert_path: str,
    key_path: str,
    common_name: str = "panoptextq.local",
    sans: Optional[List[str]] = None,
    days: int = 365,
    openssl_bin: str = "openssl",
) -> dict:
    """
    Generates an ECDSA P-384 (`secp384r1`) private key and X.509v3 certificate
    explicitly signed with `ecdsa-with-SHA384` (`-sha384`).
    """
    for target in (cert_path, key_path):
        parent = os.path.dirname(os.path.abspath(target))
        if parent:
            os.makedirs(parent, exist_ok=True)

    effective_sans = sans or _default_sans(common_name)
    san_ext = "subjectAltName=" + ",".join(effective_sans)

    cmd = [
        openssl_bin, "req", "-x509",
        "-newkey", "ec",
        "-pkeyopt", "ec_paramgen_curve:secp384r1",
        "-sha384",
        "-nodes",
        "-keyout", key_path,
        "-out", cert_path,
        "-days", str(days),
        "-subj", f"/CN={common_name}/O=Panoptext.Q Post-Quantum Platform",
        "-addext", "basicConstraints=critical,CA:FALSE",
        "-addext", "keyUsage=critical,digitalSignature",
        "-addext", "extendedKeyUsage=serverAuth",
        "-addext", san_ext,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"ECDSA-P384/SHA-384 certificate generation failed: {proc.stderr.strip()}")

    os.chmod(key_path, 0o600)
    os.chmod(cert_path, 0o644)
    return inspect_certificate(cert_path, openssl_bin=openssl_bin)


def inspect_certificate(cert_path: str, openssl_bin: str = "openssl") -> dict:
    """Inspects an X.509 certificate using OpenSSL CLI (supports both classical and ML-DSA certs)."""
    if not os.path.exists(cert_path):
        raise FileNotFoundError(f"Certificate not found: {cert_path}")

    text = subprocess.check_output(
        [openssl_bin, "x509", "-in", cert_path, "-noout", "-text"],
        text=True,
        stderr=subprocess.STDOUT,
    )
    fp = subprocess.check_output(
        [openssl_bin, "x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256"],
        text=True,
        stderr=subprocess.STDOUT,
    ).strip()

    sig_algo = "unknown"
    pub_algo = "unknown"
    subject = ""
    issuer = ""
    not_before = ""
    not_after = ""
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("Signature Algorithm:") and sig_algo == "unknown":
            sig_algo = s.split(":", 1)[1].strip()
        elif s.startswith("Public Key Algorithm:") and pub_algo == "unknown":
            pub_algo = s.split(":", 1)[1].strip()
        elif s.startswith("Subject:") and not subject:
            subject = s.split(":", 1)[1].strip()
        elif s.startswith("Issuer:") and not issuer:
            issuer = s.split(":", 1)[1].strip()
        elif s.startswith("Not Before:") and not not_before:
            not_before = s.split(":", 1)[1].strip()
        elif s.startswith("Not After :") and not not_after:
            not_after = s.split(":", 1)[1].strip()

    return {
        "cert_path": os.path.abspath(cert_path),
        "signature_algorithm": sig_algo,
        "public_key_algorithm": pub_algo,
        "subject": subject,
        "issuer": issuer,
        "not_before": not_before,
        "not_after": not_after,
        "sha256_fingerprint": fp.split("=", 1)[-1].strip(),
    }


def verify_cert_key_pair(cert_path: str, key_path: str, openssl_bin: str = "openssl") -> bool:
    """Verifies that `cert_path` and `key_path` correspond to the same public key."""
    cert_pub = subprocess.check_output(
        [openssl_bin, "x509", "-in", cert_path, "-noout", "-pubkey"],
        text=True,
        stderr=subprocess.STDOUT,
    ).strip()
    key_pub = subprocess.check_output(
        [openssl_bin, "pkey", "-in", key_path, "-pubout"],
        text=True,
        stderr=subprocess.STDOUT,
    ).strip()
    return cert_pub == key_pub


def provision_acme_certificate(
    domain: str,
    email: str,
    challenge: str = "standalone",
    webroot: Optional[str] = None,
    staging: bool = False,
    client: str = "certbot",
) -> Tuple[str, str]:
    """
    Invokes an ACME client (`certbot` or `acme.sh`) to obtain an ECDSA P-384
    TLS certificate for `domain`.
    """
    if not domain or domain.startswith("-") or any(c in domain for c in ("\x00", "\r", "\n", " ", "/", "\\")):
        raise ValueError("ACME provisioning requires a valid domain (PANOPTEXTQ_ACME_DOMAIN).")
    if email and (email.startswith("-") or any(c in email for c in ("\x00", "\r", "\n", " "))):
        raise ValueError("Invalid ACME email address.")

    if client == "certbot":
        certbot_bin = shutil.which("certbot")
        if not certbot_bin:
            raise RuntimeError("ACME client 'certbot' not found in PATH. Install certbot or use --client acme.sh.")
        cmd = [
            certbot_bin, "certonly", "--non-interactive", "--agree-tos",
            "--key-type", "ecdsa", "--elliptic-curve", "secp384r1",
            "-d", domain,
        ]
        if email:
            cmd.extend(["--email", email])
        else:
            cmd.append("--register-unsafely-without-email")
        if staging:
            cmd.append("--staging")
        if challenge == "webroot":
            if not webroot:
                raise ValueError("webroot challenge requires --webroot / PANOPTEXTQ_ACME_WEBROOT.")
            cmd.extend(["--webroot", "-w", webroot])
        else:
            cmd.append("--standalone")

        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"certbot failed: {proc.stderr.strip() or proc.stdout.strip()}")
        live_dir = f"/etc/letsencrypt/live/{domain}"
        return os.path.join(live_dir, "fullchain.pem"), os.path.join(live_dir, "privkey.pem")

    if client == "acme.sh":
        acme_bin = shutil.which("acme.sh") or os.path.expanduser("~/.acme.sh/acme.sh")
        if not os.path.exists(acme_bin):
            raise RuntimeError("ACME client 'acme.sh' not found.")
        cmd = [acme_bin, "--issue", "-d", domain, "--keylength", "ec-384"]
        if staging:
            cmd.append("--staging")
        if challenge == "webroot":
            if not webroot:
                raise ValueError("webroot challenge requires --webroot.")
            cmd.extend(["-w", webroot])
        else:
            cmd.append("--standalone")
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"acme.sh failed: {proc.stderr.strip() or proc.stdout.strip()}")
        ecc_dir = os.path.expanduser(f"~/.acme.sh/{domain}_ecc")
        return os.path.join(ecc_dir, "fullchain.cer"), os.path.join(ecc_dir, f"{domain}.key")

    raise ValueError(f"Unsupported ACME client '{client}'. Choose 'certbot' or 'acme.sh'.")


def ensure_server_certificates(
    base_dir: str,
    source: Optional[str] = None,
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
    ca_file: Optional[str] = None,
    profile_name: str = "default",
) -> dict:
    """
    Resolves (and when appropriate, auto-generates on first run) server TLS
    certificates according to `PANOPTEXTQ_CERT_SOURCE`.

    Returns dict with:
      `source`, `cert_file`, `key_file`, `ca_file`, `generated`, `info`
    """
    selected_source = (source or os.environ.get("PANOPTEXTQ_CERT_SOURCE") or "self-signed").strip().lower()
    if selected_source not in VALID_CERT_SOURCES:
        raise ValueError(
            f"Unsupported certificate source '{selected_source}'. Valid sources: {', '.join(VALID_CERT_SOURCES)}"
        )

    default_cert = cert_file or os.environ.get("PANOPTEXTQ_CERT_FILE") or os.path.join(base_dir, "cert.pem")
    default_key = key_file or os.environ.get("PANOPTEXTQ_KEY_FILE") or os.path.join(base_dir, "key.pem")
    resolved_ca = ca_file or os.environ.get("PANOPTEXTQ_CA_FILE") or None
    cn = os.environ.get("PANOPTEXTQ_CERT_CN") or socket.gethostname() or "panoptextq.local"

    if selected_source == "self-signed":
        generated = False
        if not os.path.exists(default_cert) or not os.path.exists(default_key):
            info = generate_self_signed_ecdsa_sha384(default_cert, default_key, common_name=cn)
            generated = True
        else:
            if not verify_cert_key_pair(default_cert, default_key):
                raise RuntimeError(
                    f"Existing certificate ({default_cert}) and private key ({default_key}) do not match."
                )
            info = inspect_certificate(default_cert)
        return {
            "source": "self-signed",
            "cert_file": default_cert,
            "key_file": default_key,
            "ca_file": resolved_ca,
            "generated": generated,
            "info": info,
        }

    if selected_source == "custom-ca":
        if not os.path.exists(default_cert) or not os.path.exists(default_key):
            raise FileNotFoundError(
                "Certificate source 'custom-ca' requires existing PANOPTEXTQ_CERT_FILE and PANOPTEXTQ_KEY_FILE."
            )
        if not verify_cert_key_pair(default_cert, default_key):
            raise RuntimeError("Custom CA certificate and private key do not match.")
        info = inspect_certificate(default_cert)
        return {
            "source": "custom-ca",
            "cert_file": default_cert,
            "key_file": default_key,
            "ca_file": resolved_ca,
            "generated": False,
            "info": info,
        }

    if selected_source == "acme":
        domain = os.environ.get("PANOPTEXTQ_ACME_DOMAIN", "").strip()
        live_dir = os.environ.get("PANOPTEXTQ_ACME_LIVE_DIR", "").strip()
        if not live_dir and domain:
            live_dir = f"/etc/letsencrypt/live/{domain}"

        acme_cert = cert_file or os.environ.get("PANOPTEXTQ_CERT_FILE") or (
            os.path.join(live_dir, "fullchain.pem") if live_dir else default_cert
        )
        acme_key = key_file or os.environ.get("PANOPTEXTQ_KEY_FILE") or (
            os.path.join(live_dir, "privkey.pem") if live_dir else default_key
        )
        generated = False
        if not os.path.exists(acme_cert) or not os.path.exists(acme_key):
            if os.environ.get("PANOPTEXTQ_ACME_AUTO_PROVISION", "0") == "1":
                acme_cert, acme_key = provision_acme_certificate(
                    domain=domain,
                    email=os.environ.get("PANOPTEXTQ_ACME_EMAIL", ""),
                    challenge=os.environ.get("PANOPTEXTQ_ACME_CHALLENGE", "standalone"),
                    webroot=os.environ.get("PANOPTEXTQ_ACME_WEBROOT"),
                    staging=os.environ.get("PANOPTEXTQ_ACME_STAGING", "0") == "1",
                    client=os.environ.get("PANOPTEXTQ_ACME_CLIENT", "certbot"),
                )
                generated = True
            else:
                raise FileNotFoundError(
                    f"ACME certificate/key not found at {acme_cert} / {acme_key}. "
                    "Run `python3 cert_manager.py provision --source acme --domain <domain>` "
                    "or set PANOPTEXTQ_ACME_AUTO_PROVISION=1."
                )
        if not verify_cert_key_pair(acme_cert, acme_key):
            raise RuntimeError("ACME certificate and private key do not match.")
        info = inspect_certificate(acme_cert)
        return {
            "source": "acme",
            "cert_file": acme_cert,
            "key_file": acme_key,
            "ca_file": resolved_ca,
            "generated": generated,
            "info": info,
        }

    if selected_source == "ml-dsa":
        ca_dir = os.environ.get("PANOPTEXTQ_MLDSA_CA_DIR") or os.path.join(base_dir, "ca")
        default_alg = "ML-DSA-87" if profile_name == "cnsa2" else "ML-DSA-65"
        alg = os.environ.get("PANOPTEXTQ_MLDSA_ALG", default_alg)
        ca = mldsa_ca.MLDSACertificateAuthority(ca_dir=ca_dir, algorithm=alg)
        generated = False
        if not ca.is_initialized():
            ca.init_ca()
            generated = True

        srv_cert = cert_file or os.environ.get("PANOPTEXTQ_CERT_FILE") or os.path.join(ca_dir, "certs", "server-mldsa.crt")
        srv_key = key_file or os.environ.get("PANOPTEXTQ_KEY_FILE") or os.path.join(ca_dir, "certs", "server-mldsa.key")
        if not os.path.exists(srv_cert) or not os.path.exists(srv_key):
            rec = ca.issue_server_cert(common_name=cn, sans=_default_sans(cn))
            srv_cert = rec["cert_path"]
            srv_key = rec["key_path"]
            generated = True

        info = inspect_certificate(srv_cert)
        return {
            "source": "ml-dsa",
            "cert_file": srv_cert,
            "key_file": srv_key,
            "ca_file": resolved_ca or ca.ca_cert_path,
            "generated": generated,
            "info": info,
        }

    raise RuntimeError("Unreachable")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Panoptext.Q TLS Certificate Manager")
    sub = parser.add_subparsers(dest="command", required=True)

    p_prov = sub.add_parser("provision", help="Provision a server certificate from the selected source")
    p_prov.add_argument("--source", choices=VALID_CERT_SOURCES, default="self-signed")
    p_prov.add_argument("--base-dir", default=os.path.dirname(os.path.abspath(__file__)))
    p_prov.add_argument("--cn", default="panoptextq.local")
    p_prov.add_argument("--domain", default="")
    p_prov.add_argument("--email", default="")
    p_prov.add_argument("--challenge", choices=["standalone", "webroot"], default="standalone")
    p_prov.add_argument("--webroot", default="")
    p_prov.add_argument("--staging", action="store_true")
    p_prov.add_argument("--client", choices=["certbot", "acme.sh"], default="certbot")

    p_insp = sub.add_parser("inspect", help="Inspect an existing certificate")
    p_insp.add_argument("--cert", required=True)

    args = parser.parse_args(argv)
    if args.command == "inspect":
        print(json.dumps(inspect_certificate(args.cert), indent=2))
        return 0
    if args.command == "provision":
        if args.source == "acme":
            cert_p, key_p = provision_acme_certificate(
                domain=args.domain or args.cn,
                email=args.email,
                challenge=args.challenge,
                webroot=args.webroot or None,
                staging=args.staging,
                client=args.client,
            )
            print(json.dumps({"cert_file": cert_p, "key_file": key_p, "info": inspect_certificate(cert_p)}, indent=2))
            return 0
        os.environ["PANOPTEXTQ_CERT_CN"] = args.cn
        res = ensure_server_certificates(base_dir=args.base_dir, source=args.source)
        print(json.dumps(res, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
