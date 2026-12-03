#!/usr/bin/env python3
"""
Panoptext.Q - Dual-Axis & Separated KEX / Signature Risk Model
==============================================================
Implements NSA CNSA 2.0 & Cloudflare-aligned cryptographic scoring:
  1. Strict separation of Classical Security vs. Quantum / Cryptanalysis Risk
     (two independent axes; NEVER averaged into a single blended score).
  2. Strict separation of Key Exchange (KEX / HNDL) vs. Signature / Identity (PKI).
  3. RSA-2048 is NEVER classified as "safe", "secure", or green on any axis
     (Classical = Warning/Legacy Margin; Quantum = Danger/Shor-Vulnerable).
  4. Static TLS_RSA_* (no Perfect Forward Secrecy) is placed in the highest
     critical red band (100/100 Quantum HNDL + Critical Classical).
  5. Exact Quantum-axis parity between RSA and ECC (Shor's algorithm breaks
     both RSA and ECC in polynomial time; equal quantum risk points).
  6. Hybrid PQ KEX (e.g. X25519MLKEM768) turns the KEX axis GREEN while
     classical RSA/ECDSA certificates keep the Signature/Identity axis OPEN (RED).
"""

from __future__ import annotations

import re
from typing import Optional


BROKEN_CIPHER_RE = re.compile(r"(?:RC4|3DES|\bDES\b|MD5|\bNULL\b|EXPORT|RC2)")
PQC_KEX_MARKERS = ("MLKEM", "ML-KEM", "KYBER", "X25519MLKEM", "SECP384R1MLKEM", "SECP256R1MLKEM", "FIPS 203")
PQC_SIG_MARKERS = ("ML-DSA", "MLDSA", "SLH-DSA", "SLHDSA", "DILITHIUM", "FALCON", "SPHINCS", "FIPS 204", "FIPS 205")


def is_static_rsa_cipher(cipher_name: str, tls_version: str = "", kex_status: str = "") -> bool:
    """
    Detects Static RSA key exchange (TLS_RSA_* — no Perfect Forward Secrecy).
    Applies to TLS 1.2 / 1.1 / 1.0 ciphers that omit ephemeral ECDHE / DHE.
    """
    c = (cipher_name or "").strip().upper()
    v = (tls_version or "").strip().upper()
    k = (kex_status or "").strip().upper()

    if "TLS_RSA_" in c or c.startswith("RSA-") or "STATIC RSA" in k or "STATIK RSA" in k:
        return True

    # TLS 1.3 always uses ephemeral KEX (never static RSA)
    if "1.3" in v or c.startswith("TLS_AES_") or c.startswith("TLS_CHACHA20_"):
        return False

    if not c or c in ("NONE", "UNKNOWN", "NULL", "-"):
        return False

    # Ephemeral / PQC / non-RSA KEX markers
    ephemeral_markers = ("ECDHE", "DHE", "EDH", "MLKEM", "KYBER", "PSK", "SRP")
    if any(m in c for m in ephemeral_markers):
        return False

    # OpenSSL legacy TLS <= 1.2 static RSA cipher names (e.g., AES256-GCM-SHA384, AES128-SHA, CAMELLIA256-SHA, DES-CBC3-SHA)
    static_rsa_prefixes = ("AES128", "AES256", "CAMELLIA", "DES-", "RC4", "SEED", "IDEA", "ARIA")
    if any(c.startswith(p) for p in static_rsa_prefixes):
        return True

    return False


def detect_rsa_key_bits(pub_key_type: str = "", pub_key_desc: str = "", key_size=None) -> Optional[int]:
    """Returns RSA modulus size in bits if the certificate public key is RSA, else None."""
    combined = f"{pub_key_type or ''} {pub_key_desc or ''}".upper()
    if "RSA" not in combined:
        return None
    if key_size is not None:
        try:
            sz = int(key_size)
            if sz > 0:
                return sz
        except (TypeError, ValueError):
            pass
    m = re.search(r"\b(\d{3,4})\b", combined)
    if m:
        return int(m.group(1))
    return 2048


def is_ecc_public_key(pub_key_type: str = "", pub_key_desc: str = "") -> bool:
    combined = f"{pub_key_type or ''} {pub_key_desc or ''}".upper()
    if any(m in combined for m in PQC_SIG_MARKERS):
        return False
    return any(m in combined for m in ("ECDSA", "ELLIPTIC", "ECPUBLICKEY", "ED25519", "ED448", "SECP256", "SECP384", "SECP521", "ECC"))


def is_pqc_kex(kex_status: str = "", kex_group: str = "", cipher_name: str = "") -> bool:
    combined = f"{kex_status or ''} {kex_group or ''} {cipher_name or ''}".upper()
    return any(m in combined for m in PQC_KEX_MARKERS)


def is_pqc_signature(pub_key_type: str = "", pub_key_desc: str = "", sig_algo: str = "") -> bool:
    combined = f"{pub_key_type or ''} {pub_key_desc or ''} {sig_algo or ''}".upper()
    return any(m in combined for m in PQC_SIG_MARKERS)


def evaluate_dual_axis_crypto(asset: dict) -> dict:
    """
    Computes the independent dual-axis assessment (Classical Security vs. Quantum Risk)
    and separated Key Exchange (KEX) vs. Signature / Identity (PKI) evaluations.
    NEVER averages Classical and Quantum scores.
    """
    tls_ver = str(asset.get("tls_version") or asset.get("protocol") or "")
    tls_upper = tls_ver.upper()
    cipher_name = str(asset.get("cipher_name") or "")
    cipher_upper = cipher_name.upper()
    kex_status = str(asset.get("kex_status") or "")
    kex_group = str(asset.get("kex_group") or "")
    pub_type = str(asset.get("pub_key_type") or "")
    pub_desc = str(asset.get("pub_key_desc") or "")
    sig_algo = str(asset.get("sig_algo") or asset.get("cert_sig_algo") or "")
    key_size = asset.get("key_size") or asset.get("cert_key_size")
    port = int(asset.get("port") or 443)
    act_srv = str(asset.get("actual_service") or "")
    sec_bits = int(asset["secret_bits"]) if asset.get("secret_bits") not in (None, "") else 128

    fb_det = bool(asset.get("fallback_detected"))
    fb_scsv = asset.get("fallback_scsv", True)
    fb_ver = str(asset.get("fallback_version") or "")
    fb_cipher = str(asset.get("fallback_cipher") or "")

    # 1. Operational infrastructure (DNS / NTP)
    is_ops = bool(asset.get("is_operational") or asset.get("classification") == "INFO_OPERATIONAL")
    if is_ops:
        return {
            "classical_axis": {
                "score": 0,
                "status": "SECURE",
                "label": "Operational Infrastructure",
                "detail": "Non-TLS infrastructure protocol (DNS/NTP); classical TLS evaluation not applicable.",
            },
            "quantum_axis": {
                "score": 0,
                "status": "SECURE",
                "label": "No Asymmetric HNDL Exposure",
                "detail": "Carries no encrypted user sessions or asymmetric session keys.",
            },
            "kex_axis": {
                "score": 0,
                "status": "SECURE",
                "label": "N/A (Operational)",
                "detail": "No TLS key exchange.",
            },
            "sig_axis": {
                "score": 0,
                "status": "SECURE",
                "label": "N/A (Operational)",
                "detail": "No TLS server certificate.",
            },
            "has_static_rsa": False,
            "is_rsa_2048": False,
            "worst_case_risk": 15.0,
        }

    # 2. Uncertain / Unverified Binary Stream
    if asset.get("classification") == "UNCERTAIN_REVIEW" or asset.get("analyst_queue"):
        return {
            "classical_axis": {
                "score": 50,
                "status": "WARNING",
                "label": "Unverified (Analyst Review)",
                "detail": "Transport encryption could not be verified via DPI.",
            },
            "quantum_axis": {
                "score": 50,
                "status": "WARNING",
                "label": "Unverified (Analyst Review)",
                "detail": "Post-quantum readiness could not be verified.",
            },
            "kex_axis": {
                "score": 50,
                "status": "WARNING",
                "label": "Unverified KEX",
                "detail": "Unknown protocol stream.",
            },
            "sig_axis": {
                "score": 50,
                "status": "WARNING",
                "label": "Unverified Identity",
                "detail": "No verifiable certificate or host key.",
            },
            "has_static_rsa": False,
            "is_rsa_2048": False,
            "worst_case_risk": 50.0,
        }

    # 3. Cleartext HTTP / No Encryption
    is_cleartext = (
        "CLEARTEXT" in tls_upper
        or "PLAINTEXT" in tls_upper
        or "NULL" in cipher_upper
        or "NONE" in cipher_upper
        or sec_bits == 0
    )
    if is_cleartext and ("TLS" not in tls_upper or "NULL" in cipher_upper or sec_bits == 0):
        return {
            "classical_axis": {
                "score": 100,
                "status": "CRITICAL",
                "label": "CRITICAL: Cleartext (No Encryption)",
                "detail": "Traffic transmitted without encryption (0-bit); trivially intercepted classically.",
            },
            "quantum_axis": {
                "score": 100,
                "status": "CRITICAL",
                "label": "CRITICAL: Unencrypted Exposure",
                "detail": "No encryption layer protects confidentiality today or in the future.",
            },
            "kex_axis": {
                "score": 100,
                "status": "CRITICAL",
                "label": "None (Cleartext)",
                "detail": "No key exchange performed.",
            },
            "sig_axis": {
                "score": 100,
                "status": "CRITICAL",
                "label": "None (Unauthenticated)",
                "detail": "No cryptographic identity.",
            },
            "has_static_rsa": False,
            "is_rsa_2048": False,
            "worst_case_risk": 100.0,
        }

    # 4. SSH Service
    if "SSH" in act_srv.upper() or "SSH" in tls_upper or port == 22:
        has_pq_ssh = any(m in (kex_status + " " + cipher_name).upper() for m in ("SNTRUP", "MLKEM", "ML-KEM"))
        return {
            "classical_axis": {
                "score": 0,
                "status": "SECURE",
                "label": "Strong Classical (SSH-2.0)",
                "detail": "SSH-2.0 ephemeral Diffie-Hellman / ECDH with modern AEAD/CTR tunnel.",
            },
            "quantum_axis": {
                "score": 40 if has_pq_ssh else 80,
                "status": "DANGER",
                "label": "KEX Protected / HostKey Open" if has_pq_ssh else "Quantum-Vulnerable (Shor/HNDL)",
                "detail": "Classical SSH KEX and RSA/ECDSA host keys are vulnerable to Shor's algorithm.",
            },
            "kex_axis": {
                "score": 0 if has_pq_ssh else 45,
                "status": "SECURE" if has_pq_ssh else "DANGER",
                "label": "Hybrid PQ SSH KEX" if has_pq_ssh else "Classical DH/ECDH (HNDL-Vulnerable)",
                "detail": "SSH key exchange posture.",
            },
            "sig_axis": {
                "score": 40,
                "status": "DANGER",
                "label": "Classical HostKey (Shor-Vulnerable)",
                "detail": "Classical RSA/ECDSA SSH host keys carry equal Shor risk.",
            },
            "has_static_rsa": False,
            "is_rsa_2048": False,
            "worst_case_risk": 40.0 if has_pq_ssh else 80.0,
        }

    # 5. TLS Endpoint (Full Dual-Axis + Separated KEX & Signature Evaluation)
    has_pq_kex = is_pqc_kex(kex_status, kex_group, cipher_name)
    has_pq_sig = is_pqc_signature(pub_type, pub_desc, sig_algo)
    rsa_bits = detect_rsa_key_bits(pub_type, pub_desc, key_size)
    is_ecc = is_ecc_public_key(pub_type, pub_desc)
    is_rsa_2048 = bool(rsa_bits is not None and rsa_bits <= 2048)
    is_rsa_sub2048 = bool(rsa_bits is not None and rsa_bits < 2048)

    primary_static_rsa = is_static_rsa_cipher(cipher_name, tls_ver, kex_status)
    fallback_static_rsa = bool(fb_det and is_static_rsa_cipher(fb_cipher, fb_ver, ""))
    has_static_rsa = primary_static_rsa or fallback_static_rsa
    has_broken_cipher = bool(BROKEN_CIPHER_RE.search(cipher_upper)) or bool(fb_det and BROKEN_CIPHER_RE.search(fb_cipher.upper()))
    has_legacy_tls10_11 = ("1.0" in tls_upper or "1.1" in tls_upper or "SSL" in tls_upper) or (
        fb_det and ("1.0" in fb_ver.upper() or "1.1" in fb_ver.upper() or "SSL" in fb_ver.upper())
    )

    # ---- A. Key Exchange (KEX / HNDL) Axis ----
    if has_static_rsa:
        kex_score = 100
        kex_stat = "CRITICAL"
        kex_lbl = (
            "Static TLS_RSA_* (NO PFS — Highest HNDL Risk)"
            if primary_static_rsa
            else f"Fallback Static TLS_RSA_* ({fb_cipher}) — NO PFS"
        )
        kex_det = (
            "CRITICAL: Static RSA key exchange lacks Perfect Forward Secrecy (PFS). "
            "Compromising or factoring the server RSA private key decrypts ALL previously recorded sessions."
        )
    elif has_pq_kex and not fb_det:
        kex_score = 0
        kex_stat = "SECURE"
        kex_lbl = f"PQC Hybrid KEX ({kex_group or 'X25519MLKEM768'})"
        kex_det = "NIST FIPS 203 hybrid post-quantum key exchange with TLS 1.3 enforced; session confidentiality is protected against HNDL."
    elif has_pq_kex and fb_det:
        kex_score = 35 if fb_scsv else 65
        kex_stat = "WARNING" if fb_scsv else "DANGER"
        kex_lbl = f"Hybrid KEX + {fb_ver or 'TLS 1.2'} Fallback" + (" (SCSV)" if fb_scsv else " (NO SCSV)")
        kex_det = "Primary TLS 1.3 handshake uses PQC hybrid KEX, but classical protocol fallback leaves a downgrade path."
    else:
        kex_score = 50
        kex_stat = "DANGER"
        kex_lbl = "Classical ECDHE (PFS • HNDL-Vulnerable)"
        kex_det = "Ephemeral ECDHE provides classical Forward Secrecy, but recorded sessions are decryptable via Shor's algorithm (HNDL)."

    # ---- B. Signature / Identity (PKI) Axis ----
    # STRICT QUANTUM PARITY: RSA (2048/3072/4096) and ECC (ECDSA/Ed25519) have EQUAL quantum risk (40 pts, DANGER)!
    if has_pq_sig:
        sig_score = 0
        sig_stat = "SECURE"
        sig_lbl = f"PQC Signature ({pub_desc or pub_type or 'ML-DSA'})"
        sig_det = "NIST FIPS 204/205 post-quantum signature protects identity and prevents CRQC certificate forgery."
    elif is_rsa_sub2048:
        sig_score = 100
        sig_stat = "CRITICAL"
        sig_lbl = f"RSA-{rsa_bits} (Classically Broken + Shor-Vulnerable)"
        sig_det = f"RSA-{rsa_bits} is broken by classical computers today and by Shor's algorithm."
    elif is_rsa_2048:
        sig_score = 40
        sig_stat = "DANGER"
        sig_lbl = "RSA-2048 (Legacy Classical Margin • Shor-Vulnerable)"
        sig_det = (
            "RSA-2048 provides only ~112-bit classical security (deprecated per NSA CNSA 2.0 / Cloudflare guidance; NEVER safe/green) "
            "and carries the same polynomial-time Shor vulnerability on the quantum axis as ECC."
        )
    elif rsa_bits is not None:
        sig_score = 40
        sig_stat = "DANGER"
        sig_lbl = f"RSA-{rsa_bits} (Shor-Vulnerable • Open)"
        sig_det = (
            f"RSA-{rsa_bits} is classically strong, but remains OPEN on the quantum signature axis "
            "(equal polynomial-time Shor risk as ECC; migrate to ML-DSA / SLH-DSA)."
        )
    elif is_ecc:
        sig_score = 40
        sig_stat = "DANGER"
        sig_lbl = f"{pub_desc or 'ECC/ECDSA'} (Shor-Vulnerable • Open)"
        sig_det = (
            "Classical ECC/ECDSA is classically strong, but remains OPEN on the quantum signature axis "
            "(equal polynomial-time Shor risk as RSA; migrate to ML-DSA / SLH-DSA)."
        )
    else:
        sig_score = 40
        sig_stat = "DANGER"
        sig_lbl = f"{pub_desc or 'Classical PKI'} (Shor-Vulnerable • Open)"
        sig_det = "Classical certificate signature is vulnerable to Shor's algorithm on a CRQC."

    # ---- C. Axis 1: Classical Security (Independent — NO quantum averaging!) ----
    classical_score = 0
    classical_reasons = []
    if is_rsa_sub2048:
        classical_score = max(classical_score, 100)
        classical_reasons.append(f"RSA-{rsa_bits} classically broken")
    if has_broken_cipher:
        classical_score = max(classical_score, 95)
        classical_reasons.append("Broken cipher (RC4/3DES/MD5/NULL)")
    if has_static_rsa:
        classical_score = max(classical_score, 90)
        classical_reasons.append("No Forward Secrecy (Static TLS_RSA_*)")
    if has_legacy_tls10_11:
        classical_score = max(classical_score, 75 if not fb_scsv else 55)
        classical_reasons.append("Legacy TLS 1.0/1.1/SSLv3 accepted")
    if is_rsa_2048:
        # HARD RULE: RSA-2048 is NEVER green / safe even on the classical axis!
        classical_score = max(classical_score, 35)
        classical_reasons.append("RSA-2048 legacy ~112-bit classical margin (not safe)")
    if fb_det and not has_legacy_tls10_11:
        classical_score = max(classical_score, 25 if not fb_scsv else 15)
        classical_reasons.append(f"{fb_ver or 'TLS 1.2'} fallback permitted")

    if classical_score >= 85:
        classical_stat = "CRITICAL"
        classical_lbl = "CRITICAL: " + (classical_reasons[0] if classical_reasons else "Classical Failure")
    elif classical_score >= 55:
        classical_stat = "DANGER"
        classical_lbl = "HIGH: " + (classical_reasons[0] if classical_reasons else "Weak Classical TLS")
    elif classical_score >= 25 or is_rsa_2048:
        classical_stat = "WARNING"
        classical_lbl = "LEGACY MARGIN: " + (classical_reasons[0] if classical_reasons else "RSA-2048 / Fallback")
    elif classical_score > 0:
        classical_stat = "WARNING"
        classical_lbl = "CAUTION: " + classical_reasons[0]
    else:
        classical_stat = "SECURE"
        classical_lbl = "Strong Classical (TLS 1.3 + PFS)"

    # ---- D. Axis 2: Quantum / Cryptanalysis Risk (Independent — NO classical averaging!) ----
    # Symmetric Grover component
    if sec_bits >= 256 and not has_broken_cipher:
        sym_q_risk = 0
    elif sec_bits >= 128 and not has_broken_cipher:
        sym_q_risk = 10
    else:
        sym_q_risk = 30

    if has_static_rsa:
        # HARD RULE: TLS_RSA_* (no PFS) is ALWAYS in the highest red band (100/100 CRITICAL)!
        quantum_score = 100
        quantum_stat = "CRITICAL"
        quantum_lbl = "CRITICAL HNDL (Static TLS_RSA_* — No PFS)"
    else:
        quantum_score = min(100, kex_score + sig_score + sym_q_risk)
        if kex_stat == "SECURE" and sig_stat == "SECURE" and sym_q_risk == 0:
            quantum_stat = "SECURE"
            quantum_lbl = "Full PQC Protected (FIPS 203 + 204)"
        elif kex_stat == "SECURE" and sig_stat != "SECURE":
            # Hybrid KEX turns KEX green, but classical RSA/ECDSA signature stays OPEN!
            quantum_stat = "DANGER" if is_rsa_2048 else "WARNING"
            quantum_lbl = "KEX Protected • Signature Open (Classical PKI)"
        elif quantum_score >= 70:
            quantum_stat = "CRITICAL"
            quantum_lbl = "CRITICAL HNDL (Classical KEX + Classical PKI)"
        elif quantum_score >= 40:
            quantum_stat = "DANGER"
            quantum_lbl = "HIGH Quantum Risk (Shor-Vulnerable)"
        else:
            quantum_stat = "WARNING"
            quantum_lbl = "Partial Quantum Exposure"

    # HARD GUARDRAIL: RSA-2048 can NEVER be SECURE/green on classical, quantum, or signature axis
    if is_rsa_2048:
        if classical_stat == "SECURE":
            classical_stat = "WARNING"
            classical_score = max(classical_score, 35)
        if quantum_stat == "SECURE":
            quantum_stat = "DANGER"
            quantum_score = max(quantum_score, 40)
        if sig_stat == "SECURE":
            sig_stat = "DANGER"
            sig_score = max(sig_score, 40)

    worst_case_risk = float(max(classical_score, quantum_score))

    return {
        "classical_axis": {
            "score": int(classical_score),
            "status": classical_stat,
            "label": classical_lbl,
            "detail": "; ".join(classical_reasons) if classical_reasons else "TLS 1.3 + Forward Secrecy + >=128-bit classical key strength.",
        },
        "quantum_axis": {
            "score": int(quantum_score),
            "status": quantum_stat,
            "label": quantum_lbl,
            "detail": f"KEX={kex_score} + Signature={sig_score} + Symmetric(Grover)={sym_q_risk} (RSA & ECC equal Shor risk; no classical/quantum averaging).",
        },
        "kex_axis": {
            "score": int(kex_score),
            "status": kex_stat,
            "label": kex_lbl,
            "detail": kex_det,
        },
        "sig_axis": {
            "score": int(sig_score),
            "status": sig_stat,
            "label": sig_lbl,
            "detail": sig_det,
        },
        "has_static_rsa": has_static_rsa,
        "is_rsa_2048": is_rsa_2048,
        "worst_case_risk": worst_case_risk,
    }


def apply_dual_axis_to_asset(asset: dict) -> dict:
    """Enriches an asset dict in-place with dual-axis and separated KEX/Signature fields."""
    res = evaluate_dual_axis_crypto(asset)
    asset["dual_axis"] = res
    asset["classical_risk_score"] = res["classical_axis"]["score"]
    asset["classical_status"] = res["classical_axis"]["status"]
    asset["classical_label"] = res["classical_axis"]["label"]
    asset["quantum_risk_score"] = res["quantum_axis"]["score"]
    asset["quantum_status"] = res["quantum_axis"]["status"]
    asset["quantum_label"] = res["quantum_axis"]["label"]
    asset["kex_axis"] = res["kex_axis"]
    asset["sig_axis"] = res["sig_axis"]
    asset["has_static_rsa"] = res["has_static_rsa"]
    asset["is_rsa_2048"] = res["is_rsa_2048"]
    return res
