#!/usr/bin/env python3
"""
Panoptext.Q - Cryptographic TLS Profiles & Classical Fallback Telemetry
=======================================================================
Manages OpenSSL 3.5+ TLS 1.3 profiles (`default`, `strict-pq`, `cnsa2`)
and inspects TLS ClientHello handshakes to log classical KEX fallbacks
when operating in the default hybrid profile.

IMPORTANT: `configure_openssl_profile()` MUST be invoked BEFORE `import ssl`
so OpenSSL loads the generated `OPENSSL_CONF` at library initialization time.
"""

from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import threading
from datetime import datetime, timezone
from typing import Callable, Optional


# IANA TLS Supported Groups Registry (RFC 8446 + draft-ietf-tls-ecdhe-mlkem + ML-KEM)
TLS_GROUP_NAMES: dict[int, str] = {
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001D: "X25519",
    0x001E: "X448",
    0x0100: "ffdhe2048",
    0x0101: "ffdhe3072",
    0x0102: "ffdhe4096",
    0x0200: "MLKEM512",
    0x0201: "MLKEM768",
    0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768",
    0x11EC: "X25519MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}

PQ_GROUPS: set[str] = {
    "X25519MLKEM768",
    "SecP256r1MLKEM768",
    "SecP384r1MLKEM1024",
    "MLKEM512",
    "MLKEM768",
    "MLKEM1024",
    "X25519Kyber768Draft00",
}

CLASSICAL_GROUPS: set[str] = {
    "X25519",
    "X448",
    "secp256r1",
    "secp384r1",
    "secp521r1",
    "ffdhe2048",
    "ffdhe3072",
    "ffdhe4096",
}


TLS_PROFILES: dict[str, dict] = {
    "default": {
        "name": "default",
        "display_name": "Default (Hybrid PQ + Logged Classical Fallback)",
        "description": (
            "TLS 1.3 mandatory with Post-Quantum hybrid key exchange preferred "
            "(X25519MLKEM768 / SecP384r1MLKEM1024). Classical ECDHE fallback is "
            "permitted for compatibility and explicitly logged for audit."
        ),
        "min_protocol": "TLSv1.3",
        "max_protocol": "TLSv1.3",
        "groups": [
            "X25519MLKEM768",
            "SecP384r1MLKEM1024",
            "X25519",
            "secp384r1",
            "secp256r1",
        ],
        "ciphersuites": [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ],
        "signature_algorithms": [
            "mldsa87",
            "mldsa65",
            "ecdsa_secp384r1_sha384",
            "ecdsa_secp256r1_sha256",
            "ed25519",
            "rsa_pss_rsae_sha384",
            "rsa_pss_rsae_sha256",
        ],
        "allow_classical_fallback": True,
        "recommended_cert_sig": "ecdsa-with-SHA384",
        "recommended_mldsa_alg": "ML-DSA-65",
    },
    "strict-pq": {
        "name": "strict-pq",
        "display_name": "Strict-PQ (Mandatory Post-Quantum Key Exchange)",
        "description": (
            "TLS 1.3 mandatory with Post-Quantum hybrid or pure ML-KEM key exchange "
            "strictly enforced. Classical-only clients are rejected at the TLS layer."
        ),
        "min_protocol": "TLSv1.3",
        "max_protocol": "TLSv1.3",
        "groups": [
            "X25519MLKEM768",
            "SecP384r1MLKEM1024",
            "SecP256r1MLKEM768",
            "MLKEM1024",
            "MLKEM768",
        ],
        "ciphersuites": [
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ],
        "signature_algorithms": [
            "mldsa87",
            "mldsa65",
            "ecdsa_secp384r1_sha384",
            "ecdsa_secp256r1_sha256",
            "ed25519",
        ],
        "allow_classical_fallback": False,
        "recommended_cert_sig": "ecdsa-with-SHA384",
        "recommended_mldsa_alg": "ML-DSA-65",
    },
    "cnsa2": {
        "name": "cnsa2",
        "display_name": "CNSA 2.0 (NIST Level 5 ML-KEM-1024 & AES-256-GCM-SHA384)",
        "description": (
            "Aligned with NSA Commercial National Security Algorithm Suite 2.0: "
            "TLS 1.3 only, AES-256-GCM-SHA384 only, ML-KEM-1024 / SecP384r1MLKEM1024 "
            "key exchange, and ML-DSA-87 / ECDSA P-384 (SHA-384) signatures."
        ),
        "min_protocol": "TLSv1.3",
        "max_protocol": "TLSv1.3",
        "groups": [
            "MLKEM1024",
            "SecP384r1MLKEM1024",
        ],
        "ciphersuites": [
            "TLS_AES_256_GCM_SHA384",
        ],
        "signature_algorithms": [
            "mldsa87",
            "ecdsa_secp384r1_sha384",
        ],
        "allow_classical_fallback": False,
        "recommended_cert_sig": "ecdsa-with-SHA384",
        "recommended_mldsa_alg": "ML-DSA-87",
    },
}


def normalize_profile_name(profile_name: Optional[str]) -> str:
    raw = (profile_name or os.environ.get("PANOPTEXTQ_TLS_PROFILE") or "default").strip().lower()
    aliases = {
        "default": "default",
        "hybrid": "default",
        "strict-pq": "strict-pq",
        "strict_pq": "strict-pq",
        "strictpq": "strict-pq",
        "cnsa2": "cnsa2",
        "cnsa-2": "cnsa2",
        "cnsa2.0": "cnsa2",
    }
    if raw not in aliases:
        valid = ", ".join(sorted(TLS_PROFILES.keys()))
        raise ValueError(f"Unsupported TLS profile '{raw}'. Valid profiles: {valid}")
    return aliases[raw]


def get_profile(profile_name: Optional[str] = None) -> dict:
    name = normalize_profile_name(profile_name)
    return dict(TLS_PROFILES[name])


_OPENSSL_PQ_CACHE: Optional[bool] = None


def openssl_supports_native_pqc() -> bool:
    """Detect whether the host OpenSSL installation supports native FIPS 203/204 (OpenSSL 3.5+)."""
    global _OPENSSL_PQ_CACHE
    if _OPENSSL_PQ_CACHE is not None:
        return _OPENSSL_PQ_CACHE
    if os.environ.get("PANOPTEXTQ_ASSUME_OPENSSL_35") == "1":
        _OPENSSL_PQ_CACHE = True
        return True
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        _OPENSSL_PQ_CACHE = False
        return False
    try:
        out = subprocess.check_output([openssl_bin, "version"], stderr=subprocess.STDOUT, timeout=3).decode("utf-8", errors="ignore")
        m = re.search(r"OpenSSL\s+(\d+)\.(\d+)", out)
        if m and (int(m.group(1)), int(m.group(2))) >= (3, 5):
            _OPENSSL_PQ_CACHE = True
            return True
    except Exception:
        pass
    _OPENSSL_PQ_CACHE = False
    return False


def render_openssl_conf(profile_name: Optional[str] = None, assume_pqc: Optional[bool] = None) -> str:
    prof = get_profile(profile_name)
    has_pqc = openssl_supports_native_pqc() if assume_pqc is None else bool(assume_pqc)

    groups_list = list(prof["groups"])
    sig_list = list(prof["signature_algorithms"])
    compat_note = ""

    if not has_pqc and prof.get("allow_classical_fallback"):
        # On OpenSSL < 3.5 (e.g. Ubuntu 22.04/24.04 default OpenSSL 3.0.x), unknown ML-KEM / ML-DSA
        # names in system_default_sect cause OpenSSL context initialization to fail. Filter them
        # out in the 'default' profile while keeping 'strict-pq' and 'cnsa2' fail-closed.
        groups_list = [g for g in groups_list if g not in PQ_GROUPS]
        sig_list = [s for s in sig_list if not s.lower().startswith("mldsa")]
        compat_note = "# NOTE: OpenSSL < 3.5 detected; PQ groups/signatures omitted in default profile.\n"

    groups = ":".join(groups_list)
    ciphers = ":".join(prof["ciphersuites"])
    sig_algs = ":".join(sig_list)
    return (
        "# Auto-generated by Panoptext.Q crypto_profiles.py\n"
        f"# Active TLS Security Profile: {prof['name']} ({prof['display_name']})\n"
        f"{compat_note}"
        "openssl_conf = default_conf\n\n"
        "[default_conf]\n"
        "ssl_conf = ssl_sect\n\n"
        "[ssl_sect]\n"
        "system_default = system_default_sect\n\n"
        "[system_default_sect]\n"
        f"Groups = {groups}\n"
        f"MinProtocol = {prof['min_protocol']}\n"
        f"MaxProtocol = {prof['max_protocol']}\n"
        f"Ciphersuites = {ciphers}\n"
        f"SignatureAlgorithms = {sig_algs}\n"
    )


def configure_openssl_profile(
    profile_name: Optional[str] = None,
    conf_path: Optional[str] = None,
) -> tuple[dict, str]:
    """
    Writes the profile-specific OpenSSL configuration file and exports
    OPENSSL_CONF in os.environ. Must be called BEFORE `import ssl`.
    """
    prof = get_profile(profile_name)
    if conf_path is None:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        conf_path = os.path.join(base_dir, "openssl_pqc.cnf")

    content = render_openssl_conf(prof["name"])
    try:
        with open(conf_path, "w", encoding="utf-8") as f:
            f.write(content)
    except OSError as exc:
        sys.stderr.write(f"[TLS_PROFILE] Warning: could not write {conf_path}: {exc}\n")

    os.environ["OPENSSL_CONF"] = conf_path
    return prof, conf_path


def parse_client_hello_groups(data: bytes) -> dict:
    """
    Pure-Python parser for a TLS ClientHello record (peeked from a socket).
    Extracts offered supported_groups (0x000a) and key_share (0x0033) group names.
    Never raises on malformed input; returns an empty inspection result instead.
    """
    result = {
        "valid_client_hello": False,
        "supported_groups": [],
        "key_share_groups": [],
        "offers_pq": False,
        "offers_classical": False,
    }
    try:
        if len(data) < 43:
            return result
        # TLS Record header: ContentType=0x16 (Handshake), Version (2), Length (2)
        if data[0] != 0x16:
            return result
        rec_len = struct.unpack("!H", data[3:5])[0]
        hs_data = data[5 : 5 + rec_len]
        if len(hs_data) < 38 or hs_data[0] != 0x01:  # HandshakeType=0x01 (ClientHello)
            return result

        # Skip handshake type(1) + length(3) + client_version(2) + random(32)
        pos = 38
        if pos >= len(hs_data):
            return result

        # Session ID
        sid_len = hs_data[pos]
        pos += 1 + sid_len
        if pos + 2 > len(hs_data):
            return result

        # Cipher suites
        cs_len = struct.unpack("!H", hs_data[pos : pos + 2])[0]
        pos += 2 + cs_len
        if pos + 1 > len(hs_data):
            return result

        # Compression methods
        comp_len = hs_data[pos]
        pos += 1 + comp_len
        if pos + 2 > len(hs_data):
            return result

        # Extensions
        ext_total_len = struct.unpack("!H", hs_data[pos : pos + 2])[0]
        pos += 2
        ext_end = min(len(hs_data), pos + ext_total_len)
        result["valid_client_hello"] = True

        supported_groups: list[str] = []
        key_share_groups: list[str] = []

        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", hs_data[pos : pos + 4])
            pos += 4
            ext_body = hs_data[pos : pos + ext_len]
            pos += ext_len

            if ext_type == 0x000A and len(ext_body) >= 2:
                # supported_groups extension
                list_len = struct.unpack("!H", ext_body[0:2])[0]
                idx = 2
                limit = min(len(ext_body), 2 + list_len)
                while idx + 2 <= limit:
                    gid = struct.unpack("!H", ext_body[idx : idx + 2])[0]
                    idx += 2
                    # Skip GREASE values (0x?a?a)
                    if (gid & 0x0F0F) == 0x0A0A:
                        continue
                    gname = TLS_GROUP_NAMES.get(gid, f"0x{gid:04x}")
                    supported_groups.append(gname)

            elif ext_type == 0x0033 and len(ext_body) >= 2:
                # key_share extension (ClientHello)
                ks_len = struct.unpack("!H", ext_body[0:2])[0]
                idx = 2
                limit = min(len(ext_body), 2 + ks_len)
                while idx + 4 <= limit:
                    gid, klen = struct.unpack("!HH", ext_body[idx : idx + 4])
                    idx += 4 + klen
                    if (gid & 0x0F0F) == 0x0A0A:
                        continue
                    gname = TLS_GROUP_NAMES.get(gid, f"0x{gid:04x}")
                    key_share_groups.append(gname)

        result["supported_groups"] = supported_groups
        result["key_share_groups"] = key_share_groups
        all_offered = set(supported_groups) | set(key_share_groups)
        result["offers_pq"] = bool(all_offered & PQ_GROUPS)
        result["offers_classical"] = bool(all_offered & CLASSICAL_GROUPS)
    except Exception:
        pass
    return result


def predict_negotiated_group(profile: dict, client_hello_info: dict) -> Optional[str]:
    """
    Determines the expected negotiated group given server preference order
    and the client's offered supported_groups.
    """
    client_groups = set(client_hello_info.get("supported_groups") or []) | set(
        client_hello_info.get("key_share_groups") or []
    )
    if not client_groups:
        return None
    for server_group in profile.get("groups", []):
        if server_group in client_groups:
            return server_group
    return None


class TLSFallbackTracker:
    """
    Thread-safe telemetry & audit logger for TLS key exchange negotiation.
    Explicitly logs every classical fallback when running in `default` profile.
    """

    def __init__(self, profile: dict, log_callback: Optional[Callable[[str, str, int], None]] = None):
        self.profile = profile
        self.log_callback = log_callback
        self._lock = threading.Lock()
        self.stats = {
            "total_handshakes": 0,
            "pq_handshakes": 0,
            "classical_fallback_handshakes": 0,
            "rejected_classical_handshakes": 0,
        }
        self.recent_fallbacks: list[dict] = []

    def record_handshake(self, client_ip: str, client_hello_info: dict, handshake_succeeded: bool = True) -> dict:
        negotiated = predict_negotiated_group(self.profile, client_hello_info)
        is_pq = negotiated in PQ_GROUPS if negotiated else False
        is_classical = negotiated in CLASSICAL_GROUPS if negotiated else False

        event = {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "client_ip": client_ip,
            "profile": self.profile["name"],
            "negotiated_group": negotiated or "UNKNOWN",
            "offered_groups": client_hello_info.get("supported_groups", [])[:10],
            "is_pq": is_pq,
            "is_classical_fallback": bool(handshake_succeeded and is_classical),
            "handshake_succeeded": handshake_succeeded,
        }

        with self._lock:
            self.stats["total_handshakes"] += 1
            if handshake_succeeded and is_pq:
                self.stats["pq_handshakes"] += 1
            elif handshake_succeeded and is_classical:
                self.stats["classical_fallback_handshakes"] += 1
                self.recent_fallbacks.insert(0, event)
                if len(self.recent_fallbacks) > 100:
                    self.recent_fallbacks = self.recent_fallbacks[:100]
            elif not handshake_succeeded and not client_hello_info.get("offers_pq"):
                self.stats["rejected_classical_handshakes"] += 1

        if event["is_classical_fallback"]:
            msg = (
                f"[TLS_CLASSICAL_FALLBACK] Client {client_ip} fell back to classical KEX "
                f"group '{negotiated}' under profile '{self.profile['name']}' "
                f"(offered: {','.join(event['offered_groups'])}). "
                "Upgrade client to support X25519MLKEM768 / SecP384r1MLKEM1024."
            )
            sys.stderr.write(msg + "\n")
            sys.stderr.flush()
            if self.log_callback:
                try:
                    self.log_callback("TLS_CLASSICAL_FALLBACK", msg, 4)
                except Exception:
                    pass
        elif not handshake_succeeded and not client_hello_info.get("offers_pq") and not self.profile.get("allow_classical_fallback"):
            msg = (
                f"[TLS_STRICT_PQ_REJECT] Rejected classical-only client {client_ip} under "
                f"profile '{self.profile['name']}' (offered: {','.join(event['offered_groups'])})."
            )
            sys.stderr.write(msg + "\n")
            sys.stderr.flush()
            if self.log_callback:
                try:
                    self.log_callback("TLS_STRICT_PQ_REJECT", msg, 4)
                except Exception:
                    pass

        return event

    def get_summary(self) -> dict:
        with self._lock:
            return {
                "profile": self.profile["name"],
                "display_name": self.profile["display_name"],
                "allow_classical_fallback": self.profile["allow_classical_fallback"],
                "groups": list(self.profile["groups"]),
                "ciphersuites": list(self.profile["ciphersuites"]),
                "stats": dict(self.stats),
                "recent_fallbacks": list(self.recent_fallbacks[:20]),
            }
