#!/usr/bin/env python3
"""
Panoptext.Q - Cryptographic Dependency & Security Advisory Checker
==================================================================
Inspects installed OpenSSL, libsodium, and Python cryptography versions,
verifies FIPS 203 ML-KEM & FIPS 204 ML-DSA availability, and prints
upstream security advisory tracking endpoints.
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import json
import re
import subprocess
import sys


ADVISORY_SOURCES = {
    "openssl": "https://openssl-library.org/news/secadv/",
    "libsodium": "https://github.com/jedisct1/libsodium/releases",
    "python_cryptography": "https://github.com/pyca/cryptography/security/advisories",
}


def check_libsodium() -> dict:
    candidates = [
        ctypes.util.find_library("sodium"),
        "/usr/lib/x86_64-linux-gnu/libsodium.so.23",
        "/usr/lib/x86_64-linux-gnu/libsodium.so.26",
        "/usr/lib/x86_64-linux-gnu/libsodium.so",
        "/usr/lib64/libsodium.so.23",
        "/usr/lib64/libsodium.so.26",
        "libsodium.so.23",
        "libsodium.so.26",
        "libsodium.so",
    ]
    for path in candidates:
        if not path:
            continue
        try:
            lib = ctypes.CDLL(path)
            if lib.sodium_init() >= 0:
                lib.sodium_version_string.restype = ctypes.c_char_p
                ver = lib.sodium_version_string().decode("ascii", errors="replace")
                return {"ok": True, "path": path, "version": ver}
        except Exception:
            continue
    return {"ok": False, "path": None, "version": None}


def check_openssl() -> dict:
    try:
        ver_str = subprocess.check_output(["openssl", "version"], text=True).strip()
        m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", ver_str)
        parsed = tuple(int(x) for x in m.groups()) if m else (0, 0, 0)
        sigs = subprocess.check_output(["openssl", "list", "-signature-algorithms"], text=True, stderr=subprocess.STDOUT)
        kems = subprocess.check_output(["openssl", "list", "-kem-algorithms"], text=True, stderr=subprocess.STDOUT)
        return {
            "ok": parsed >= (3, 5, 0),
            "version_string": ver_str,
            "parsed_version": list(parsed),
            "ml_kem_supported": "ML-KEM-768" in kems and "ML-KEM-1024" in kems,
            "ml_dsa_supported": "ML-DSA-65" in sigs and "ML-DSA-87" in sigs,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def check_cryptography_pkg() -> dict:
    try:
        import cryptography
        return {"ok": True, "version": cryptography.__version__}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Check Panoptext.Q crypto runtime dependencies")
    parser.add_argument("--allow-older-openssl", action="store_true", help="Do not fail if OpenSSL < 3.5 (e.g. CI runner)")
    args = parser.parse_args(argv)

    report = {
        "libsodium": check_libsodium(),
        "openssl": check_openssl(),
        "cryptography": check_cryptography_pkg(),
        "advisory_feeds": ADVISORY_SOURCES,
    }
    print(json.dumps(report, indent=2))

    if not report["libsodium"]["ok"]:
        sys.stderr.write("ERROR: libsodium is mandatory and was not found.\n")
        return 1
    if not report["cryptography"]["ok"]:
        sys.stderr.write("ERROR: python cryptography library was not found.\n")
        return 1
    if not args.allow_older_openssl and not report["openssl"]["ok"]:
        sys.stderr.write("ERROR: OpenSSL 3.5+ is required for native ML-KEM and ML-DSA support.\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
