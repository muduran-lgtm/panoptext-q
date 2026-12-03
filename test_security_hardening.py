#!/usr/bin/env python3
"""
Panoptext.Q - Comprehensive Security & Cryptographic Hardening Test Suite
=========================================================================
Verifies:
  1. TLS security profiles (`default`, `strict-pq`, `cnsa2`) & classical fallback logging
  2. Mandatory `libsodium` Argon2id (zero PBKDF2 fallback; fail-closed without libsodium)
  3. Certificate generation (`ecdsa-with-SHA384`) & selectable cert sources
  4. Optional OpenSSL 3.5 ML-DSA internal CA, CRL revocation & live mTLS handshake
  5. Abstract KEK provider layer (`file`, `env`, plugin registry) & KEK rotation
  6. Short-lived, SHA-256 server-hashed, revocable session/API tokens
  7. Secret scanner & deterministic reproducible release builds (SBOM + CBOM)
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import socket
import ssl
import stat
import struct
import sys
import tempfile
import threading
import time
import unittest

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "scripts"))

import cert_manager
import crypto_profiles
import kek_providers
import mldsa_ca
import server
import token_manager
import secret_scan
import release_build


def _build_synthetic_client_hello(group_ids: list[int]) -> bytes:
    """Builds a minimal TLS ClientHello record carrying supported_groups (0x000a)."""
    grp_list = b"".join(struct.pack("!H", g) for g in group_ids)
    ext_sg_body = struct.pack("!H", len(grp_list)) + grp_list
    ext_sg = struct.pack("!HH", 0x000A, len(ext_sg_body)) + ext_sg_body

    body = (
        b"\x03\x03"                 # legacy_version TLS 1.2
        + b"\x11" * 32              # random
        + b"\x00"                   # session_id len 0
        + struct.pack("!HH", 2, 0x1302)  # cipher suite TLS_AES_256_GCM_SHA384
        + b"\x01\x00"               # compression null
        + struct.pack("!H", len(ext_sg))
        + ext_sg
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    return record


class TestSecurityHardening(unittest.TestCase):

    # -----------------------------------------------------------------------
    # 1. TLS Security Profiles & Classical Fallback Telemetry
    # -----------------------------------------------------------------------
    def test_tls_profiles_config_generation(self):
        default_cnf = crypto_profiles.render_openssl_conf("default")
        self.assertIn("X25519MLKEM768", default_cnf)
        self.assertIn("X25519", default_cnf)
        self.assertIn("MinProtocol = TLSv1.3", default_cnf)
        self.assertIn("MaxProtocol = TLSv1.3", default_cnf)

        strict_cnf = crypto_profiles.render_openssl_conf("strict-pq")
        self.assertIn("X25519MLKEM768", strict_cnf)
        self.assertNotIn(":X25519", strict_cnf)
        self.assertNotIn(":secp256r1", strict_cnf)

        cnsa2_cnf = crypto_profiles.render_openssl_conf("cnsa2")
        self.assertIn("MLKEM1024", cnsa2_cnf)
        self.assertIn("Ciphersuites = TLS_AES_256_GCM_SHA384", cnsa2_cnf)
        self.assertNotIn("CHACHA20", cnsa2_cnf)
        self.assertIn("mldsa87", cnsa2_cnf)
        self.assertIn("ecdsa_secp384r1_sha384", cnsa2_cnf)

        with self.assertRaises(ValueError):
            crypto_profiles.get_profile("invalid-profile")

    def test_client_hello_parser_and_classical_fallback_logging(self):
        pq_ch = _build_synthetic_client_hello([0x11EC, 0x001D])  # X25519MLKEM768 + X25519
        pq_info = crypto_profiles.parse_client_hello_groups(pq_ch)
        self.assertTrue(pq_info["valid_client_hello"])
        self.assertTrue(pq_info["offers_pq"])
        self.assertIn("X25519MLKEM768", pq_info["supported_groups"])

        classical_ch = _build_synthetic_client_hello([0x001D, 0x0017])  # X25519 + secp256r1
        classical_info = crypto_profiles.parse_client_hello_groups(classical_ch)
        self.assertTrue(classical_info["valid_client_hello"])
        self.assertFalse(classical_info["offers_pq"])
        self.assertTrue(classical_info["offers_classical"])

        logged_events = []
        tracker = crypto_profiles.TLSFallbackTracker(
            crypto_profiles.get_profile("default"),
            log_callback=lambda tag, msg, sev: logged_events.append((tag, msg, sev)),
        )
        ev_pq = tracker.record_handshake("198.51.100.10", pq_info, handshake_succeeded=True)
        self.assertTrue(ev_pq["is_pq"])
        self.assertFalse(ev_pq["is_classical_fallback"])
        self.assertEqual(len(logged_events), 0)

        ev_fb = tracker.record_handshake("198.51.100.11", classical_info, handshake_succeeded=True)
        self.assertTrue(ev_fb["is_classical_fallback"])
        self.assertEqual(ev_fb["negotiated_group"], "X25519")
        self.assertEqual(len(logged_events), 1)
        self.assertEqual(logged_events[0][0], "TLS_CLASSICAL_FALLBACK")

    # -----------------------------------------------------------------------
    # 2. Mandatory libsodium (Zero PBKDF2 Fallback)
    # -----------------------------------------------------------------------
    def test_mandatory_libsodium_no_pbkdf2_fallback(self):
        h = server.PASSWORD_HASHER.hash("StrongPQC#Pass2026!")
        self.assertTrue(h.startswith("$argon2id$"))
        self.assertTrue(server.PASSWORD_HASHER.verify("StrongPQC#Pass2026!", h))
        self.assertFalse(server.PASSWORD_HASHER.verify("WrongPassword", h))

        # Reject PBKDF2 and legacy SHA-256 hashes outright
        self.assertFalse(server.PASSWORD_HASHER.verify("test", "$pbkdf2$600000$abcd$001122"))
        self.assertFalse(server.PASSWORD_HASHER.verify("test", "salt:0011223344"))

        # Must fail closed (raise RuntimeError) if libsodium cannot be loaded
        with self.assertRaises(RuntimeError):
            server.Argon2idHasher(library_paths=["/nonexistent/path/libsodium.so.99"])

    # -----------------------------------------------------------------------
    # 3. Certificates: ecdsa-with-SHA384 & Selectable Sources
    # -----------------------------------------------------------------------
    def test_self_signed_cert_is_ecdsa_sha384_and_key_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = cert_manager.ensure_server_certificates(base_dir=tmp, source="self-signed")
            self.assertTrue(res["generated"])
            self.assertEqual(res["info"]["signature_algorithm"], "ecdsa-with-SHA384")
            self.assertTrue(cert_manager.verify_cert_key_pair(res["cert_file"], res["key_file"]))
            mode = stat.S_IMODE(os.stat(res["key_file"]).st_mode)
            self.assertEqual(mode, 0o600)

            # Second call reuses existing cert without regenerating
            res2 = cert_manager.ensure_server_certificates(base_dir=tmp, source="self-signed")
            self.assertFalse(res2["generated"])

    def test_custom_ca_and_acme_fail_closed_when_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                cert_manager.ensure_server_certificates(
                    base_dir=tmp,
                    source="custom-ca",
                    cert_file=os.path.join(tmp, "missing.crt"),
                    key_file=os.path.join(tmp, "missing.key"),
                )
            with self.assertRaises(FileNotFoundError):
                cert_manager.ensure_server_certificates(
                    base_dir=tmp,
                    source="acme",
                    cert_file=os.path.join(tmp, "acme-missing.crt"),
                    key_file=os.path.join(tmp, "acme-missing.key"),
                )

    # -----------------------------------------------------------------------
    # 4. ML-DSA Internal CA (OpenSSL 3.5) & Live Agent/API mTLS Handshake
    # -----------------------------------------------------------------------
    def test_mldsa_ca_and_live_mtls_handshake(self):
        ok, info = mldsa_ca.check_openssl_mldsa_support()
        if not ok:
            self.skipTest(f"OpenSSL 3.5 ML-DSA not available: {info}")

        with tempfile.TemporaryDirectory() as tmp:
            ca_dir = os.path.join(tmp, "ca")
            out_dir = os.path.join(tmp, "certs")
            ca = mldsa_ca.MLDSACertificateAuthority(ca_dir=ca_dir, algorithm="ML-DSA-65")
            init_res = ca.init_ca()
            self.assertEqual(init_res["status"], "initialized")
            self.assertEqual(stat.S_IMODE(os.stat(ca.ca_key_path).st_mode), 0o600)

            srv_rec = ca.issue_server_cert(
                common_name="localhost",
                sans=["DNS:localhost", "IP:127.0.0.1"],
                out_dir=out_dir,
            )
            agt_rec = ca.issue_agent_cert(agent_id="sensor-01", out_dir=out_dir)

            srv_info = cert_manager.inspect_certificate(srv_rec["cert_path"])
            self.assertIn("ML-DSA-65", srv_info["signature_algorithm"])
            self.assertTrue(ca.verify_cert(srv_rec["cert_path"])[0])
            self.assertTrue(ca.verify_cert(agt_rec["cert_path"])[0])

            # Live TLS 1.3 ML-DSA-65 mTLS socket handshake
            srv_ctx = server.build_server_ssl_context(
                cert_file=srv_rec["cert_path"],
                key_file=srv_rec["key_path"],
                mtls_mode="required",
                mtls_ca_file=ca.ca_cert_path,
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            sock.listen(5)

            peer_identities = []
            server_errors = []

            def accept_once():
                conn, _ = sock.accept()
                try:
                    tls_conn = srv_ctx.wrap_socket(conn, server_side=True)
                    peer_identities.append(server._extract_mtls_peer(tls_conn))
                    tls_conn.recv(16)
                    tls_conn.sendall(b"OK")
                    tls_conn.close()
                except Exception as exc:
                    server_errors.append(exc)
                    conn.close()

            # 4a. Valid ML-DSA agent certificate succeeds
            t1 = threading.Thread(target=accept_once, daemon=True)
            t1.start()
            cli_ctx = ssl.create_default_context(cafile=ca.ca_cert_path)
            cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            cli_ctx.load_cert_chain(certfile=agt_rec["cert_path"], keyfile=agt_rec["key_path"])
            with cli_ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname="localhost") as cs:
                cs.sendall(b"PING")
                resp = cs.recv(16)
                self.assertEqual(resp, b"OK")
            t1.join(timeout=5)
            self.assertEqual(len(peer_identities), 1)
            self.assertTrue(peer_identities[0]["verified"])
            self.assertEqual(peer_identities[0]["common_name"], "sensor-01")

            # 4b. Client WITHOUT mTLS certificate is rejected
            t2 = threading.Thread(target=accept_once, daemon=True)
            t2.start()
            no_cert_ctx = ssl.create_default_context(cafile=ca.ca_cert_path)
            no_cert_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            with self.assertRaises(ssl.SSLError):
                with no_cert_ctx.wrap_socket(socket.create_connection(("127.0.0.1", port), timeout=5), server_hostname="localhost") as cs:
                    cs.sendall(b"PING")
                    cs.recv(16)
            t2.join(timeout=5)
            sock.close()

            # 4c. Revocation + CRL check
            ca.revoke_cert(agt_rec["cert_path"])
            valid_after_revoke, _ = ca.verify_cert(agt_rec["cert_path"], check_crl=True)
            self.assertFalse(valid_after_revoke)

    # -----------------------------------------------------------------------
    # 5. Abstract KEK Providers & Envelope Encryption across Rotation
    # -----------------------------------------------------------------------
    def test_file_and_env_kek_providers_and_rotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            kek_file = os.path.join(tmp, "kms_master.kek")
            vault_file = os.path.join(tmp, "kms_vault.json")

            file_prov = kek_providers.FileKEKProvider(key_file_path=kek_file)
            self.assertEqual(stat.S_IMODE(os.stat(kek_file).st_mode), 0o600)

            kms = server.KMSHSMManager(kek_provider=file_prov, vault_file=vault_file)
            env_v1 = kms.encrypt_envelope(b"top-secret-pqc-telemetry", context_label="audit")
            self.assertEqual(kms.decrypt_envelope(env_v1), b"top-secret-pqc-telemetry")

            # Rotate KEK: old envelope MUST remain decryptable using retained key_id!
            new_kid = kms.rotate_master_key()
            self.assertNotEqual(new_kid, env_v1["key_id"])
            self.assertEqual(kms.decrypt_envelope(env_v1), b"top-secret-pqc-telemetry")

            env_v2 = kms.encrypt_envelope(b"post-rotation-data", context_label="audit")
            self.assertEqual(env_v2["key_id"], new_kid)
            self.assertEqual(kms.decrypt_envelope(env_v2), b"post-rotation-data")

            # Verify kms_vault.json does NOT contain raw master_kek_b64!
            with open(vault_file, "r", encoding="utf-8") as f:
                vault_disk = json.load(f)
            self.assertNotIn("master_kek_b64", vault_disk)

        # EnvKEKProvider
        raw_kek = secrets.token_bytes(32)
        os.environ["TEST_PANOPTEXTQ_KEK"] = base64.b64encode(raw_kek).decode("ascii")
        os.environ["TEST_PANOPTEXTQ_KEK_ID"] = "ENV-TEST-1"
        try:
            env_prov = kek_providers.EnvKEKProvider(
                env_var="TEST_PANOPTEXTQ_KEK",
                id_env_var="TEST_PANOPTEXTQ_KEK_ID",
            )
            kid, kbytes = env_prov.get_active_kek()
            self.assertEqual(kid, "ENV-TEST-1")
            self.assertEqual(kbytes, raw_kek)
        finally:
            os.environ.pop("TEST_PANOPTEXTQ_KEK", None)
            os.environ.pop("TEST_PANOPTEXTQ_KEK_ID", None)

        # Plugin stubs raise NotImplementedError
        for stub_name in ("vault", "pkcs11", "cloud-kms"):
            stub = kek_providers.create_kek_provider(stub_name)
            with self.assertRaises(NotImplementedError):
                stub.get_active_kek()

    # -----------------------------------------------------------------------
    # 6. Short-Lived, Server-Hashed, Revocable Tokens
    # -----------------------------------------------------------------------
    def test_hashed_short_lived_revocable_tokens(self):
        with tempfile.TemporaryDirectory() as tmp:
            sfile = os.path.join(tmp, "sessions.json")
            tm = token_manager.TokenManager(sessions_file=sfile, ttl_seconds=120, idle_timeout_seconds=60)
            raw_tok, meta = tm.issue_token("admin", "Sistem Yöneticisi (Admin)", client_ip="127.0.0.1")
            self.assertEqual(meta["ttl_seconds"], 120)

            # Raw token MUST NOT appear anywhere in sessions.json
            with open(sfile, "r", encoding="utf-8") as f:
                disk_text = f.read()
            self.assertNotIn(raw_tok, disk_text)
            self.assertIn("sha256:", disk_text)
            self.assertEqual(stat.S_IMODE(os.stat(sfile).st_mode), 0o600)

            # Verification succeeds
            thash, verified = tm.verify_token(raw_tok)
            self.assertIsNotNone(thash)
            self.assertEqual(verified["username"], "admin")

            # Listing never leaks raw token or hash
            listed = tm.list_sessions("admin")
            self.assertEqual(len(listed), 1)
            self.assertEqual(listed[0]["token_id"], meta["token_id"])
            self.assertNotIn(raw_tok, json.dumps(listed))

            # Revoke by non-secret token_id -> immediate rejection
            self.assertTrue(tm.revoke_by_id(meta["token_id"], username="admin"))
            self.assertEqual(tm.verify_token(raw_tok), (None, None))

            # Reloading from disk keeps token revoked
            tm2 = token_manager.TokenManager(sessions_file=sfile, ttl_seconds=120)
            self.assertEqual(tm2.verify_token(raw_tok), (None, None))

            # Legacy plaintext entries are purged automatically on load
            with open(sfile, "w", encoding="utf-8") as f:
                json.dump({"plaintext_old_token_123": {"username": "admin", "expires": time.time() + 9999}}, f)
            tm3 = token_manager.TokenManager(sessions_file=sfile)
            self.assertEqual(tm3.list_sessions(), [])

    # -----------------------------------------------------------------------
    # 7. Secret Scanner & Deterministic Reproducible Build
    # -----------------------------------------------------------------------
    def test_secret_scanner_detects_leaks_and_passes_clean_repo(self):
        # Clean repo passes
        self.assertEqual(secret_scan.main(["--all", "--repo", BASE_DIR]), 0)

        # Synthetic secret leaks are blocked
        with tempfile.TemporaryDirectory() as tmp:
            bad_file = os.path.join(tmp, "leak.txt")
            with open(bad_file, "w", encoding="utf-8") as f:
                f.write("host=qass1test ip=192.168.31.10\n-----BEGIN PRIVATE KEY-----\n")
            findings = secret_scan.scan_files(tmp, ["leak.txt", "key.pem"])
            self.assertTrue(any("qass1test" in x for x in findings))
            self.assertTrue(any("192.168.31" in x for x in findings))
            self.assertTrue(any("Private Key" in x for x in findings))
            self.assertTrue(any("FORBIDDEN_FILE" in x for x in findings))

    def test_reproducible_release_build_and_sbom_cbom(self):
        with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
            h1 = release_build.build_all(BASE_DIR, "2.3.0-test", d1, epoch=1767225600)
            h2 = release_build.build_all(BASE_DIR, "2.3.0-test", d2, epoch=1767225600)
            self.assertEqual(h1, h2)

            with open(os.path.join(d1, "panoptextq-2.3.0-test-sbom.cdx.json"), "r", encoding="utf-8") as f:
                sbom = json.load(f)
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertEqual(sbom["specVersion"], "1.6")

            with open(os.path.join(d1, "panoptextq-2.3.0-test-cbom.cdx.json"), "r", encoding="utf-8") as f:
                cbom = json.load(f)
            self.assertEqual(cbom["bomFormat"], "CycloneDX")
            self.assertEqual(cbom["specVersion"], "1.6")
            self.assertTrue(any("ML-DSA" in c["name"] for c in cbom["components"]))

    # -----------------------------------------------------------------------
    # 8. OOM DoS Protection (Bounded Content-Length) & Argument-Injection Guard
    # -----------------------------------------------------------------------
    def test_bounded_content_length_and_argument_injection_guards(self):
        # Content-Length bounds
        ok, status, val = server.parse_content_length("1024", max_bytes=4096)
        self.assertTrue(ok)
        self.assertEqual(status, 200)
        self.assertEqual(val, 1024)

        ok, status, _ = server.parse_content_length(str(10 * 1024 * 1024), max_bytes=2 * 1024 * 1024)
        self.assertFalse(ok)
        self.assertEqual(status, 413)

        for bad_cl in ("-5", "abc", "12.34"):
            ok, status, _ = server.parse_content_length(bad_cl, max_bytes=4096)
            self.assertFalse(ok)
            self.assertEqual(status, 400)

        # Valid hosts / IPs accepted
        self.assertEqual(server.validate_scan_target_host("localhost"), "localhost")
        self.assertEqual(server.validate_scan_target_host("198.51.100.10"), "198.51.100.10")
        self.assertEqual(server.validate_scan_target_host("[::1]"), "::1")
        self.assertEqual(server.validate_scan_target_host("api-01.example.invalid"), "api-01.example.invalid")

        # Flag / argument injection payloads rejected
        for bad_host in ("", "-engine", "-proxy", "example.com;id", "foo bar", "a\nb", "-c1"):
            with self.assertRaises(ValueError):
                server.validate_scan_target_host(bad_host)

        # ACME domain/email flag injection rejected
        with self.assertRaises(ValueError):
            cert_manager.provision_acme_certificate(domain="--config=/tmp/evil", email="sec@example.invalid")
        with self.assertRaises(ValueError):
            cert_manager.provision_acme_certificate(domain="audit.example.invalid", email="--pre-hook=id")


if __name__ == "__main__":
    unittest.main()
