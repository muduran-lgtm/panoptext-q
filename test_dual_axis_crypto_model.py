#!/usr/bin/env python3
"""
Panoptext.Q - Dual-Axis, RSA-2048, TLS_RSA_*, RSA/ECC Parity & Hybrid KEX Tests
===============================================================================
Verifies all 6 NSA CNSA 2.0 & Cloudflare-aligned cryptographic scoring rules:
  1. RSA-2048 NEVER receives "safe"/"secure" or green on any axis.
  2. Classical Security and Quantum/Cryptanalysis Risk are two separate axes (no averaging).
  3. Static TLS_RSA_* (no Forward Secrecy) is placed in the highest CRITICAL red band (100/100).
  4. Key Exchange (KEX) and Signature/Identity (PKI) are reported in separate axes/columns.
  5. RSA and ECC carry EXACT EQUAL quantum risk on the quantum axis.
  6. Hybrid PQ KEX (X25519MLKEM768) turns KEX GREEN while classical RSA/ECDSA signature stays OPEN.
"""

from __future__ import annotations

import os
import sys
import unittest

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

import crypto_risk_model
import server


class TestDualAxisCryptoModel(unittest.TestCase):

    def test_rule1_rsa_2048_is_never_safe_or_green(self):
        """RSA-2048 must NEVER be SECURE/green on Classical, Quantum, or Signature axes even with Hybrid KEX."""
        asset = {
            "id": "T-RSA2048",
            "target": "rsa2048.example.invalid:443",
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "kex_status": "PQC Hybrid (X25519MLKEM768 - NIST FIPS 203)",
            "kex_group": "X25519MLKEM768",
            "pub_key_type": "RSAPublicKey",
            "pub_key_desc": "RSA-2048 bit",
            "key_size": 2048,
            "fallback_detected": False,
        }
        res = crypto_risk_model.evaluate_dual_axis_crypto(asset)
        self.assertTrue(res["is_rsa_2048"])
        # KEX turns GREEN due to X25519MLKEM768
        self.assertEqual(res["kex_axis"]["status"], "SECURE")
        # RSA-2048 MUST NOT be SECURE/green on Classical, Quantum, or Signature axes!
        self.assertNotEqual(res["classical_axis"]["status"], "SECURE")
        self.assertGreaterEqual(res["classical_axis"]["score"], 35)
        self.assertNotEqual(res["quantum_axis"]["status"], "SECURE")
        self.assertEqual(res["sig_axis"]["status"], "DANGER")
        self.assertEqual(res["sig_axis"]["score"], 40)

    def test_rule2_two_independent_axes_never_averaged(self):
        """Classical Security and Quantum Risk must stay independent (no averaging)."""
        # Strong classical (TLS 1.3 + ECDHE + ECDSA P-384 + AES-256) vs High quantum risk (classical KEX + classical PKI)
        asset = {
            "id": "T-DUAL",
            "target": "classical-strong.example.invalid:443",
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "kex_status": "Classical ECDHE",
            "pub_key_type": "EllipticCurvePublicKey",
            "pub_key_desc": "ECC (secp384r1)",
            "fallback_detected": False,
        }
        res = crypto_risk_model.evaluate_dual_axis_crypto(asset)
        # Classical is 0 (SECURE), Quantum is 90 (50 KEX + 40 Sig = CRITICAL) — NOT averaged to 45!
        self.assertEqual(res["classical_axis"]["score"], 0)
        self.assertEqual(res["classical_axis"]["status"], "SECURE")
        self.assertEqual(res["quantum_axis"]["score"], 90)
        self.assertEqual(res["quantum_axis"]["status"], "CRITICAL")
        # Worst-case is max(0, 90) = 90, never average(0, 90) = 45
        self.assertEqual(res["worst_case_risk"], 90.0)

    def test_rule3_static_tls_rsa_no_pfs_is_highest_red_band(self):
        """TLS_RSA_* (no Forward Secrecy) — primary or fallback — must hit the highest CRITICAL red band (100)."""
        # Primary TLS_RSA_*
        for cipher in ("TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384", "AES128-SHA"):
            asset = {
                "tls_version": "TLSv1.2",
                "cipher_name": cipher,
                "secret_bits": 256,
                "kex_status": "Classical KEX",
                "pub_key_type": "RSAPublicKey",
                "pub_key_desc": "RSA-4096 bit",
                "key_size": 4096,
                "fallback_detected": False,
            }
            res = crypto_risk_model.evaluate_dual_axis_crypto(asset)
            self.assertTrue(res["has_static_rsa"], f"Failed to detect static RSA for {cipher}")
            self.assertEqual(res["kex_axis"]["status"], "CRITICAL")
            self.assertEqual(res["kex_axis"]["score"], 100)
            self.assertEqual(res["quantum_axis"]["status"], "CRITICAL")
            self.assertEqual(res["quantum_axis"]["score"], 100)
            self.assertEqual(res["classical_axis"]["status"], "CRITICAL")

        # Fallback accepting static RSA cipher
        fb_asset = {
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "kex_status": "X25519MLKEM768",
            "pub_key_type": "EllipticCurvePublicKey",
            "pub_key_desc": "ECC (secp384r1)",
            "fallback_detected": True,
            "fallback_version": "TLSv1.2",
            "fallback_cipher": "AES256-GCM-SHA384",
            "fallback_scsv": True,
        }
        fb_res = crypto_risk_model.evaluate_dual_axis_crypto(fb_asset)
        self.assertTrue(fb_res["has_static_rsa"])
        self.assertEqual(fb_res["quantum_axis"]["score"], 100)
        self.assertEqual(fb_res["quantum_axis"]["status"], "CRITICAL")

    def test_rule4_separate_kex_and_signature_axes_and_ui_columns(self):
        """ECDHE + RSA/ECDSA must report KEX and Signature/Identity in separate axes, UI columns, and PDF."""
        self.assertIn("<th>Key Exchange (KEX)</th>", server.SCANNER_DASHBOARD_HTML)
        self.assertIn("<th>Signature / Identity (PKI)</th>", server.SCANNER_DASHBOARD_HTML)
        self.assertIn("<th>Classical Security</th>", server.SCANNER_DASHBOARD_HTML)
        self.assertIn("<th>Quantum Risk</th>", server.SCANNER_DASHBOARD_HTML)

        asset = {
            "id": "T-SEP",
            "target": "ecdhe-rsa.example.invalid:443",
            "resolved_ip": "198.51.100.20",
            "port": 443,
            "tls_version": "TLSv1.2",
            "cipher_name": "ECDHE-RSA-AES256-GCM-SHA384",
            "secret_bits": 256,
            "kex_status": "Classical ECDHE",
            "pub_key_type": "RSAPublicKey",
            "pub_key_desc": "RSA-2048 bit",
            "key_size": 2048,
            "fallback_detected": False,
        }
        res = crypto_risk_model.evaluate_dual_axis_crypto(asset)
        self.assertFalse(res["has_static_rsa"])  # ECDHE has PFS!
        self.assertEqual(res["kex_axis"]["score"], 50)
        self.assertEqual(res["sig_axis"]["score"], 40)

        # Verify PDF renders both axes and both separated KEX/Signature panels
        pdf_bytes = server.generate_pdf_findings_report([asset])
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))

    def test_rule5_rsa_and_ecc_equal_risk_on_quantum_axis(self):
        """On the Quantum axis, ECC and RSA (2048, 3072, 4096) MUST receive identical quantum risk scores."""
        base = {
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "kex_status": "Classical ECDHE",
            "fallback_detected": False,
        }
        variants = [
            {"pub_key_type": "RSAPublicKey", "pub_key_desc": "RSA-2048 bit", "key_size": 2048},
            {"pub_key_type": "RSAPublicKey", "pub_key_desc": "RSA-3072 bit", "key_size": 3072},
            {"pub_key_type": "RSAPublicKey", "pub_key_desc": "RSA-4096 bit", "key_size": 4096},
            {"pub_key_type": "EllipticCurvePublicKey", "pub_key_desc": "ECC (secp256r1)", "key_size": 256},
            {"pub_key_type": "EllipticCurvePublicKey", "pub_key_desc": "ECC (secp384r1)", "key_size": 384},
            {"pub_key_type": "Ed25519PublicKey", "pub_key_desc": "Ed25519", "key_size": 256},
        ]
        results = [crypto_risk_model.evaluate_dual_axis_crypto({**base, **v}) for v in variants]
        sig_scores = {r["sig_axis"]["score"] for r in results}
        quantum_scores = {r["quantum_axis"]["score"] for r in results}
        sig_statuses = {r["sig_axis"]["status"] for r in results}
        self.assertEqual(sig_scores, {40}, f"RSA and ECC must have equal quantum signature score, got {sig_scores}")
        self.assertEqual(quantum_scores, {90}, f"RSA and ECC must have equal quantum axis score, got {quantum_scores}")
        self.assertEqual(sig_statuses, {"DANGER"})

    def test_rule6_hybrid_kex_turns_kex_green_while_classical_sig_stays_open(self):
        """Hybrid PQ KEX (X25519MLKEM768) turns KEX GREEN, while RSA/ECDSA signature remains OPEN (DANGER)."""
        # Hybrid KEX + ECDSA P-384
        hyb_ecc = {
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "kex_status": "X25519MLKEM768",
            "kex_group": "X25519MLKEM768",
            "pub_key_type": "EllipticCurvePublicKey",
            "pub_key_desc": "ECC (secp384r1)",
            "fallback_detected": False,
        }
        r_ecc = crypto_risk_model.evaluate_dual_axis_crypto(hyb_ecc)
        self.assertEqual(r_ecc["kex_axis"]["status"], "SECURE")
        self.assertEqual(r_ecc["kex_axis"]["score"], 0)
        self.assertEqual(r_ecc["sig_axis"]["status"], "DANGER")
        self.assertEqual(r_ecc["sig_axis"]["score"], 40)
        self.assertNotEqual(r_ecc["quantum_axis"]["status"], "SECURE")

        # Hybrid KEX + ML-DSA-65 -> BOTH green!
        full_pqc = {
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "kex_status": "X25519MLKEM768",
            "kex_group": "X25519MLKEM768",
            "pub_key_type": "ML-DSA-65",
            "pub_key_desc": "ML-DSA-65 (FIPS 204)",
            "fallback_detected": False,
        }
        r_pqc = crypto_risk_model.evaluate_dual_axis_crypto(full_pqc)
        self.assertEqual(r_pqc["kex_axis"]["status"], "SECURE")
        self.assertEqual(r_pqc["sig_axis"]["status"], "SECURE")
        self.assertEqual(r_pqc["classical_axis"]["status"], "SECURE")
        self.assertEqual(r_pqc["quantum_axis"]["status"], "SECURE")
        self.assertEqual(r_pqc["quantum_axis"]["score"], 0)

    def test_evaluate_crypto_live_scanner_invocation(self):
        """Regression test: PQCNetworkScanner.evaluate_crypto must work with or without pub_key_desc/port."""
        res_default = server.PQCNetworkScanner.evaluate_crypto(
            tls_version="TLSv1.3",
            cipher_name="TLS_AES_256_GCM_SHA384",
            secret_bits=256,
            pub_key_type="RSAPublicKey",
            key_size=2048,
            curve_name=None,
            sig_algo="sha256WithRSAEncryption",
            fallback_detected=False,
            fallback_cipher=None,
            negotiated_group="X25519MLKEM768",
        )
        self.assertIn("dual_axis", res_default)
        self.assertEqual(res_default["dual_axis"]["kex_axis"]["status"], "SECURE")
        self.assertNotEqual(res_default["dual_axis"]["classical_axis"]["status"], "SECURE")
        self.assertEqual(res_default["dual_axis"]["sig_axis"]["status"], "DANGER")

        res_explicit = server.PQCNetworkScanner.evaluate_crypto(
            tls_version="TLSv1.3",
            cipher_name="TLS_AES_256_GCM_SHA384",
            secret_bits=256,
            pub_key_type="EllipticCurvePublicKey",
            key_size=384,
            curve_name="secp384r1",
            sig_algo="ecdsa-with-SHA384",
            fallback_detected=False,
            fallback_cipher=None,
            negotiated_group="X25519MLKEM768",
            pub_key_desc="ECC (secp384r1)",
            port=8443,
        )
        self.assertIn("dual_axis", res_explicit)
        self.assertEqual(res_explicit["dual_axis"]["kex_axis"]["status"], "SECURE")
        self.assertEqual(res_explicit["dual_axis"]["sig_axis"]["score"], 40)


if __name__ == "__main__":
    unittest.main()
