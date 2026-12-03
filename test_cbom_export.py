#!/usr/bin/env python3
"""
PANOPTEXT.Q - Automated CBOM (CycloneDX 1.6) Verification Test Suite
Doğrular:
1. CycloneDX 1.6 resmi CBOM şema uyumluluğu
2. Kriptografik bileşen modellemesi (protocol, algorithm, certificate)
3. NIST Post-Kuantum güvenlik seviyesi ve HNDL zafiyet eşlemeleri
4. Sıfır veri ve boş envanter toleransı
"""

import unittest
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from server import generate_cbom_report

class TestCBOMExport(unittest.TestCase):
    def test_empty_cbom_structure(self):
        cbom = generate_cbom_report([])
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertTrue(cbom["serialNumber"].startswith("urn:uuid:"))
        self.assertEqual(len(cbom["components"]), 0)
        self.assertEqual(len(cbom["vulnerabilities"]), 0)
        self.assertEqual(cbom["dependencies"][0]["ref"], "panoptextq-cbom-root")
        self.assertEqual(cbom["dependencies"][0]["dependsOn"], [])

    def test_populated_cbom_components_and_vulnerabilities(self):
        sample_assets = [
            {
                "id": "NET-1",
                "target": "10.0.0.5:443",
                "resolved_ip": "10.0.0.5",
                "port": 443,
                "service_name": "Legacy Core API",
                "tls_version": "TLS 1.2",
                "cipher_name": "ECDHE-RSA-AES256-GCM-SHA384",
                "secret_bits": 256,
                "kex_group": "secp256r1",
                "pub_key_type": "RSA",
                "key_size": 2048,
                "cert_subject": "CN=core.api.local",
                "cert_issuer": "CN=Internal Root CA",
                "not_after": "2027-12-31",
                "severity": "CRITICAL",
                "classification": "CRITICAL_HNDL",
                "hndl_verdict": "KRİTİK - Kaydedilen oturumlar CRQC ile çözülebilir",
                "risk_score": 88
            },
            {
                "id": "NET-2",
                "target": "10.0.0.6:8443",
                "resolved_ip": "10.0.0.6",
                "port": 8443,
                "service_name": "Post-Quantum Auth Gateway",
                "tls_version": "TLS 1.3",
                "cipher_name": "TLS_AES_256_GCM_SHA384",
                "secret_bits": 256,
                "kex_group": "X25519MLKEM768",
                "pub_key_type": "ML-DSA",
                "key_size": 3,
                "cert_subject": "CN=pqc.auth.local",
                "severity": "LOW",
                "classification": "PQC_COMPLIANT",
                "hndl_verdict": "GÜVENLİ - Post-Quantum Uyumlu",
                "risk_score": 0
            }
        ]

        cbom = generate_cbom_report(sample_assets, auditor="ciso_auditor")
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")
        self.assertEqual(cbom["metadata"]["authors"][0]["name"], "ciso_auditor")
        self.assertEqual(len(cbom["components"]), 2)

        # 1. Varlık Kontrolü (NET-1)
        comp1 = cbom["components"][0]
        self.assertEqual(comp1["name"], "10.0.0.5:443")
        crypto_types = [c["cryptoProperties"]["assetType"] for c in comp1["components"]]
        self.assertIn("protocol", crypto_types)
        self.assertIn("algorithm", crypto_types)
        self.assertIn("certificate", crypto_types)

        # Zafiyet kontrolü
        self.assertTrue(len(cbom["vulnerabilities"]) >= 1)
        vuln1 = next((v for v in cbom["vulnerabilities"] if "NET-1" in v["id"]), None)
        self.assertIsNotNone(vuln1)
        self.assertEqual(vuln1["ratings"][0]["severity"], "critical")
        self.assertIn("HNDL", vuln1["description"])

        # 2. Varlık Kontrolü (NET-2: ML-KEM)
        comp2 = cbom["components"][1]
        kex_comp = next((c for c in comp2["components"] if "MLKEM" in c["name"]), None)
        self.assertIsNotNone(kex_comp)
        self.assertEqual(kex_comp["cryptoProperties"]["algorithmProperties"]["primitive"], "kem")
        self.assertEqual(kex_comp["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 3)

        # Bağımlılık ağı kontrolü
        self.assertIn("service-NET-1", cbom["dependencies"][0]["dependsOn"])
        self.assertIn("service-NET-2", cbom["dependencies"][0]["dependsOn"])

        # JSON Çıktı Geçerliliği
        dumped = json.dumps(cbom, ensure_ascii=False)
        self.assertTrue(len(dumped) > 1000)

if __name__ == "__main__":
    unittest.main()
