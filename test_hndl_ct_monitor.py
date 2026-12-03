#!/usr/bin/env python3
"""
Unit and Integration Test Suite for Panoptext.Q HNDL Signal Correlation Layer (Phase 1: CT Log Monitoring).
Validates:
1. Domain pattern matching (exact & wildcards)
2. CDN/Cloud smart filtering exemption
3. CA whitelist verification and rogue CA anomaly detection
4. CBOM cryptographic asset correlation
5. Heartbeat & telemetry status reporting
6. Config persistence and synthetic test signal injection
"""

import unittest
import json
import os
import sys
import tempfile

import ct_monitor
import server

class TestHNDLCTMonitor(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_cfg_file = ct_monitor.CT_CONFIG_FILE
        self._orig_evt_file = ct_monitor.CT_EVENTS_FILE
        self.orig_config = ct_monitor.get_ct_config()
        ct_monitor.CT_CONFIG_FILE = os.path.join(self._tmpdir.name, "ct_config.json")
        ct_monitor.CT_EVENTS_FILE = os.path.join(self._tmpdir.name, "ct_events.json")
        self.test_config = {
            "enabled": True,
            "monitored_domains": [
                "panoptext.local",
                "*.panoptext.local",
                "secure.enterprise.internal"
            ],
            "authorized_cas": [
                "DigiCert",
                "Let's Encrypt",
                "Google Trust Services",
                "Panoptext.Q Post-Quantum Platform"
            ],
            "cdn_exemption_enabled": True,
            "trusted_cdns": [
                "Cloudflare",
                "Amazon",
                "Akamai",
                "Google Trust Services",
                "Fastly"
            ],
            "max_stored_events": 50
        }
        ct_monitor.save_ct_config(self.test_config)
        ct_monitor.clear_ct_events()

    def tearDown(self):
        ct_monitor.set_event_callback(None)
        ct_monitor.clear_ct_events()
        ct_monitor.CT_CONFIG_FILE = self._orig_cfg_file
        ct_monitor.CT_EVENTS_FILE = self._orig_evt_file
        with ct_monitor._CT_STATE_LOCK:
            ct_monitor._CT_CONFIG = dict(self.orig_config)
        self._tmpdir.cleanup()

    def test_domain_matching(self):
        patterns = self.test_config["monitored_domains"]
        self.assertEqual(ct_monitor.match_domain(["panoptext.local"], patterns), "panoptext.local")
        self.assertEqual(ct_monitor.match_domain(["api.panoptext.local"], patterns), "api.panoptext.local")
        self.assertEqual(ct_monitor.match_domain(["deep.sub.panoptext.local"], patterns), "deep.sub.panoptext.local")
        self.assertEqual(ct_monitor.match_domain(["secure.enterprise.internal"], patterns), "secure.enterprise.internal")
        self.assertIsNone(ct_monitor.match_domain(["unrelated-external.com"], patterns))
        self.assertIsNone(ct_monitor.match_domain(["fake-panoptext.local.attacker.com"], patterns))

    def test_cdn_exemption(self):
        cdns = self.test_config["trusted_cdns"]
        self.assertTrue(ct_monitor.is_cdn_exempted("Cloudflare Inc ECC CA-3", cdns))
        self.assertTrue(ct_monitor.is_cdn_exempted("Amazon Root CA 1", cdns))
        self.assertTrue(ct_monitor.is_cdn_exempted("GTS CA 1C3 Google Trust Services", cdns))
        self.assertFalse(ct_monitor.is_cdn_exempted("Unknown Rogue CA Services", cdns))

    def test_ca_authorization(self):
        auth_cas = self.test_config["authorized_cas"]
        self.assertTrue(ct_monitor.is_ca_authorized("CN=DigiCert Global Root G2, O=DigiCert Inc", auth_cas))
        self.assertTrue(ct_monitor.is_ca_authorized("CN=R3, O=Let's Encrypt, C=US", auth_cas))
        self.assertFalse(ct_monitor.is_ca_authorized("CN=DarkNet Interceptor CA, O=State Actor, C=XX", auth_cas))

    def test_authorized_certificate_processing(self):
        cert = {
            "leaf_cert": {
                "all_domains": ["api.panoptext.local"],
                "issuer": {"O": "Let's Encrypt", "CN": "R3"},
                "not_after": "2027-01-01T00:00:00Z"
            }
        }
        event = ct_monitor.process_ct_certificate(cert, source="TEST_CERTSTREAM")
        self.assertIsNotNone(event)
        self.assertFalse(event["is_anomaly"])
        self.assertTrue(event["ca_authorized"])
        self.assertEqual(event["severity"], "INFO")

    def test_cdn_exempted_certificate_processing(self):
        cert = {
            "leaf_cert": {
                "all_domains": ["secure.enterprise.internal"],
                "issuer": {"O": "Cloudflare, Inc.", "CN": "Cloudflare Inc ECC CA-3"},
                "not_after": "2027-01-01T00:00:00Z"
            }
        }
        event = ct_monitor.process_ct_certificate(cert, source="TEST_CERTSTREAM")
        self.assertIsNotNone(event)
        self.assertFalse(event["is_anomaly"])
        self.assertTrue(event["cdn_exempted"])

    def test_anomaly_detection_unexpected_ca(self):
        cert = {
            "leaf_cert": {
                "all_domains": ["api.panoptext.local"],
                "issuer": {"O": "Shadow Intercept CA Ltd", "CN": "Shadow Root"},
                "not_after": "2027-01-01T00:00:00Z"
            }
        }
        event = ct_monitor.process_ct_certificate(cert, source="TEST_CERTSTREAM")
        self.assertIsNotNone(event)
        self.assertTrue(event["is_anomaly"])
        self.assertFalse(event["ca_authorized"])
        self.assertFalse(event["cdn_exempted"])
        self.assertEqual(event["severity"], "CRITICAL")
        self.assertIn("Unexpected CA", event["anomaly_reason"])

        # Saglik durumunda alarm sayisi artmali
        status = ct_monitor.get_ct_status()
        self.assertGreaterEqual(status["alerts_count"], 1)

    def test_cbom_asset_correlation(self):
        sample_assets = [
            {
                "id": "ASSET-99",
                "target": "api.panoptext.local:8443",
                "host": "api.panoptext.local",
                "port": 8443,
                "service_name": "Core Gateway",
                "classification": "CRITICAL_HNDL",
                "risk_score": 85
            }
        ]
        ct_monitor.set_cbom_assets_provider(lambda: sample_assets)

        event = ct_monitor.inject_test_event(
            domain="api.panoptext.local",
            issuer_ca="CN=Hostile Inspection CA",
            source="TEST_INJECTION"
        )
        self.assertIsNotNone(event)
        self.assertTrue(event["is_anomaly"])
        self.assertEqual(event["correlated_asset"].get("asset_id"), "ASSET-99")
        self.assertEqual(event["correlated_asset"].get("target"), "api.panoptext.local:8443")

        # CBOM Export raporuna yansimasini denetle
        cbom_rep = server.generate_cbom_report(sample_assets, auditor="admin")
        self.assertIn("components", cbom_rep)
        svc_comp = next((c for c in cbom_rep["components"] if c["bom-ref"] == "service-ASSET-99"), None)
        self.assertIsNotNone(svc_comp)

        signal_props = [p for p in svc_comp["properties"] if p["name"] == "panoptextq:hndl_external_signal"]
        self.assertEqual(len(signal_props), 1)
        self.assertEqual(signal_props[0]["value"], "ACTIVE_CT_ANOMALY")

    def test_syslog_forwarding_callback(self):
        """HNDL anomali ve CT olaylarının Syslog iletim mekanizmasını doğrular."""
        received_events = []
        ct_monitor.set_event_callback(lambda ev: received_events.append(ev))

        # Sentetik anomali tetikle
        ev1 = ct_monitor.inject_test_event(
            domain="panoptext.local",
            issuer_ca="CN=Rogue Malicious Authority",
            source="TEST_UNIT"
        )
        self.assertEqual(len(received_events), 1)
        self.assertEqual(received_events[0]["domain"], "panoptext.local")
        self.assertTrue(received_events[0]["is_anomaly"])

        # server.syslog_forward_ct_event cagrilarini denetle
        sent_syslog = []
        orig_send = server.SyslogForwarder.send
        orig_syslog_cfg = dict(server.SYSLOG_CONFIG)
        try:
            server.SYSLOG_CONFIG["enabled"] = True
            server.SyslogForwarder.send = lambda evt_type, msg, severity=6: sent_syslog.append((evt_type, msg, severity))

            # Anomali testi: HNDL_ANOMALY etiketi
            server.syslog_forward_ct_event(received_events[0])
            self.assertEqual(len(sent_syslog), 1)
            self.assertEqual(sent_syslog[0][0], "HNDL_ANOMALY")
            self.assertEqual(sent_syslog[0][2], 3)
            self.assertIn("ROGUE_CA_DETECTED", sent_syslog[0][1])

            # Normal yetkili sertifika testi: CT_ALERT etiketi
            auth_ev = {
                "id": "CT-EVT-TEST",
                "domain": "panoptext.local",
                "issuer_ca": "DigiCert",
                "source": "TEST",
                "is_anomaly": False,
                "cdn_exempted": False,
                "ca_authorized": True
            }
            server.syslog_forward_ct_event(auth_ev)
            self.assertEqual(len(sent_syslog), 2)
            self.assertEqual(sent_syslog[1][0], "CT_ALERT")
            self.assertEqual(sent_syslog[1][2], 6)
            self.assertIn("AUTHORIZED_CERTIFICATE", sent_syslog[1][1])
        finally:
            server.SyslogForwarder.send = orig_send
            server.SYSLOG_CONFIG.clear()
            server.SYSLOG_CONFIG.update(orig_syslog_cfg)
            ct_monitor.set_event_callback(server.syslog_forward_ct_event)

    def test_status_and_telemetry(self):
        status = ct_monitor.get_ct_status()
        self.assertIn("status", status)
        self.assertIn("processed_certs_count", status)
        self.assertIn("alerts_count", status)
        self.assertIn("config_enabled", status)
        self.assertTrue(status["config_enabled"])

if __name__ == "__main__":
    unittest.main()
