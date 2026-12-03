#!/usr/bin/env python3
"""
PANOPTEXT.Q - BGP Anomaly & Route Hijack Monitoring Test Suite (Phase 2)
Uses isolated temporary config/event files so tests never mutate repo state.
"""

import os
import tempfile
import unittest

import bgp_monitor


class TestBgpMonitor(unittest.TestCase):

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_cfg_file = bgp_monitor.BGP_CONFIG_FILE
        self._orig_evt_file = bgp_monitor.BGP_EVENTS_FILE
        self._orig_cfg = bgp_monitor.get_bgp_config()
        bgp_monitor.BGP_CONFIG_FILE = os.path.join(self._tmpdir.name, "bgp_config.json")
        bgp_monitor.BGP_EVENTS_FILE = os.path.join(self._tmpdir.name, "bgp_events.json")

        self.test_bgp_config = {
            "enabled": True,
            "monitored_prefixes": [
                {
                    "prefix": "198.51.100.0/24",
                    "expected_asn": 64512,
                    "name": "Enterprise DMZ & API Gateway",
                    "max_length": 24,
                    "roa_status": "VALID",
                    "created_at": "2026-01-01 00:00:00 UTC",
                },
                {
                    "prefix": "203.0.113.0/22",
                    "expected_asn": 64512,
                    "name": "Enterprise Data Center & VPN",
                    "max_length": 22,
                    "roa_status": "VALID",
                    "created_at": "2026-01-01 00:00:00 UTC",
                },
                {
                    "prefix": "192.0.2.0/24",
                    "expected_asn": 64520,
                    "name": "Legacy Branch Infrastructure (Shadow IT / No ROA)",
                    "max_length": 24,
                    "roa_status": "NOT_FOUND",
                    "created_at": "2026-01-01 00:00:00 UTC",
                },
            ],
            "monitored_asns": [64512, 64520],
            "cdn_exemption_enabled": True,
            "trusted_cdn_asns": bgp_monitor.DEFAULT_BGP_CONFIG["trusted_cdn_asns"],
            "dwell_time_rules": bgp_monitor.DEFAULT_BGP_CONFIG["dwell_time_rules"],
            "ris_live_enabled": False,
            "max_stored_events": 100,
            "syslog_forwarding": True,
        }
        bgp_monitor.save_bgp_config(self.test_bgp_config)
        bgp_monitor.clear_bgp_events()

        self.mock_cbom_assets = [
            {
                "id": "asset-dmz-api",
                "target": "198.51.100.15:443",
                "host": "api.example.invalid",
                "ip": "198.51.100.15",
                "port": 443,
                "service_name": "Enterprise API",
                "tls_version": "TLSv1.2",
                "key_exchange": "ECDHE-RSA-AES128-GCM-SHA256",
                "classification": "CRITICAL_HNDL",
                "risk_score": 85,
            },
            {
                "id": "asset-vpn-pqc",
                "target": "203.0.113.50:443",
                "host": "vpn.example.invalid",
                "ip": "203.0.113.50",
                "port": 443,
                "service_name": "Enterprise Post-Quantum VPN",
                "tls_version": "TLSv1.3",
                "key_exchange": "X25519MLKEM768",
                "classification": "PQC_COMPLIANT",
                "risk_score": 0,
            },
        ]
        bgp_monitor.set_cbom_assets_provider(lambda: self.mock_cbom_assets)

    def tearDown(self):
        bgp_monitor.set_event_callback(None)
        bgp_monitor.clear_bgp_events()
        bgp_monitor.BGP_CONFIG_FILE = self._orig_cfg_file
        bgp_monitor.BGP_EVENTS_FILE = self._orig_evt_file
        with bgp_monitor._BGP_STATE_LOCK:
            bgp_monitor._BGP_CONFIG = dict(self._orig_cfg)
        self._tmpdir.cleanup()

    def test_prefix_and_subprefix_matching(self):
        """Verify exact prefix vs. more-specific /24 subprefix matching."""
        cfg = bgp_monitor.get_bgp_config()
        monitored = cfg["monitored_prefixes"]

        root, is_exact, is_sub = bgp_monitor.match_prefix_in_monitored("198.51.100.0/24", monitored)
        self.assertIsNotNone(root)
        self.assertTrue(is_exact)
        self.assertFalse(is_sub)
        self.assertEqual(root["expected_asn"], 64512)

        root, is_exact, is_sub = bgp_monitor.match_prefix_in_monitored("203.0.113.0/24", monitored)
        self.assertIsNotNone(root)
        self.assertFalse(is_exact)
        self.assertTrue(is_sub)
        self.assertEqual(root["prefix"], "203.0.113.0/22")

        root, is_exact, is_sub = bgp_monitor.match_prefix_in_monitored("8.8.8.0/24", monitored)
        self.assertIsNone(root)

    def test_rpki_invalid_and_subprefix_fast_track(self):
        """RPKI INVALID + Subprefix Hijack must trigger immediate Fast-Track without Dwell Time."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="203.0.113.0/24",
            origin_asn=9999,
            as_path=[174, 9999],
            peer_count=5,
        )
        self.assertIsNotNone(event)
        self.assertEqual(event["rpki_status"], "INVALID")
        self.assertTrue(event["is_subprefix"])
        self.assertTrue(event["needs_fast_track"])
        self.assertEqual(event["severity"], "CRITICAL")
        self.assertEqual(event["status"], "ACTIVE_HIJACK")

    def test_rpki_not_found_operational_dwell_window(self):
        """RPKI NOT_FOUND must apply the operational Dwell Time observation window."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="192.0.2.0/24",
            origin_asn=64530,
            as_path=[3356, 64530],
            peer_count=2,
        )
        self.assertIsNotNone(event)
        self.assertEqual(event["rpki_status"], "NOT_FOUND")
        self.assertFalse(event["needs_fast_track"])
        self.assertEqual(event["severity"], "WARNING")
        self.assertIn("OBSERVE", event["status"])

    def test_cdn_anycast_exemption(self):
        """Authorized Anycast CDN ASNs (Cloudflare / Akamai) must be exempted from false alarms."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="198.51.100.0/24",
            origin_asn=13335,
            as_path=[1299, 13335],
            peer_count=10,
        )
        self.assertIsNotNone(event)
        self.assertTrue(event["cdn_exempted"])
        self.assertEqual(event["cdn_name"], "Cloudflare")
        self.assertEqual(event["severity"], "INFO")
        self.assertEqual(event["status"], "CDN_EXEMPTION")
        self.assertEqual(event["triaged_queue"], "CDN_EXEMPT")

    def test_cbom_hndl_threat_correlation(self):
        """Hijacking a prefix with classical RSA/ECC CBOM assets must trigger HNDL critical alert."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="198.51.100.0/24",
            origin_asn=9999,
            as_path=[3356, 9999],
            peer_count=8,
        )
        self.assertIsNotNone(event)
        self.assertTrue(event["has_cbom_match"])
        self.assertTrue(event["is_hndl_threat"])
        self.assertEqual(event["triaged_queue"], "CBOM_HNDL_LINE")
        self.assertEqual(event["status"], "HNDL_CRITICAL_HIJACK")
        self.assertEqual(event["severity"], "CRITICAL")
        self.assertGreater(len(event["correlated_assets"]), 0)

    def test_shadow_it_queue_for_unmapped_assets(self):
        """Unmapped enterprise prefixes must be routed to SHADOW_IT_QUEUE instead of being dropped."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="192.0.2.0/24",
            origin_asn=8888,
            as_path=[6939, 8888],
            peer_count=4,
        )
        self.assertIsNotNone(event)
        self.assertFalse(event["has_cbom_match"])
        self.assertEqual(event["triaged_queue"], "SHADOW_IT_QUEUE")
        self.assertIn("SHADOW_IT", event["status"])
        self.assertTrue(event["is_anomaly"])

    def test_syslog_forwarding_callback(self):
        """Verify Syslog forwarding callback fires on anomalies and stays silent on normal announcements."""
        captured_events = []
        bgp_monitor.set_event_callback(lambda ev: captured_events.append(ev))

        bgp_monitor.evaluate_bgp_announcement("198.51.100.0/24", 64512)
        self.assertEqual(len(captured_events), 0)

        bgp_monitor.evaluate_bgp_announcement("198.51.100.0/24", 9999)
        self.assertEqual(len(captured_events), 1)
        self.assertEqual(captured_events[0]["origin_asn"], 9999)

    def test_synthetic_test_injection_scenarios(self):
        """Verify all synthetic test scenarios via inject_test_bgp_event."""
        ev1 = bgp_monitor.inject_test_bgp_event("subprefix_hijack")
        self.assertEqual(ev1["status"], "ACTIVE_HIJACK")

        ev2 = bgp_monitor.inject_test_bgp_event("cdn_transition")
        self.assertEqual(ev2["status"], "CDN_EXEMPTION")

        ev3 = bgp_monitor.inject_test_bgp_event("shadow_it")
        self.assertEqual(ev3["triaged_queue"], "SHADOW_IT_QUEUE")

        ev4 = bgp_monitor.inject_test_bgp_event("operational_flap")
        self.assertIn("OBSERVE", ev4["status"])


if __name__ == "__main__":
    unittest.main()
