#!/usr/bin/env python3
"""
PANOPTEXT.Q - BGP Anomali & Route Hijack İzleme Test Paketi (Faz 2)
"""

import unittest
import json
import os
import bgp_monitor

class TestBgpMonitor(unittest.TestCase):

    def setUp(self):
        bgp_monitor.clear_bgp_events()
        self.mock_cbom_assets = [
            {
                "id": "asset-dmz-api",
                "target": "198.51.100.15:443",
                "host": "api.kurum.local",
                "ip": "198.51.100.15",
                "port": 443,
                "service_name": "Kurumsal API",
                "tls_version": "TLSv1.2",
                "key_exchange": "ECDHE-RSA-AES128-GCM-SHA256",
                "classification": "Legacy (Kuantum Kırılgan)",
                "risk_score": 85
            },
            {
                "id": "asset-vpn-pqc",
                "target": "203.0.113.50:443",
                "host": "vpn.kurum.local",
                "ip": "203.0.113.50",
                "port": 443,
                "service_name": "Kurumsal Post-Quantum VPN",
                "tls_version": "TLSv1.3",
                "key_exchange": "X25519MLKEM768",
                "classification": "Post-Kuantum Uyumlu",
                "risk_score": 0
            }
        ]
        bgp_monitor.set_cbom_assets_provider(lambda: self.mock_cbom_assets)

    def test_prefix_and_subprefix_matching(self):
        """Prefix eşleşmesi ve Subprefix (daha spesifik /24 alt ağ) ayrımını test eder."""
        cfg = bgp_monitor.get_bgp_config()
        monitored = cfg["monitored_prefixes"]

        # 1. Tam Eşleşme (Exact Match)
        root, is_exact, is_sub = bgp_monitor.match_prefix_in_monitored("198.51.100.0/24", monitored)
        self.assertIsNotNone(root)
        self.assertTrue(is_exact)
        self.assertFalse(is_sub)
        self.assertEqual(root["expected_asn"], 64512)

        # 2. Subprefix Eşleşmesi (Kurum /22, anons /24)
        root, is_exact, is_sub = bgp_monitor.match_prefix_in_monitored("203.0.113.0/24", monitored)
        self.assertIsNotNone(root)
        self.assertFalse(is_exact)
        self.assertTrue(is_sub)
        self.assertEqual(root["prefix"], "203.0.113.0/22")

        # 3. İlgisiz / Dış DFZ Prefix'i
        root, is_exact, is_sub = bgp_monitor.match_prefix_in_monitored("8.8.8.0/24", monitored)
        self.assertIsNone(root)

    def test_rpki_invalid_and_subprefix_fast_track(self):
        """Yönetim Rötuşu 1: RPKI INVALID + Subprefix Hijack durumunda Dwell Time beklemeden hızlı hat (Fast-Track) tetiklenmelidir."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="203.0.113.0/24",
            origin_asn=9999,
            as_path=[174, 9999],
            peer_count=5
        )
        self.assertIsNotNone(event)
        self.assertEqual(event["rpki_status"], "INVALID")
        self.assertTrue(event["is_subprefix"])
        self.assertTrue(event["needs_fast_track"])
        self.assertEqual(event["severity"], "CRITICAL")
        self.assertEqual(event["status"], "AKTIF_HIJACK")

    def test_rpki_not_found_operational_dwell_window(self):
        """Yönetim Rötuşu 1: RPKI NOT_FOUND durumunda 5-10 dk Dwell Time (Gözlem Penceresi) uygulanmalıdır."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="192.0.2.0/24",
            origin_asn=64530,
            as_path=[3356, 64530],
            peer_count=2
        )
        self.assertIsNotNone(event)
        self.assertEqual(event["rpki_status"], "NOT_FOUND")
        self.assertFalse(event["needs_fast_track"])
        self.assertEqual(event["severity"], "WARNING")
        self.assertIn("GOZLEM", event["status"])

    def test_cdn_anycast_exemption(self):
        """Cloudflare / Akamai gibi onaylı Anycast CDN ASN'leri yanlış alarm vermemeli, muaf tutulmalıdır."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="198.51.100.0/24",
            origin_asn=13335,
            as_path=[1299, 13335],
            peer_count=10
        )
        self.assertIsNotNone(event)
        self.assertTrue(event["cdn_exempted"])
        self.assertEqual(event["cdn_name"], "Cloudflare")
        self.assertEqual(event["severity"], "INFO")
        self.assertEqual(event["status"], "CDN_MUAFIYETI")
        self.assertEqual(event["triaged_queue"], "CDN_EXEMPT")

    def test_cbom_hndl_threat_correlation(self):
        """CBOM'da klasik şifreli (RSA/ECC) varlık içeren bir prefix hijack edildiğinde HNDL kritik uyarısı verilmelidir."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="198.51.100.0/24",
            origin_asn=9999,
            as_path=[3356, 9999],
            peer_count=8
        )
        self.assertIsNotNone(event)
        self.assertTrue(event["has_cbom_match"])
        self.assertTrue(event["is_hndl_threat"])
        self.assertEqual(event["triaged_queue"], "CBOM_HNDL_LINE")
        self.assertEqual(event["status"], "HNDL_KRITIK_HIJACK")
        self.assertEqual(event["severity"], "CRITICAL")
        self.assertGreater(len(event["correlated_assets"]), 0)

    def test_shadow_it_queue_for_unmapped_assets(self):
        """Yönetim Rötuşu 2: CBOM eşleşmesi olmayan kurum prefix'leri sessizce yutulmamalı, Gölge IT kuyruğuna aktarılmalıdır."""
        event = bgp_monitor.evaluate_bgp_announcement(
            announced_prefix="192.0.2.0/24",
            origin_asn=8888,
            as_path=[6939, 8888],
            peer_count=4
        )
        self.assertIsNotNone(event)
        self.assertFalse(event["has_cbom_match"])
        self.assertEqual(event["triaged_queue"], "SHADOW_IT_QUEUE")
        self.assertIn("GOLGE_IT", event["status"])
        self.assertTrue(event["is_anomaly"])

    def test_syslog_forwarding_callback(self):
        """Anomali durumunda Syslog bildirim callback'inin tetiklendiğini doğrular."""
        captured_events = []
        bgp_monitor.set_event_callback(lambda ev: captured_events.append(ev))

        # Meşru anons: Syslog callback tetiklenmemeli
        bgp_monitor.evaluate_bgp_announcement("198.51.100.0/24", 64512)
        self.assertEqual(len(captured_events), 0)

        # Anomali anonsu: Syslog callback tetiklenmeli
        bgp_monitor.evaluate_bgp_announcement("198.51.100.0/24", 9999)
        self.assertEqual(len(captured_events), 1)
        self.assertEqual(captured_events[0]["origin_asn"], 9999)

    def test_synthetic_test_injection_scenarios(self):
        """Tüm sentetik senaryoların inject_test_bgp_event üzerinden başarıyla koştuğunu doğrular."""
        ev1 = bgp_monitor.inject_test_bgp_event("subprefix_hijack")
        self.assertEqual(ev1["status"], "AKTIF_HIJACK")

        ev2 = bgp_monitor.inject_test_bgp_event("cdn_transition")
        self.assertEqual(ev2["status"], "CDN_MUAFIYETI")

        ev3 = bgp_monitor.inject_test_bgp_event("shadow_it")
        self.assertEqual(ev3["triaged_queue"], "SHADOW_IT_QUEUE")

        ev4 = bgp_monitor.inject_test_bgp_event("operational_flap")
        self.assertIn("GOZLEM", ev4["status"])

if __name__ == "__main__":
    unittest.main()
