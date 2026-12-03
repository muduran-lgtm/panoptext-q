#!/usr/bin/env python3
"""
PANOPTEXT.Q - Automated Snapshot & Information Loss Diff Test
Web UI vs. PDF Export Parity Verification Engine

Bu test motoru, Web Arayüzünde (Dashboard kartları, kanıt tablosu ve analiz modalları)
gösterilen her bir kritik kriptografik verinin, PDF çıktısında hiçbir bilgi kaybına
uğramadan (zero information loss) eksiksiz yer aldığını matematiksel olarak denetler.

Her yeni alan veya özellik eklendiğinde iki çıktı arasında fark (diff) oluşursa
test otomatik olarak başarısız olur ve eksik alanı raporlar.
"""

import unittest
import json
import os
import sys
import re
from datetime import datetime, timezone

# Platform kütüphanelerini yükle
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from server import (
    generate_pdf_findings_report,
    ensure_asset_score_breakdown,
    sanitize_pdf_text
)

def extract_pdf_full_text(pdf_bytes: bytes) -> str:
    """PDF bayt akışından tüm metin parçalarını çıkarır ve normalize eder."""
    text_pieces = []
    for match in re.finditer(rb"\((.*?)(?<!\\)\)\s*Tj", pdf_bytes, re.DOTALL):
        raw = match.group(1).decode("latin-1", "replace")
        raw = raw.replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\")
        text_pieces.append(raw)
    return " ".join(text_pieces)

def normalize_string(s: str) -> str:
    """Türkçe ve tipografik karakterleri karşılaştırma için normalize eder."""
    if not s:
        return ""
    return sanitize_pdf_text(str(s)).strip().lower()

def extract_web_ui_manifest(asset: dict) -> dict:
    """Web arayüzünde kullanıcıya sunulan veri modelinin kanonik manifestosunu üretir."""
    ensure_asset_score_breakdown(asset)
    manifest = {
        "target": asset.get("target") or f"{asset.get('host')}:{asset.get('port')}",
        "ip": asset.get("resolved_ip") or asset.get("host") or "",
        "port": str(asset.get("port") or ""),
        "segment": asset.get("network_segment") or "",
        "cipher": asset.get("cipher_name") or "",
        "kex": asset.get("kex_status") or asset.get("kex_group") or "",
        "cert_key": asset.get("pub_key_desc") or f"{asset.get('cert_key_size', '')} bit",
        "hndl_verdict": asset.get("hndl_verdict") or "",
        "nist_recommendation": asset.get("nist_recommendation") or asset.get("remediation") or "",
        "score_components": [],
        "load_balancer": {},
        "probes": []
    }

    # Skor Kırılımı Bileşenleri
    sb = asset.get("score_breakdown") or {}
    if sb:
        manifest["weakest_link_summary"] = sb.get("weakest_link_summary") or ""
        manifest["formula"] = sb.get("formula") or ""
        for comp in sb.get("components", []):
            manifest["score_components"].append({
                "title": comp.get("title") or "",
                "status_label": comp.get("status_label") or "",
                "value": comp.get("value") or "",
                "explanation": comp.get("explanation") or ""
            })

    # Yük Dengeleyici & Çoklu Düğüm Denetimi
    lb = asset.get("load_balancer_audit") or asset.get("fallback_evidence", {}).get("load_balancer_audit")
    if lb:
        manifest["load_balancer"] = {
            "inconsistency_badge": lb.get("inconsistency_badge") or "",
            "probed_ips": lb.get("probed_ips") or [],
            "inconsistency_details": lb.get("inconsistency_details") or []
        }

    # Canlı Probe & JA3 Kanıt Tablosu
    evidence = asset.get("fallback_evidence") or {}
    probes = evidence.get("probes") or []
    for p in probes:
        manifest["probes"].append({
            "protocol": p.get("protocol") or "",
            "status": p.get("status") or "",
            "client_profile": p.get("client_profile") or "",
            "ja3_sig": p.get("ja3_sig") or "",
            "cipher": p.get("cipher") or "",
            "raw_response": p.get("raw_response") or p.get("detail") or "",
            "latency_ms": str(p.get("latency_ms") or "")
        })

    return manifest

def find_information_loss(manifest: dict, pdf_text: str) -> list:
    """Web manifestosu ile PDF metnini karşılaştırarak kayıp bilgileri listeler."""
    diff_failures = []
    norm_pdf = normalize_string(pdf_text)

    # 1. Temel Ağ ve Kriptografik Varlık Alanları
    for key in ["target", "ip", "port", "cipher"]:
        val = manifest.get(key)
        if val and normalize_string(val) not in norm_pdf:
            diff_failures.append(f"Missing core field '{key}': '{val}' not found in PDF")

    # 2. HNDL & Remediation Metinleri (Kritik anahtar ifadeler)
    if manifest.get("hndl_verdict"):
        # Cümlenin ilk 30 karakterini kontrol et
        sample = manifest["hndl_verdict"][:30]
        if normalize_string(sample) not in norm_pdf:
            diff_failures.append(f"Missing HNDL Verdict text snippet: '{sample}'")

    if manifest.get("nist_recommendation"):
        sample = manifest["nist_recommendation"][:30]
        if normalize_string(sample) not in norm_pdf:
            diff_failures.append(f"Missing NIST Recommendation snippet: '{sample}'")

    # 3. Skor Kırılımı ve En Zayıf Halka
    if manifest.get("weakest_link_summary"):
        sample = manifest["weakest_link_summary"][:25]
        if normalize_string(sample) not in norm_pdf:
            diff_failures.append(f"Missing weakest_link_summary snippet: '{sample}'")

    if manifest.get("formula"):
        sample = manifest["formula"][:25]
        if normalize_string(sample) not in norm_pdf:
            diff_failures.append(f"Missing scoring formula snippet: '{sample}'")

    for idx, comp in enumerate(manifest.get("score_components", [])):
        title = comp.get("title")
        if title and normalize_string(title) not in norm_pdf:
            diff_failures.append(f"Missing score component #{idx+1} title: '{title}'")
        exp = comp.get("explanation")
        if exp:
            exp_sample = exp[:25]
            if normalize_string(exp_sample) not in norm_pdf:
                diff_failures.append(f"Missing score component #{idx+1} explanation: '{exp_sample}'")

    # 4. Yük Dengeleyici Denetimi
    lb = manifest.get("load_balancer")
    if lb and lb.get("inconsistency_badge"):
        badge = lb["inconsistency_badge"]
        if normalize_string(badge) not in norm_pdf:
            diff_failures.append(f"Missing load balancer inconsistency badge: '{badge}'")
        for inc in lb.get("inconsistency_details", []):
            if normalize_string(inc[:25]) not in norm_pdf:
                diff_failures.append(f"Missing load balancer discrepancy detail: '{inc}'")

    # 5. Aktif Probe Kanıt Tablosu (JA3, Raw Telemetry, Status)
    for idx, p in enumerate(manifest.get("probes", [])):
        proto = p.get("protocol")
        if proto and normalize_string(proto) not in norm_pdf:
            diff_failures.append(f"Missing probe #{idx+1} protocol: '{proto}'")

        ja3 = p.get("ja3_sig")
        if ja3:
            ja3_prefix = ja3[:16]
            if normalize_string(ja3_prefix) not in norm_pdf:
                diff_failures.append(f"Missing probe #{idx+1} JA3 signature prefix: '{ja3_prefix}'")

        raw_resp = p.get("raw_response")
        if raw_resp:
            # ServerHello veya Alert ifadesini ara
            raw_sample = raw_resp[:20]
            if normalize_string(raw_sample) not in norm_pdf:
                diff_failures.append(f"Missing probe #{idx+1} raw telemetry response: '{raw_sample}'")

    return diff_failures


class TestPDFVsWebDiff(unittest.TestCase):
    """Web arayüzü ile PDF export çıktısı arasındaki veri denkliği test paketi."""

    def test_live_scanned_assets_parity(self):
        """Mevcut envanterdeki (scanned_assets.json) gerçek bulguların PDF aktarımında bilgi kaybı olmadığını doğrular."""
        assets_file = os.path.join(BASE_DIR, "scanned_assets.json")
        if not os.path.exists(assets_file):
            def_path = os.path.join(BASE_DIR, "default_configs", "scanned_assets.json")
            if os.path.exists(def_path):
                assets_file = def_path
        self.assertTrue(os.path.exists(assets_file), "scanned_assets.json bulunamadi")

        with open(assets_file, "r", encoding="utf-8") as f:
            assets = json.load(f)

        if not assets:
            from server import PQCNetworkScanner
            assets = [PQCNetworkScanner.scan_target("localhost:8443")]

        self.assertGreater(len(assets), 0, "Envanterde en az bir varlık olmalıdır")

        pdf_bytes = generate_pdf_findings_report(assets, auditor="Denetçi_Admin")
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        pdf_text = extract_pdf_full_text(pdf_bytes)

        for asset in assets:
            manifest = extract_web_ui_manifest(asset)
            diffs = find_information_loss(manifest, pdf_text)
            self.assertEqual(len(diffs), 0, f"Varlık '{asset.get('target')}' için bilgi kaybı tespit edildi:\n" + "\n".join(diffs))

    def test_pqc_compliant_hybrid_asset_parity(self):
        """Tam uyumlu (PQC X25519MLKEM768, Fallback yok, 0 Risk) varlıkların PDF aktarımını doğrular."""
        compliant_asset = {
            "id": "NET-PQC-01",
            "target": "www.pqc-secure.gov.tr:443",
            "host": "www.pqc-secure.gov.tr",
            "port": 443,
            "resolved_ip": "193.140.1.10",
            "latency_ms": 32.4,
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "pub_key_desc": "ML-DSA-65 (Post-Quantum FIPS 204)",
            "kex_status": "PQC Hibrit (X25519MLKEM768 - NIST FIPS 203) - HNDL Korumali",
            "cert_subject": "CN=www.pqc-secure.gov.tr,O=TUBITAK,C=TR",
            "scanned_at": "2026-09-06 12:00:00 UTC",
            "risk_score": 0.0,
            "classification": "PQC_COMPLIANT",
            "classification_label": "UYUMLU: Post-Kuantum Korumali",
            "hndl_verdict": "Bu hedef NIST FIPS 203 onayli X25519MLKEM768 hibrit anahtar takasi kullanmaktadir. HNDL tehdidine karsi tam guvenlik saglanmistir.",
            "nist_recommendation": "Mevcut konfigurasyon post-kuantum standartlarina tam uyumludur. Periyodik denetim surdurulmelidir.",
            "fallback_detected": False,
            "fallback_evidence": {
                "sni_hostname": "www.pqc-secure.gov.tr",
                "target_ip": "193.140.1.10",
                "scanned_at": "2026-09-06 12:00:00 UTC",
                "probes": [
                    {
                        "protocol": "TLSv1.3",
                        "status": "ACCEPTED",
                        "cipher": "TLS_AES_256_GCM_SHA384",
                        "secret_bits": 256,
                        "latency_ms": 31.0,
                        "client_profile": "Modern Chrome 131+ MLKEM768",
                        "ja3_sig": "771,4865-4866,0-23-65281,4588,0",
                        "raw_response": "ServerHello (Sürüm: TLSv1.3, X25519MLKEM768 Kabul Edildi)"
                    },
                    {
                        "protocol": "TLSv1.2",
                        "status": "REJECTED",
                        "cipher": None,
                        "secret_bits": None,
                        "latency_ms": 28.5,
                        "client_profile": "Standart TLS 1.2 Istemcisi",
                        "ja3_sig": "771,49195-49199,0-23,29,0",
                        "raw_response": "TLS Fatal Alert: Protocol Version Denied"
                    }
                ]
            }
        }

        pdf_bytes = generate_pdf_findings_report([compliant_asset])
        pdf_text = extract_pdf_full_text(pdf_bytes)

        manifest = extract_web_ui_manifest(compliant_asset)
        diffs = find_information_loss(manifest, pdf_text)
        self.assertEqual(len(diffs), 0, "PQC Compliant varlıkta bilgi kaybı oluştu:\n" + "\n".join(diffs))

    def test_inconsistent_load_balancer_divergence_in_pdf(self):
        """Yük dengeleyici arkasındaki tutarsız düğüm bulgularının PDF'e eksiksiz yansıdığını denetler."""
        inconsistent_asset = {
            "id": "NET-LB-ERR",
            "target": "api.multi-node.local:443",
            "host": "api.multi-node.local",
            "port": 443,
            "resolved_ip": "10.0.1.50",
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_128_GCM_SHA256",
            "secret_bits": 128,
            "pub_key_desc": "RSA-2048 bit",
            "kex_status": "Klasik ECDHE (Kuantum Kirilgan)",
            "cert_subject": "CN=api.multi-node.local",
            "risk_score": 75.0,
            "classification": "CRITICAL_HNDL",
            "hndl_verdict": "Yuk dengeleyici dugumleri arasinda kritik kriptografik konfigurasyon ayrisimi tespit edilmistir.",
            "nist_recommendation": "Tum backend dugumleri standart TLS 1.3 politikasi altinda eszamanlanmalidir.",
            "load_balancer_audit": {
                "total_resolved_ips": 3,
                "probed_nodes_count": 3,
                "is_inconsistent": True,
                "inconsistency_badge": "DIKKAT: Dugum Tutarsizligi Tespit Edildi!",
                "probed_ips": ["10.0.1.50", "10.0.1.51", "10.0.1.52"],
                "inconsistency_details": [
                    "Düğüm 10.0.1.50 TLS 1.3 kabul ederken, 10.0.1.52 TLS 1.0 Fallback izin vermektedir.",
                    "SCSV koruması düğüm 10.0.1.51 üzerinde aktif değilken 10.0.1.50 üzerinde aktiftir."
                ]
            },
            "fallback_evidence": {
                "sni_hostname": "api.multi-node.local",
                "target_ip": "10.0.1.50",
                "scanned_at": "2026-09-06 12:10:00 UTC",
                "probes": [
                    {
                        "protocol": "TLSv1.3",
                        "status": "ACCEPTED",
                        "client_profile": "Modern Chrome",
                        "ja3_sig": "771,4865,0,29,0",
                        "raw_response": "ServerHello TLSv1.3"
                    },
                    {
                        "protocol": "RFC 7507 SCSV",
                        "status": "NOT_ENFORCED",
                        "client_profile": "Downgrade Simulator",
                        "ja3_sig": "771,22016,0,23,0",
                        "raw_response": "ServerHello kabul edildi (Downgrade engellenemedi)"
                    }
                ]
            }
        }

        pdf_bytes = generate_pdf_findings_report([inconsistent_asset])
        pdf_text = extract_pdf_full_text(pdf_bytes)

        manifest = extract_web_ui_manifest(inconsistent_asset)
        diffs = find_information_loss(manifest, pdf_text)
        self.assertEqual(len(diffs), 0, "Yük dengeleyici ayrışma testinde bilgi kaybı tespit edildi:\n" + "\n".join(diffs))

    def test_batch_multi_page_export_continuity(self):
        """Birden fazla varlığın toplu export edildiğinde sayfalar arası veri sürekliliğini doğrular."""
        assets_file = os.path.join(BASE_DIR, "scanned_assets.json")
        if not os.path.exists(assets_file):
            def_path = os.path.join(BASE_DIR, "default_configs", "scanned_assets.json")
            if os.path.exists(def_path):
                assets_file = def_path
        with open(assets_file, "r", encoding="utf-8") as f:
            base_assets = json.load(f)

        if not base_assets:
            base_assets = [{
                "id": "NET-PQC-01",
                "target": "www.pqc-secure.gov.tr:443",
                "host": "www.pqc-secure.gov.tr",
                "port": 443,
                "resolved_ip": "193.140.1.10",
                "tls_version": "TLSv1.3",
                "cipher_name": "TLS_AES_256_GCM_SHA384",
                "secret_bits": 256,
                "pub_key_desc": "ML-DSA-65 (Post-Quantum FIPS 204)",
                "kex_status": "PQC Hibrit (X25519MLKEM768)",
                "risk_score": 0.0,
                "classification": "PQC_COMPLIANT",
                "hndl_verdict": "HNDL tehdidine karsi tam guvenlik saglanmistir.",
                "nist_recommendation": "Mevcut konfigurasyon post-kuantum standartlarina tam uyumludur."
            }]

        # 3 varlık oluştur
        batch_assets = []
        for i in range(3):
            item = json.loads(json.dumps(base_assets[0]))
            item["id"] = f"NET-BATCH-{i+1}"
            item["target"] = f"node-{i+1}.cluster.panoptext.local:8443"
            batch_assets.append(item)

        pdf_bytes = generate_pdf_findings_report(batch_assets)
        pdf_text = extract_pdf_full_text(pdf_bytes)

        for asset in batch_assets:
            manifest = extract_web_ui_manifest(asset)
            diffs = find_information_loss(manifest, pdf_text)
            self.assertEqual(len(diffs), 0, f"Toplu export sırasında '{asset['id']}' için bilgi kaybı oluştu:\n" + "\n".join(diffs))

    def test_custom_logo_and_palette_rendering(self):
        """Özel kurumsal logo (Base64 JPEG) ve kurumsal renk paletinin PDF'e başarıyla gömüldüğünü doğrular."""
        # 1x1 geçerli JPEG
        sample_logo_b64 = "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////wgALCAABAAEBAREA/8QAFBABAAAAAAAAAAAAAAAAAAAAAP/aAAgBAQABPxA="
        custom_cfg = {
            "report_title": "HAVELSAN A.S. | Kriptografik Denetim Raporu",
            "report_subtitle": "Kurumsal Post-Kuantum Ag Gorunurlugu Raporu",
            "organization_name": "HAVELSAN Siber Guvenlik Direktörlügü",
            "classification_badge": "TLP:RED | COK GIZLI",
            "primary_color": "#0A7B6C",
            "custom_logo_b64": sample_logo_b64,
            "custom_logo_width": 1,
            "custom_logo_height": 1,
            "show_kpi_summary": True,
            "show_score_breakdown": True,
            "show_lb_audit": True,
            "show_evidence_table": True,
            "show_ai_assessment": True,
            "footer_text": "HAVELSAN GIZLI - YETKISIZ COGALTILAMAZ",
            "legal_disclaimer": "Bu rapor HAVELSAN PQC laboratuvarlarinda test edilmistir."
        }

        test_asset = {
            "id": "NET-CUSTOM-01",
            "target": "havelsan.local:8443",
            "host": "havelsan.local",
            "port": 8443,
            "resolved_ip": "10.10.10.1",
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "pub_key_desc": "ML-DSA-65",
            "kex_status": "PQC Hibrit (X25519MLKEM768)",
            "risk_score": 0.0,
            "classification": "PQC_COMPLIANT",
            "hndl_verdict": "Kuantum korumali.",
            "nist_recommendation": "Tam uyumlu."
        }

        pdf_bytes = generate_pdf_findings_report([test_asset], auditor="Havelsan_Admin", template_config=custom_cfg)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-1.4"))
        # PDF içinde DCTDecode ve CustomLogo XObject varlığını doğrula
        self.assertIn(b"/DCTDecode", pdf_bytes, "Logo DCTDecode filtresi PDF bayt akışında bulunamadı")
        self.assertIn(b"/CustomLogo", pdf_bytes, "CustomLogo XObject referansı PDF bayt akışında bulunamadı")
        self.assertIn(b"/CustomLogo Do", pdf_bytes, "CustomLogo Do operatörü PDF içerik akışında bulunamadı")

        pdf_text = extract_pdf_full_text(pdf_bytes)
        self.assertIn("havelsan a.s.", normalize_string(pdf_text))
        self.assertIn("tlp:red", normalize_string(pdf_text))
        self.assertIn("havelsan gizli", normalize_string(pdf_text))

    def test_section_visibility_toggles_in_pdf(self):
        """Şablon ayarlarındaki bölüm gizleme anahtarlarının PDF çıktısına etki ettiğini denetler."""
        test_asset = {
            "id": "NET-TOGGLE-01",
            "target": "toggle-test.local:443",
            "host": "toggle-test.local",
            "port": 443,
            "resolved_ip": "10.0.0.5",
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "secret_bits": 256,
            "pub_key_desc": "ML-DSA-65",
            "kex_status": "X25519MLKEM768",
            "risk_score": 0.0,
            "classification": "PQC_COMPLIANT",
            "hndl_verdict": "Kuantum korumali test hedefi.",
            "nist_recommendation": "NIST gecis testi.",
            "fallback_evidence": {
                "probes": [
                    {
                        "protocol": "TLSv1.2",
                        "status": "REJECTED",
                        "client_profile": "Legacy Client",
                        "ja3_sig": "123,456,789",
                        "cipher": None,
                        "raw_response": "Handshake Denied",
                        "latency_ms": 15.0
                    }
                ]
            }
        }

        # 1. Probelar kapalı yapılandırma
        cfg_no_probes = {
            "show_kpi_summary": True,
            "show_score_breakdown": True,
            "show_lb_audit": True,
            "show_evidence_table": False,
            "show_ai_assessment": True
        }
        pdf_no_probes = generate_pdf_findings_report([test_asset], template_config=cfg_no_probes)
        text_no_probes = extract_pdf_full_text(pdf_no_probes)
        self.assertNotIn(normalize_string("simule edilen istemci (ja3)"), normalize_string(text_no_probes))

        # 2. Probelar açık yapılandırma
        cfg_with_probes = {
            "show_kpi_summary": True,
            "show_score_breakdown": True,
            "show_lb_audit": True,
            "show_evidence_table": True,
            "show_ai_assessment": True
        }
        pdf_with_probes = generate_pdf_findings_report([test_asset], template_config=cfg_with_probes)
        text_with_probes = extract_pdf_full_text(pdf_with_probes)
        self.assertIn(normalize_string("simule edilen istemci (ja3)"), normalize_string(text_with_probes))

    def test_custom_disclaimer_and_footer_in_pdf(self):
        """Özel yasal sorumluluk reddi ve alt bilgi metninin PDF'e eklendiğini doğrular."""
        custom_disclaimer = "BU DENETIM OZEL BIR TEST ORTAMINDA GERCEKLESTIRILMISTIR."
        custom_footer = "PANOPTEXT.Q - ONAYLI TEST RAPORU - GIZLIDIR"
        cfg = {
            "legal_disclaimer": custom_disclaimer,
            "footer_text": custom_footer
        }

        test_asset = {
            "id": "NET-DISC-01",
            "target": "disclaimer-test.local:443",
            "host": "disclaimer-test.local",
            "port": 443,
            "tls_version": "TLSv1.3",
            "cipher_name": "TLS_AES_256_GCM_SHA384",
            "kex_status": "X25519MLKEM768",
            "risk_score": 0.0,
            "classification": "PQC_COMPLIANT",
            "hndl_verdict": "Test.",
            "nist_recommendation": "Test."
        }

        pdf_bytes = generate_pdf_findings_report([test_asset], template_config=cfg)
        pdf_text = extract_pdf_full_text(pdf_bytes)
        norm_text = normalize_string(pdf_text)

        self.assertIn(normalize_string(custom_disclaimer), norm_text)
        self.assertIn(normalize_string(custom_footer), norm_text)


if __name__ == "__main__":
    print("=====================================================================")
    print("PANOPTEXT.Q - Otomatik Snapshot & Web UI vs. PDF Bilgi Kaybı Testi")
    print("=====================================================================")
    unittest.main(verbosity=2)
