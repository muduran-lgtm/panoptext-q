#!/usr/bin/env python3
"""
PANOPTEXT.Q - HNDL Signal Correlation Layer: Certificate Transparency (CT) Monitor
Faz 1: CT Log İzleme, Akıllı CDN Filtreleme, CA Profilleme & CBOM Korelasyon Motoru

Özellikler:
1. Bağımsız Arka Plan İş Parçacığı (Daemon Thread): Ana HTTP/HTTPS sunucusunu asla bloklamaz.
2. Certstream WebSocket İstemcisi (Saf Python RFC 6455): Harici kütüphane bağımlılığı yoktur.
3. crt.sh Yedekleme Motoru: Arka planda timeout ve exponential backoff ile sorgular.
4. CDN / Bulut Whitelist Koruması: Cloudflare, AWS, Akamai, Google, Fastly yanlış alarmlarını eler.
5. Yetkili CA Whitelist & Anomali Tespiti: Beklenmeyen CA'dan çıkan sertifikaları anında yakalar.
6. CBOM Entegrasyonu: Şüpheli sertifikayı CBOM varlığıyla (host/IP/servis) ilişkilendirir.
7. Canlı Sağlık ve Kalp Atışı (Heartbeat): Sessiz arızaları engellemek için durum göstergesi sunar.
"""

import os
import sys
import time
import json
import socket
import ssl
import base64
import fnmatch
import threading
import urllib.request
import urllib.error
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CT_CONFIG_FILE = os.path.join(BASE_DIR, "ct_config.json")
CT_EVENTS_FILE = os.path.join(BASE_DIR, "ct_events.json")

DEFAULT_CT_CONFIG = {
    "enabled": True,
    "monitored_domains": [
        "panoptext.local",
        "*.panoptext.local",
        "localhost"
    ],
    "authorized_cas": [
        "DigiCert",
        "Let's Encrypt",
        "Google Trust Services",
        "Sectigo",
        "Panoptext.Q Post-Quantum Platform",
        "Local CA"
    ],
    "cdn_exemption_enabled": True,
    "trusted_cdns": [
        "Cloudflare",
        "Amazon",
        "Akamai",
        "Google Trust Services",
        "Fastly"
    ],
    "risk_score_penalty": 25,
    "syslog_forwarding": True,
    "certstream_url": "certstream.calidog.io",
    "certstream_port": 443,
    "certstream_path": "/full-stream",
    "crtsh_fallback_enabled": True,
    "crtsh_interval_seconds": 300,
    "max_stored_events": 500
}

# ---------------------------------------------------------------------------
# Global Telemetri ve Durum Havuzu
# ---------------------------------------------------------------------------
_CT_STATE_LOCK = threading.Lock()
_CT_CONFIG = dict(DEFAULT_CT_CONFIG)
_CT_EVENTS = []
_CT_HEALTH = {
    "status": "OFFLINE",
    "status_label": "Başlatılmadı",
    "last_heartbeat": None,
    "connected_since": None,
    "uptime_seconds": 0,
    "processed_certs_count": 0,
    "domain_matches_count": 0,
    "alerts_count": 0,
    "last_matched_domain": None,
    "last_error": None
}

_WORKER_THREAD = None
_CRTSH_THREAD = None
_STOP_EVENT = threading.Event()
_CBOM_ASSETS_PROVIDER = None
_CT_EVENT_CALLBACK = None

# ---------------------------------------------------------------------------
# Yapılandırma ve Olay Kalıcılığı (Persistence)
# ---------------------------------------------------------------------------
def load_ct_config() -> dict:
    global _CT_CONFIG
    if os.path.exists(CT_CONFIG_FILE):
        try:
            with open(CT_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                merged = dict(DEFAULT_CT_CONFIG)
                merged.update(data)
                _CT_CONFIG = merged
                return _CT_CONFIG
        except Exception as e:
            sys.stderr.write(f"CT yapılandırma yükleme hatası: {e}\n")
    _CT_CONFIG = dict(DEFAULT_CT_CONFIG)
    save_ct_config(_CT_CONFIG)
    return _CT_CONFIG

def save_ct_config(cfg: dict) -> bool:
    global _CT_CONFIG
    try:
        _CT_CONFIG = dict(cfg)
        with open(CT_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(_CT_CONFIG, f, indent=2, ensure_ascii=False)
        return True
    except Exception as e:
        sys.stderr.write(f"CT yapılandırma kaydetme hatası: {e}\n")
        return False

def update_ct_config(cfg: dict) -> dict:
    global _CT_CONFIG
    merged = dict(_CT_CONFIG)
    merged.update(cfg)
    save_ct_config(merged)
    return merged

def load_ct_events() -> list:
    global _CT_EVENTS
    if os.path.exists(CT_EVENTS_FILE):
        try:
            with open(CT_EVENTS_FILE, "r", encoding="utf-8") as f:
                _CT_EVENTS = json.load(f)
                return _CT_EVENTS
        except Exception:
            _CT_EVENTS = []
    _CT_EVENTS = []
    return _CT_EVENTS

def save_ct_events():
    global _CT_EVENTS
    try:
        max_ev = _CT_CONFIG.get("max_stored_events", 500)
        with _CT_STATE_LOCK:
            if len(_CT_EVENTS) > max_ev:
                _CT_EVENTS = _CT_EVENTS[:max_ev]
            to_save = list(_CT_EVENTS)
        with open(CT_EVENTS_FILE, "w", encoding="utf-8") as f:
            json.dump(to_save, f, indent=2, ensure_ascii=False)
    except Exception as e:
        sys.stderr.write(f"CT olayları kaydetme hatası: {e}\n")

# ---------------------------------------------------------------------------
# Eşleme ve Filtreleme Motoru (Domain / CDN / Whitelist)
# ---------------------------------------------------------------------------
def match_domain(cert_domains: list, monitored_patterns: list) -> str:
    """Verilen sertifika domain'lerinden herhangi biri izlenen kalıplarla eşleşiyor mu?"""
    for cd in cert_domains:
        cd_clean = str(cd).strip().lower()
        if not cd_clean:
            continue
        for pat in monitored_patterns:
            pat_clean = str(pat).strip().lower()
            if not pat_clean:
                continue
            if pat_clean.startswith("*."):
                suffix = pat_clean[2:]
                if cd_clean == suffix or cd_clean.endswith("." + suffix):
                    return cd_clean
            elif fnmatch.fnmatch(cd_clean, pat_clean) or cd_clean == pat_clean:
                return cd_clean
    return None

def is_cdn_exempted(issuer_str: str, trusted_cdns: list) -> bool:
    """Sertifika yetkilisi bilinen güvenilir bir CDN / Bulut sağlayıcısına mı ait?"""
    iss_low = (issuer_str or "").lower()
    for cdn in trusted_cdns:
        if cdn.lower() in iss_low:
            return True
    return False

def is_ca_authorized(issuer_str: str, authorized_cas: list) -> bool:
    """Sertifika yetkilisi kurumun onaylı CA listesinde var mı?"""
    iss_low = (issuer_str or "").lower()
    for ca in authorized_cas:
        if ca.lower() in iss_low:
            return True
    return False

def set_cbom_assets_provider(provider_callable):
    """CBOM varlıklarını dinamik sorgulamak için callback tanımlar."""
    global _CBOM_ASSETS_PROVIDER
    _CBOM_ASSETS_PROVIDER = provider_callable

def set_event_callback(callback_callable):
    """HNDL / CT olaylarını Syslog veya diğer ileticilere aktarmak için callback tanımlar."""
    global _CT_EVENT_CALLBACK
    _CT_EVENT_CALLBACK = callback_callable

def correlate_with_cbom(matched_domain: str) -> dict:
    """Eşleşen domain'i CBOM'daki taranmış varlıklarla (scanned_assets) bağlar."""
    if not _CBOM_ASSETS_PROVIDER:
        return {}
    try:
        assets = _CBOM_ASSETS_PROVIDER() or []
        m_low = matched_domain.lower()
        for a in assets:
            target = str(a.get("target", "")).lower()
            host = str(a.get("host", "")).lower()
            cert_sub = str(a.get("cert_subject", "")).lower()
            if m_low in target or m_low in host or m_low in cert_sub:
                return {
                    "asset_id": a.get("id"),
                    "target": a.get("target"),
                    "host": a.get("host"),
                    "port": a.get("port"),
                    "service_name": a.get("service_name") or a.get("service"),
                    "classification": a.get("classification"),
                    "risk_score": a.get("risk_score")
                }
    except Exception:
        pass
    return {}

# ---------------------------------------------------------------------------
# Olay İşleme ve Alarm Üretimi
# ---------------------------------------------------------------------------
def process_ct_certificate(cert_data: dict, source: str = "CERTSTREAM") -> dict:
    """Gelen sertifikayı izlenen domain'lere, CDN filtresine ve CA whitelist'ine göre denetler."""
    global _CT_HEALTH, _CT_EVENTS

    leaf = cert_data.get("leaf_cert", {}) or cert_data
    domains = leaf.get("all_domains", [])
    if not domains:
        domains = [leaf.get("subject", {}).get("CN", "")] if isinstance(leaf.get("subject"), dict) else []

    with _CT_STATE_LOCK:
        monitored = list(_CT_CONFIG.get("monitored_domains", []))
        auth_cas = list(_CT_CONFIG.get("authorized_cas", []))
        cdn_exempt = bool(_CT_CONFIG.get("cdn_exemption_enabled", True))
        trusted_cdns = list(_CT_CONFIG.get("trusted_cdns", []))

    matched = match_domain(domains, monitored)
    if not matched:
        return None

    # Eşleşme bulundu!
    issuer_info = leaf.get("issuer", {})
    if isinstance(issuer_info, dict):
        issuer_str = issuer_info.get("O") or issuer_info.get("CN") or str(issuer_info)
    else:
        issuer_str = str(issuer_info or "Bilinmeyen CA")

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    event_id = f"CT-EVT-{int(time.time()*1000)%1000000}"

    cdn_ok = False
    if cdn_exempt and is_cdn_exempted(issuer_str, trusted_cdns):
        cdn_ok = True

    ca_ok = is_ca_authorized(issuer_str, auth_cas)
    is_anomaly = not ca_ok and not cdn_ok

    cbom_corr = correlate_with_cbom(matched)

    event_record = {
        "id": event_id,
        "timestamp": now_utc,
        "source": source,
        "domain": matched,
        "all_domains": domains[:10],
        "issuer_ca": issuer_str,
        "not_after": str(leaf.get("not_after") or leaf.get("validity", {}).get("not_after") or "-"),
        "is_anomaly": is_anomaly,
        "anomaly_reason": "Beklenmeyen CA (Whitelist Dışı) - Olası MitM / HNDL Hazırlığı" if is_anomaly else "Onaylı CA veya CDN İstisnası",
        "severity": "CRITICAL" if is_anomaly else "INFO",
        "cdn_exempted": cdn_ok,
        "ca_authorized": ca_ok,
        "correlated_asset": cbom_corr,
        "acknowledged": False
    }

    with _CT_STATE_LOCK:
        _CT_HEALTH["domain_matches_count"] += 1
        _CT_HEALTH["last_matched_domain"] = matched
        if is_anomaly:
            _CT_HEALTH["alerts_count"] += 1
        _CT_EVENTS.insert(0, event_record)
        max_ev = _CT_CONFIG.get("max_stored_events", 500)
        if len(_CT_EVENTS) > max_ev:
            _CT_EVENTS = _CT_EVENTS[:max_ev]

    save_ct_events()

    # Syslog / SIEM Olay İletimi (Yapılandırmada etkinse ve dinleyici tanımlıysa)
    with _CT_STATE_LOCK:
        fwd_enabled = bool(_CT_CONFIG.get("syslog_forwarding", True))
    if fwd_enabled and _CT_EVENT_CALLBACK:
        try:
            _CT_EVENT_CALLBACK(event_record)
        except Exception as cb_err:
            sys.stderr.write(f"CT Syslog iletim hatası: {cb_err}\n")

    return event_record

# ---------------------------------------------------------------------------
# Saf Python RFC 6455 WebSocket İstemcisi
# ---------------------------------------------------------------------------
def _recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)

def _read_ws_frame(sock, leftover_buf):
    def read_bytes(n):
        while len(leftover_buf) < n:
            chunk = sock.recv(max(4096, n - len(leftover_buf)))
            if not chunk:
                return None
            leftover_buf.extend(chunk)
        ret = bytes(leftover_buf[:n])
        del leftover_buf[:n]
        return ret

    hdr = read_bytes(2)
    if not hdr:
        return None, None
    b1, b2 = hdr[0], hdr[1]
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    plen = b2 & 0x7F

    if plen == 126:
        ext = read_bytes(2)
        if not ext:
            return None, None
        plen = int.from_bytes(ext, "big")
    elif plen == 127:
        ext = read_bytes(8)
        if not ext:
            return None, None
        plen = int.from_bytes(ext, "big")

    mask_key = read_bytes(4) if masked else None
    if masked and not mask_key:
        return None, None

    payload = read_bytes(plen)
    if payload is None:
        return None, None

    if masked:
        unmasked = bytearray(payload)
        for i in range(len(unmasked)):
            unmasked[i] ^= mask_key[i % 4]
        payload = bytes(unmasked)

    return opcode, payload

def _send_ws_frame(sock, opcode, payload: bytes):
    b1 = 0x80 | (opcode & 0x0F)
    plen = len(payload)
    hdr = bytearray([b1])
    mask_key = os.urandom(4)
    if plen < 126:
        hdr.append(0x80 | plen)
    elif plen < 65536:
        hdr.append(0x80 | 126)
        hdr.extend(plen.to_bytes(2, "big"))
    else:
        hdr.append(0x80 | 127)
        hdr.extend(plen.to_bytes(8, "big"))
    hdr.extend(mask_key)
    masked_payload = bytearray(payload)
    for i in range(len(masked_payload)):
        masked_payload[i] ^= mask_key[i % 4]
    hdr.extend(masked_payload)
    sock.sendall(hdr)

# ---------------------------------------------------------------------------
# Certstream Arka Plan Worker Döngüsü
# ---------------------------------------------------------------------------
def _certstream_worker():
    global _CT_HEALTH
    backoff = 2.0
    connect_time = None

    while not _STOP_EVENT.is_set():
        if not _CT_CONFIG.get("enabled", True):
            with _CT_STATE_LOCK:
                _CT_HEALTH["status"] = "STANDBY"
                _CT_HEALTH["status_label"] = "Devre Dışı (Kullanıcı Tarafından Kapatıldı)"
            time.sleep(3.0)
            continue

        host = _CT_CONFIG.get("certstream_url", "certstream.calidog.io")
        port = int(_CT_CONFIG.get("certstream_port", 443))
        path = _CT_CONFIG.get("certstream_path", "/full-stream")

        with _CT_STATE_LOCK:
            _CT_HEALTH["status"] = "CONNECTING"
            _CT_HEALTH["status_label"] = f"Bağlanıyor ({host}:{port})..."
            _CT_HEALTH["last_error"] = None

        s = None
        try:
            ctx = ssl.create_default_context()
            raw_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            raw_s.settimeout(15.0)
            s = ctx.wrap_socket(raw_s, server_hostname=host)
            s.connect((host, port))

            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Upgrade: websocket\r\n"
                f"Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                f"Sec-WebSocket-Version: 13\r\n"
                f"User-Agent: PanoptextQ-CT-Monitor/2.1\r\n\r\n"
            )
            s.sendall(req.encode("utf-8"))

            handshake_buf = bytearray()
            while b"\r\n\r\n" not in handshake_buf and not _STOP_EVENT.is_set():
                chunk = s.recv(2048)
                if not chunk:
                    break
                handshake_buf.extend(chunk)

            if b"101 Switching Protocols" not in handshake_buf:
                raise ConnectionError(f"Geçersiz HTTP yanıtı: {handshake_buf[:64]}")

            header_end = handshake_buf.find(b"\r\n\r\n") + 4
            leftover = bytearray(handshake_buf[header_end:])

            backoff = 2.0
            connect_time = time.time()
            now_utc_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

            with _CT_STATE_LOCK:
                _CT_HEALTH["status"] = "ONLINE"
                _CT_HEALTH["status_label"] = f"Canlı (Certstream Bağlı - {host})"
                _CT_HEALTH["connected_since"] = now_utc_str
                _CT_HEALTH["last_heartbeat"] = now_utc_str

            s.settimeout(25.0)
            last_ping = time.time()

            while not _STOP_EVENT.is_set():
                if not _CT_CONFIG.get("enabled", True):
                    break

                if time.time() - last_ping > 20.0:
                    try:
                        _send_ws_frame(s, 0x09, b"heartbeat")
                        last_ping = time.time()
                    except Exception:
                        break

                opcode, payload = _read_ws_frame(s, leftover)
                if opcode is None:
                    break

                now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                with _CT_STATE_LOCK:
                    _CT_HEALTH["last_heartbeat"] = now_ts
                    if connect_time:
                        _CT_HEALTH["uptime_seconds"] = int(time.time() - connect_time)

                if opcode == 0x08:
                    break
                elif opcode == 0x09:
                    _send_ws_frame(s, 0x0A, payload)
                elif opcode == 0x01:
                    with _CT_STATE_LOCK:
                        _CT_HEALTH["processed_certs_count"] += 1

                    try:
                        if b'"leaf_cert"' in payload or b'"all_domains"' in payload:
                            msg = json.loads(payload.decode("utf-8", "ignore"))
                            if msg.get("message_type") == "certificate_update":
                                data = msg.get("data", {})
                                process_ct_certificate(data, source="CERTSTREAM")
                    except Exception:
                        pass

        except Exception as e:
            err_str = str(e)
            now_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            with _CT_STATE_LOCK:
                _CT_HEALTH["status"] = "OFFLINE"
                _CT_HEALTH["status_label"] = f"Bağlantı Kesildi ({err_str[:40]})"
                _CT_HEALTH["last_error"] = f"{now_ts}: {err_str}"
        finally:
            if s:
                try:
                    s.close()
                except Exception:
                    pass

        sleep_dur = min(backoff, 30.0)
        backoff = min(backoff * 1.5, 30.0)
        time.sleep(sleep_dur)

# ---------------------------------------------------------------------------
# crt.sh Arka Plan Yedekleme / Polling Worker
# ---------------------------------------------------------------------------
def _crtsh_worker():
    while not _STOP_EVENT.is_set():
        if not _CT_CONFIG.get("enabled", True) or not _CT_CONFIG.get("crtsh_fallback_enabled", True):
            time.sleep(5.0)
            continue

        interval = int(_CT_CONFIG.get("crtsh_interval_seconds", 300))
        domains = list(_CT_CONFIG.get("monitored_domains", []))

        for dom in domains:
            if _STOP_EVENT.is_set():
                break
            clean_dom = dom.replace("*.", "").strip()
            if not clean_dom or clean_dom == "localhost" or clean_dom.endswith(".local"):
                continue

            try:
                url = f"https://crt.sh/?q={clean_dom}&output=json"
                req = urllib.request.Request(url, headers={"User-Agent": "PanoptextQ-CT-Poller/2.1"})
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    if resp.status == 200:
                        records = json.loads(resp.read().decode("utf-8", "ignore"))
                        for r in records[:5]:
                            common_name = r.get("common_name", "")
                            issuer = r.get("issuer_name", "")
                            not_after = r.get("not_after", "")
                            name_value = r.get("name_value", "")
                            all_doms = list(set([common_name] + name_value.split("\n")))
                            process_ct_certificate({
                                "leaf_cert": {
                                    "all_domains": all_doms,
                                    "issuer": {"O": issuer, "CN": issuer},
                                    "not_after": not_after
                                }
                            }, source="CRTSH_POLL")
            except Exception:
                pass
            time.sleep(10.0)

        for _ in range(max(1, interval // 2)):
            if _STOP_EVENT.is_set():
                break
            time.sleep(2.0)

# ---------------------------------------------------------------------------
# Public API Arayüzü (Ana Sunucu ve Endpointler İçin)
# ---------------------------------------------------------------------------
def start_ct_monitor():
    global _WORKER_THREAD, _CRTSH_THREAD
    load_ct_config()
    load_ct_events()
    _STOP_EVENT.clear()

    if _WORKER_THREAD is None or not _WORKER_THREAD.is_alive():
        _WORKER_THREAD = threading.Thread(target=_certstream_worker, name="PanoptextQ-Certstream", daemon=True)
        _WORKER_THREAD.start()

    if _CRTSH_THREAD is None or not _CRTSH_THREAD.is_alive():
        _CRTSH_THREAD = threading.Thread(target=_crtsh_worker, name="PanoptextQ-CRTSH", daemon=True)
        _CRTSH_THREAD.start()

    sys.stdout.write("Panoptext.Q HNDL CT Sinyal İzleme Motoru başlatıldı.\n")

def stop_ct_monitor():
    _STOP_EVENT.set()

def get_ct_config() -> dict:
    return dict(_CT_CONFIG)

def get_ct_status() -> dict:
    with _CT_STATE_LOCK:
        ret = dict(_CT_HEALTH)
        ret["config_enabled"] = _CT_CONFIG.get("enabled", True)
        ret["monitored_domains_count"] = len(_CT_CONFIG.get("monitored_domains", []))
        ret["authorized_cas_count"] = len(_CT_CONFIG.get("authorized_cas", []))
        return ret

def get_ct_events(limit: int = 100, only_anomalies: bool = False) -> list:
    with _CT_STATE_LOCK:
        if only_anomalies:
            res = [e for e in _CT_EVENTS if e.get("is_anomaly")]
        else:
            res = list(_CT_EVENTS)
        return res[:limit]

def clear_ct_events():
    global _CT_EVENTS
    with _CT_STATE_LOCK:
        _CT_EVENTS.clear()
        _CT_HEALTH["alerts_count"] = 0
        _CT_HEALTH["domain_matches_count"] = 0
    save_ct_events()

def inject_test_event(domain: str, issuer_ca: str, source: str = "TEST_INJECTION") -> dict:
    fake_cert = {
        "leaf_cert": {
            "all_domains": [domain],
            "issuer": {"O": issuer_ca, "CN": issuer_ca},
            "not_after": str(datetime.now(timezone.utc).year + 1)
        }
    }
    return process_ct_certificate(fake_cert, source=source)

if __name__ == "__main__":
    load_ct_config()
    load_ct_events()
    print("CT Monitor Test...")
    res = inject_test_event("panoptext.local", "Untrusted Rogue CA Ltd", is_malicious=True)
    print("Injected event:", json.dumps(res, indent=2, ensure_ascii=False))
    print("Status:", get_ct_status())
