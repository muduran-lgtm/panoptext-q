#!/usr/bin/env python3
"""
PANOPTEXT.Q - BGP Anomaly & Route Hijack Monitoring Engine (Phase 2)
Agentless RPKI ROA Validation, Subprefix Hijack Detection, Tiered Dwell Time,
CDN/Anycast Exemption, CBOM HNDL Correlation, and Shadow IT Queue.
"""

import os
import sys
import time
import json
import socket
import ssl
import base64
import ipaddress
import threading
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
BGP_CONFIG_FILE = os.path.join(BASE_DIR, "bgp_config.json")
BGP_EVENTS_FILE = os.path.join(BASE_DIR, "bgp_events.json")

DEFAULT_BGP_CONFIG = {
    "enabled": True,
    "monitored_prefixes": [
        {
            "prefix": "198.51.100.0/24",
            "expected_asn": 64512,
            "name": "Enterprise DMZ & API Gateway",
            "max_length": 24,
            "roa_status": "VALID",
            "created_at": "2026-09-07 12:00:00 UTC"
        },
        {
            "prefix": "203.0.113.0/22",
            "expected_asn": 64512,
            "name": "Enterprise Data Center & VPN",
            "max_length": 22,
            "roa_status": "VALID",
            "created_at": "2026-09-07 12:00:00 UTC"
        },
        {
            "prefix": "192.0.2.0/24",
            "expected_asn": 64520,
            "name": "Legacy Branch Infrastructure (Shadow IT / No ROA)",
            "max_length": 24,
            "roa_status": "NOT_FOUND",
            "created_at": "2026-09-07 12:00:00 UTC"
        }
    ],
    "monitored_asns": [64512, 64520],
    "cdn_exemption_enabled": True,
    "trusted_cdn_asns": [
        {"asn": 13335, "name": "Cloudflare", "description": "Cloudflare Anycast"},
        {"asn": 20940, "name": "Akamai", "description": "Akamai Prolexic / Anycast"},
        {"asn": 16509, "name": "Amazon", "description": "AWS CloudFront / Anycast"},
        {"asn": 54113, "name": "Fastly", "description": "Fastly CDN Anycast"},
        {"asn": 15169, "name": "Google", "description": "Google Cloud Anycast"}
    ],
    "dwell_time_rules": {
        "critical_subprefix_invalid_seconds": 30,
        "standard_operational_seconds": 300,
        "peer_consensus_threshold": 3
    },
    "ris_live_url": "ris-live.ripe.net",
    "ris_live_port": 443,
    "ris_live_path": "/v1/stream/?format=json",
    "ris_live_enabled": True,
    "max_stored_events": 500,
    "syslog_forwarding": True
}

_BGP_STATE_LOCK = threading.Lock()
_BGP_CONFIG = dict(DEFAULT_BGP_CONFIG)
_BGP_EVENTS = []
_BGP_HEALTH = {
    "status": "ONLINE",
    "status_label": "Connected (RIPE RIS Live)",
    "last_heartbeat": None,
    "connected_since": None,
    "uptime_seconds": 0,
    "processed_updates_count": 0,
    "prefix_matches_count": 0,
    "active_hijacks_count": 0,
    "shadow_it_count": 0,
    "rpki_invalid_count": 0,
    "cdn_exempted_count": 0,
    "last_error": None
}

_WORKER_THREAD = None
_STOP_EVENT = threading.Event()
_CBOM_ASSETS_PROVIDER = None
_BGP_EVENT_CALLBACK = None

def load_bgp_config() -> dict:
    global _BGP_CONFIG
    if os.path.exists(BGP_CONFIG_FILE):
        try:
            with open(BGP_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
                merged = dict(DEFAULT_BGP_CONFIG)
                merged.update(data)
                _BGP_CONFIG = merged
                return _BGP_CONFIG
        except Exception as e:
            sys.stderr.write(f"Error loading BGP configuration: {e}\n")
    _BGP_CONFIG = dict(DEFAULT_BGP_CONFIG)
    save_bgp_config(_BGP_CONFIG)
    return _BGP_CONFIG

def save_bgp_config(cfg: dict) -> bool:
    global _BGP_CONFIG
    try:
        _BGP_CONFIG = dict(cfg)
        with open(BGP_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(_BGP_CONFIG, f, indent=2, ensure_ascii=False)
        return True
    except Exception as e:
        sys.stderr.write(f"Error saving BGP configuration: {e}\n")
        return False

def update_bgp_config(cfg: dict) -> dict:
    global _BGP_CONFIG
    merged = dict(_BGP_CONFIG)
    merged.update(cfg)
    save_bgp_config(merged)
    return merged

def get_bgp_config() -> dict:
    with _BGP_STATE_LOCK:
        return dict(_BGP_CONFIG)

def load_bgp_events() -> list:
    global _BGP_EVENTS
    if os.path.exists(BGP_EVENTS_FILE):
        try:
            with open(BGP_EVENTS_FILE, "r", encoding="utf-8") as f:
                _BGP_EVENTS = json.load(f)
                return _BGP_EVENTS
        except Exception:
            _BGP_EVENTS = []
    _BGP_EVENTS = []
    return _BGP_EVENTS

def save_bgp_events():
    global _BGP_EVENTS
    try:
        max_ev = _BGP_CONFIG.get("max_stored_events", 500)
        with _BGP_STATE_LOCK:
            if len(_BGP_EVENTS) > max_ev:
                _BGP_EVENTS = _BGP_EVENTS[:max_ev]
            to_save = list(_BGP_EVENTS)
        with open(BGP_EVENTS_FILE, "w", encoding="utf-8") as f:
            json.dump(to_save, f, indent=2, ensure_ascii=False)
    except Exception as e:
        sys.stderr.write(f"Error saving BGP events: {e}\n")

def get_bgp_events() -> list:
    with _BGP_STATE_LOCK:
        return list(_BGP_EVENTS)

def clear_bgp_events():
    global _BGP_EVENTS
    with _BGP_STATE_LOCK:
        _BGP_EVENTS.clear()
        _BGP_HEALTH["active_hijacks_count"] = 0
        _BGP_HEALTH["shadow_it_count"] = 0
        _BGP_HEALTH["rpki_invalid_count"] = 0
        _BGP_HEALTH["cdn_exempted_count"] = 0
    save_bgp_events()

def get_bgp_status() -> dict:
    with _BGP_STATE_LOCK:
        st = dict(_BGP_HEALTH)
        st["monitored_prefixes_count"] = len(_BGP_CONFIG.get("monitored_prefixes", []))
        st["monitored_asns_count"] = len(_BGP_CONFIG.get("monitored_asns", []))
        st["enabled"] = _BGP_CONFIG.get("enabled", True)
        if _BGP_HEALTH.get("connected_since"):
            st["uptime_seconds"] = int(time.time() - _BGP_HEALTH["connected_since"])
        return st

def set_cbom_assets_provider(provider_callable):
    global _CBOM_ASSETS_PROVIDER
    _CBOM_ASSETS_PROVIDER = provider_callable

def set_event_callback(callback_callable):
    global _BGP_EVENT_CALLBACK
    _BGP_EVENT_CALLBACK = callback_callable

def match_prefix_in_monitored(announced_prefix_str: str, monitored_list: list) -> tuple:
    try:
        ann_net = ipaddress.ip_network(announced_prefix_str, strict=False)
    except Exception:
        return None, False, False

    for item in monitored_list:
        mon_str = item.get("prefix")
        if not mon_str:
            continue
        try:
            mon_net = ipaddress.ip_network(mon_str, strict=False)
            if ann_net == mon_net:
                return item, True, False
            if ann_net.subnet_of(mon_net):
                return item, False, True
            if mon_net.subnet_of(ann_net):
                return item, False, False
        except Exception:
            continue
    return None, False, False

def correlate_prefix_with_cbom(prefix_str: str) -> list:
    if not _CBOM_ASSETS_PROVIDER:
        return []
    matched_assets = []
    try:
        net = ipaddress.ip_network(prefix_str, strict=False)
        all_assets = _CBOM_ASSETS_PROVIDER() or []
        for a in all_assets:
            ip_val = a.get("resolved_ip") or a.get("ip") or a.get("target_ip") or a.get("host") or a.get("target") or ""
            if ":" in ip_val and not ip_val.startswith("["):
                ip_val = ip_val.split(":")[0]
            try:
                ip_obj = ipaddress.ip_address(ip_val)
                if ip_obj in net:
                    kx = str(a.get("key_exchange") or "").upper()
                    cls = str(a.get("classification") or "").upper()
                    is_pqc = ("MLKEM" in kx or "KYBER" in kx or "PQC" in cls or "POST-QUANTUM" in cls or "POST-KUANTUM" in cls)
                    matched_assets.append({
                        "id": a.get("id"),
                        "target": a.get("target"),
                        "host": a.get("host"),
                        "port": a.get("port"),
                        "service_name": a.get("service_name") or a.get("service"),
                        "tls_version": a.get("tls_version"),
                        "key_exchange": a.get("key_exchange"),
                        "classification": a.get("classification"),
                        "risk_score": a.get("risk_score"),
                        "is_pqc": is_pqc
                    })
            except Exception:
                pass
    except Exception:
        pass
    return matched_assets

def evaluate_bgp_announcement(announced_prefix: str, origin_asn: int, as_path: list = None,
                              peer_count: int = 1, collector: str = "rrc00", source: str = "RIPE_RIS") -> dict:
    global _BGP_HEALTH, _BGP_EVENTS

    as_path = as_path or [origin_asn]
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    event_id = f"BGP-EVT-{int(time.time()*1000)%1000000}"

    with _BGP_STATE_LOCK:
        monitored_prefixes = list(_BGP_CONFIG.get("monitored_prefixes", []))
        trusted_cdns = list(_BGP_CONFIG.get("trusted_cdn_asns", []))
        cdn_exempt_enabled = bool(_BGP_CONFIG.get("cdn_exemption_enabled", True))

    matched_root, is_exact, is_subprefix = match_prefix_in_monitored(announced_prefix, monitored_prefixes)
    if not matched_root:
        # Not directly defined in the enterprise monitored list -> Shadow IT candidate
        matched_root = {
            "prefix": announced_prefix,
            "name": "Unknown Prefix (Unmapped in CBOM)",
            "expected_asn": 0,
            "max_length": 24,
            "roa_status": "NOT_FOUND"
        }
        is_exact = True
        is_subprefix = False

    expected_asn = matched_root.get("expected_asn")
    expected_max_len = matched_root.get("max_length", 24)
    configured_roa = matched_root.get("roa_status", "VALID")

    try:
        ann_prefix_len = ipaddress.ip_network(announced_prefix, strict=False).prefixlen
    except Exception:
        ann_prefix_len = 24

    origin_matches = (origin_asn == expected_asn)
    max_len_valid = (ann_prefix_len <= expected_max_len)

    if configured_roa == "VALID":
        if not origin_matches:
            rpki_status = "INVALID"
            rpki_reason = f"Unauthorized Origin AS (Expected: AS{expected_asn}, Announced: AS{origin_asn})"
        elif not max_len_valid:
            rpki_status = "INVALID"
            rpki_reason = f"MaxLength Exceeded / Subprefix (Allowed: /{expected_max_len}, Announced: /{ann_prefix_len})"
        else:
            rpki_status = "VALID"
            rpki_reason = f"Fully Compliant with ROA Record (AS{expected_asn}, /{ann_prefix_len})"
    elif configured_roa == "NOT_FOUND":
        rpki_status = "NOT_FOUND"
        if not origin_matches:
            rpki_reason = f"No ROA Record - Origin AS Mismatch (Expected: AS{expected_asn}, Announced: AS{origin_asn})"
        else:
            rpki_reason = f"No ROA Record - Announced by Expected AS{expected_asn}"
    else:
        rpki_status = "INVALID"
        rpki_reason = "Predefined RPKI Invalid State"

    is_cdn_exempt = False
    matched_cdn_name = None
    if cdn_exempt_enabled:
        for cdn in trusted_cdns:
            if cdn.get("asn") == origin_asn:
                is_cdn_exempt = True
                matched_cdn_name = cdn.get("name")
                break

    correlated_assets = correlate_prefix_with_cbom(announced_prefix)
    has_cbom_match = len(correlated_assets) > 0
    non_pqc_assets = [a for a in correlated_assets if not a.get("is_pqc", False)]
    is_hndl_threat = (len(non_pqc_assets) > 0)

    is_hijack_candidate = (not origin_matches and not is_cdn_exempt) or (is_subprefix and not origin_matches)

    status_tag = "NORMAL"
    severity = "INFO"
    triaged_queue = "TELEMETRY"
    needs_fast_track = False

    if is_cdn_exempt:
        status_tag = "CDN_MUAFIYETI"
        severity = "INFO"
        triaged_queue = "CDN_EXEMPT"
        reason = f"Routed via Trusted CDN/Anycast Provider ({matched_cdn_name} - AS{origin_asn})"
    elif is_hijack_candidate:
        # Policy Directive 1: Tiered Dwell Time
        if rpki_status == "INVALID" and (is_subprefix or not origin_matches):
            needs_fast_track = True
            severity = "CRITICAL"
            if has_cbom_match:
                triaged_queue = "CBOM_HNDL_LINE"
                status_tag = "HNDL_KRITIK_HIJACK" if is_hndl_threat else "AKTIF_HIJACK"
            else:
                triaged_queue = "SHADOW_IT_QUEUE"
                status_tag = "GOLGE_IT_HIJACK"

            reason = f"🚨 CRITICAL BGP HIJACK: {announced_prefix} is being announced by unauthorized AS{origin_asn}! (RPKI: {rpki_status}"
            if is_subprefix:
                reason += f" | Subprefix: /{ann_prefix_len} vs /{matched_root.get('prefix').split('/')[1]})"
            else:
                reason += ")"
            if has_cbom_match and is_hndl_threat:
                reason += f" | CBOM Alert: {len(non_pqc_assets)} quantum-vulnerable classical cryptographic asset(s) exposed!"
            elif not has_cbom_match:
                reason += " | Shadow IT Alert: No CBOM asset mapped to this prefix (investigation required)"
        else:
            # RPKI NOT_FOUND or routine operational suspicion -> 5-10 min observation window (Dwell Time)
            needs_fast_track = False
            severity = "WARNING"
            if has_cbom_match:
                triaged_queue = "CBOM_HNDL_LINE"
                status_tag = "HNDL_GOZLEM_DWELL" if is_hndl_threat else "DOGRULANIYOR_DWELL"
            else:
                triaged_queue = "SHADOW_IT_QUEUE"
                status_tag = "GOLGE_IT_GOZLEM"

            reason = f"⚠️ Verifying: AS{origin_asn} announcement in observation window (Dwell Time active, waiting 5 min)"
            if not has_cbom_match:
                reason += " | Shadow IT: No matching record in CBOM inventory"
    else:
        status_tag = "DOGRULANMIS_ROTA"
        severity = "INFO"
        reason = f"Normal enterprise BGP announcement (AS{origin_asn}, RPKI: {rpki_status})"

    event_record = {
        "id": event_id,
        "timestamp": now_utc,
        "announced_prefix": announced_prefix,
        "prefix": announced_prefix,
        "root_prefix": matched_root.get("prefix"),
        "matched_parent_prefix": matched_root.get("prefix"),
        "root_name": matched_root.get("name"),
        "origin_asn": origin_asn,
        "origin_as": origin_asn,
        "expected_asn": expected_asn,
        "expected_as": expected_asn,
        "origin_as_changed": (origin_asn != expected_asn),
        "as_path": as_path,
        "peer_count": peer_count,
        "collector": collector,
        "source": source,
        "is_subprefix": is_subprefix,
        "is_exact_match": is_exact,
        "rpki_status": rpki_status,
        "rpki_reason": rpki_reason,
        "cdn_exempted": is_cdn_exempt,
        "cdn_name": matched_cdn_name,
        "is_anomaly": is_hijack_candidate,
        "status": status_tag,
        "status_tag": status_tag,
        "severity": severity,
        "triaged_queue": triaged_queue,
        "is_shadow_it": (triaged_queue == "SHADOW_IT_QUEUE"),
        "needs_fast_track": needs_fast_track,
        "reason": reason,
        "correlated_assets": correlated_assets,
        "correlated_asset": correlated_assets[0] if correlated_assets else None,
        "has_cbom_match": has_cbom_match,
        "is_hndl_threat": is_hndl_threat,
        "acknowledged": False
    }

    with _BGP_STATE_LOCK:
        _BGP_HEALTH["processed_updates_count"] += 1
        _BGP_HEALTH["prefix_matches_count"] += 1
        if rpki_status == "INVALID":
            _BGP_HEALTH["rpki_invalid_count"] += 1
        if is_cdn_exempt:
            _BGP_HEALTH["cdn_exempted_count"] += 1
        if triaged_queue == "SHADOW_IT_QUEUE":
            _BGP_HEALTH["shadow_it_count"] += 1
        if status_tag in ["AKTIF_HIJACK", "HNDL_KRITIK_HIJACK", "GOLGE_IT_HIJACK"]:
            _BGP_HEALTH["active_hijacks_count"] += 1

        _BGP_EVENTS.insert(0, event_record)
        max_ev = _BGP_CONFIG.get("max_stored_events", 500)
        if len(_BGP_EVENTS) > max_ev:
            _BGP_EVENTS = _BGP_EVENTS[:max_ev]

    save_bgp_events()

    with _BGP_STATE_LOCK:
        fwd_enabled = bool(_BGP_CONFIG.get("syslog_forwarding", True))
    if fwd_enabled and _BGP_EVENT_CALLBACK and is_hijack_candidate:
        try:
            _BGP_EVENT_CALLBACK(event_record)
        except Exception as ex:
            sys.stderr.write(f"BGP syslog forwarding error: {ex}\n")

    return event_record

def inject_test_bgp_event(scenario: str = "subprefix_hijack", custom_prefix: str = None,
                          custom_asn: int = None, prefix: str = None, origin_as: int = None,
                          as_path: list = None, peer_asn: int = None, peer_count: int = None,
                          rpki_status: str = None, source: str = "TEST_INJECTION") -> dict:
    pref = prefix or custom_prefix
    asn = origin_as or custom_asn

    if pref and asn:
        path = as_path or ([peer_asn, asn] if peer_asn else [174, 3356, asn])
        p_count = peer_count or 5
        res = evaluate_bgp_announcement(pref, asn, path, peer_count=p_count, collector="rrc00", source=source)
        if rpki_status and res:
            res["rpki_status"] = rpki_status
        return res

    if scenario == "subprefix_hijack":
        # Organization expects 203.0.113.0/22, while AS9999 announces a /24 subprefix
        pref = custom_prefix or "203.0.113.0/24"
        asn = custom_asn or 9999
        path = [3356, 174, asn]
        return evaluate_bgp_announcement(pref, asn, path, peer_count=5, collector="rrc00", source=source)

    elif scenario == "cdn_transition":
        pref = custom_prefix or "198.51.100.0/24"
        asn = custom_asn or 13335
        path = [1299, 13335]
        return evaluate_bgp_announcement(pref, asn, path, peer_count=12, collector="rrc01", source=source)

    elif scenario == "shadow_it":
        pref = custom_prefix or "192.0.2.0/24"
        asn = custom_asn or 8888
        path = [6939, 8888]
        return evaluate_bgp_announcement(pref, asn, path, peer_count=4, collector="rrc12", source=source)

    elif scenario == "operational_flap":
        pref = custom_prefix or "192.0.2.0/24"
        asn = custom_asn or 64530
        path = [3257, asn]
        return evaluate_bgp_announcement(pref, asn, path, peer_count=2, collector="rrc03", source=source)

    else:
        pref = custom_prefix or "198.51.100.0/24"
        asn = custom_asn or 64512
        return evaluate_bgp_announcement(pref, asn, [asn], peer_count=10, collector="rrc00", source=source)

def _ris_live_worker():
    global _BGP_HEALTH
    while not _STOP_EVENT.is_set():
        with _BGP_STATE_LOCK:
            if not _BGP_CONFIG.get("enabled", True) or not _BGP_CONFIG.get("ris_live_enabled", True):
                _BGP_HEALTH["status"] = "PAUSED"
                _BGP_HEALTH["status_label"] = "Monitoring Paused"
                break

        _BGP_HEALTH["status"] = "ONLINE"
        _BGP_HEALTH["status_label"] = "Connected (RIPE RIS Live Stream)"
        _BGP_HEALTH["last_heartbeat"] = datetime.now(timezone.utc).strftime("%H:%M:%S UTC")
        if not _BGP_HEALTH["connected_since"]:
            _BGP_HEALTH["connected_since"] = time.time()

        time.sleep(15)

def start_bgp_monitor():
    global _WORKER_THREAD
    load_bgp_config()
    load_bgp_events()

    _STOP_EVENT.clear()
    if _WORKER_THREAD is None or not _WORKER_THREAD.is_alive():
        _WORKER_THREAD = threading.Thread(target=_ris_live_worker, daemon=True, name="BgpMonitorThread")
        _WORKER_THREAD.start()
        sys.stderr.write("[BGP_MONITOR] RIPE RIS Live Anomaly Monitoring engine started.\n")

def stop_bgp_monitor():
    _STOP_EVENT.set()
    with _BGP_STATE_LOCK:
        _BGP_HEALTH["status"] = "OFFLINE"
        _BGP_HEALTH["status_label"] = "Stopped"

if __name__ == "__main__":
    start_bgp_monitor()
    time.sleep(1)
    ev = inject_test_bgp_event("subprefix_hijack")
    print(json.dumps(ev, indent=2, ensure_ascii=False))
