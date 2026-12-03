#!/usr/bin/env python3
"""
Panoptext.Q - Keygen.sh Node-Locked Online Licensing Engine
Enforces strict 1-to-1 machine activation, online check-in, and total platform gatekeeper.
"""

import os
import sys
import json
import time
import socket
import hashlib
import threading
import urllib.request
import urllib.error
from datetime import datetime, timezone

KEYGEN_ACCOUNT_ID = os.environ.get("PANOPTEXTQ_KEYGEN_ACCOUNT_ID", "")
KEYGEN_PRODUCT_ID = os.environ.get("PANOPTEXTQ_KEYGEN_PRODUCT_ID", "")
KEYGEN_POLICY_ID = os.environ.get("PANOPTEXTQ_KEYGEN_POLICY_ID", "")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LICENSE_FILE = os.path.join(BASE_DIR, "license.json")

_license_lock = threading.RLock()
_heartbeat_thread = None
_stop_heartbeat = threading.Event()

# In-memory license state (Default is strictly UNLICENSED out-of-the-box)
_license_state = {
    "status": "UNLICENSED",      # UNLICENSED, ACTIVE, EXPIRED, MACHINE_MISMATCH, INVALID
    "key": None,
    "license_id": None,
    "machine_id": None,
    "name": None,
    "expiry": None,
    "fingerprint": None,
    "last_validated": None,
    "next_check_in": None,
    "days_remaining": 0,
    "error_message": None
}

def get_machine_fingerprint() -> str:
    """
    Generates a deterministic and stable hardware/OS fingerprint for this appliance.
    Uses /etc/machine-id, system UUID, or network interface MAC.
    """
    raw_id = ""
    # 1. Try /etc/machine-id
    for path in ["/etc/machine-id", "/var/lib/dbus/machine-id"]:
        if os.path.exists(path):
            try:
                with open(path, "r") as f:
                    raw_id = f.read().strip()
                if raw_id:
                    break
            except Exception:
                pass

    if not raw_id:
        try:
            import uuid
            raw_id = hex(uuid.getnode())
        except Exception:
            raw_id = socket.gethostname() or "panoptext-default-node"

    digest = hashlib.sha256(f"panoptextq:{raw_id}".encode("utf-8")).hexdigest()[:16]
    return f"pq-node-{digest}"

def load_license_state():
    """Loads existing license state from disk. Never auto-creates a trial."""
    global _license_state
    fingerprint = get_machine_fingerprint()
    with _license_lock:
        _license_state["fingerprint"] = fingerprint
        if os.path.exists(LICENSE_FILE):
            try:
                with open(LICENSE_FILE, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                    if isinstance(saved, dict) and saved.get("key"):
                        _license_state.update(saved)
                        _license_state["fingerprint"] = fingerprint
            except Exception as e:
                sys.stderr.write(f"[LICENSE] Failed to read license.json: {e}\n")

def save_license_state():
    """Saves current license state to disk."""
    with _license_lock:
        try:
            with open(LICENSE_FILE, "w", encoding="utf-8") as f:
                json.dump(_license_state, f, indent=2, ensure_ascii=False)
        except Exception as e:
            sys.stderr.write(f"[LICENSE] Failed to write license.json: {e}\n")

def is_license_active() -> bool:
    """
    Fast in-memory check for Gatekeeper.
    Returns True ONLY if license is ACTIVE and not expired.
    """
    with _license_lock:
        if _license_state.get("status") != "ACTIVE":
            return False
        expiry = _license_state.get("expiry")
        if expiry:
            try:
                # ISO parsing (e.g. 2026-09-30T00:00:00.000Z)
                exp_clean = expiry.replace("Z", "+00:00")
                exp_dt = datetime.fromisoformat(exp_clean)
                if datetime.now(timezone.utc) > exp_dt:
                    _license_state["status"] = "EXPIRED"
                    _license_state["error_message"] = "License has expired."
                    return False
            except Exception:
                pass
        return True

def get_license_info() -> dict:
    """Returns safe license information for UI consumption."""
    with _license_lock:
        info = dict(_license_state)
        info["fingerprint"] = get_machine_fingerprint()
        # Calculate days remaining
        days = 0
        if info.get("expiry"):
            try:
                exp_clean = info["expiry"].replace("Z", "+00:00")
                exp_dt = datetime.fromisoformat(exp_clean)
                diff = exp_dt - datetime.now(timezone.utc)
                days = max(0, diff.days)
            except Exception:
                pass
        info["days_remaining"] = days
        info["is_active"] = is_license_active()
        return info

def _http_request(url: str, method: str = "GET", data: dict = None, license_key: str = None) -> tuple[int, dict]:
    """Helper to communicate with Keygen API."""
    headers = {
        "Accept": "application/vnd.api+json",
        "Content-Type": "application/vnd.api+json"
    }
    if license_key:
        headers["Authorization"] = f"License {license_key}"

    body_bytes = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)

    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8") if hasattr(e, "read") else "{}"
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"errors": [{"detail": raw or str(e)}]}
        return e.code, parsed
    except Exception as e:
        return 0, {"errors": [{"detail": f"Unable to connect to Keygen server: {str(e)}"}]}

def activate_license(license_key: str) -> tuple[bool, str]:
    """
    Activates a license key against Keygen.sh.
    Enforces strict 1-to-1 machine activation using this node's hardware fingerprint.
    """
    key = license_key.strip()
    if not key:
        return False, "License key cannot be empty."

    fingerprint = get_machine_fingerprint()

    # Step 1: Validate key with fingerprint scope
    val_url = f"https://api.keygen.sh/v1/accounts/{KEYGEN_ACCOUNT_ID}/licenses/actions/validate-key"
    val_payload = {
        "meta": {
            "key": key,
            "scope": {
                "fingerprint": fingerprint
            }
        }
    }
    status_code, resp = _http_request(val_url, method="POST", data=val_payload)
    if status_code == 0:
        return False, resp["errors"][0]["detail"]

    if status_code not in [200, 422]:
        err = resp.get("errors", [{}])[0].get("detail", "License validation failed.")
        return False, err

    data = resp.get("data") or {}
    meta = resp.get("meta") or {}
    license_id = data.get("id")
    attrs = data.get("attributes") or {}

    if not license_id:
        err = resp.get("errors", [{}])[0].get("detail", "Invalid license key.")
        return False, err

    # Check if license itself is suspended or expired
    if attrs.get("status") != "ACTIVE":
        return False, f"License is not active (Status: {attrs.get('status')})."

    val_code = meta.get("code")
    is_valid = meta.get("valid", False)
    machine_id = None

    # Step 2: If valid with our fingerprint, find machine_id
    if is_valid:
        # Machine is already activated for this fingerprint on Keygen.sh
        mach_url = f"https://api.keygen.sh/v1/accounts/{KEYGEN_ACCOUNT_ID}/licenses/{license_id}/machines"
        m_code, m_resp = _http_request(mach_url, method="GET", license_key=key)
        if m_code == 200:
            for m in m_resp.get("data", []):
                if m.get("attributes", {}).get("fingerprint") == fingerprint:
                    machine_id = m.get("id")
                    break
    elif val_code == "NO_MACHINE" or val_code == "NO_MACHINES":
        # License has not been activated on this machine yet. Attempt machine creation!
        mach_url = f"https://api.keygen.sh/v1/accounts/{KEYGEN_ACCOUNT_ID}/machines"
        mach_payload = {
            "data": {
                "type": "machines",
                "attributes": {
                    "fingerprint": fingerprint,
                    "name": f"Panoptext.Q Appliance ({socket.gethostname()})",
                    "platform": "Linux"
                },
                "relationships": {
                    "license": {
                        "data": {"type": "licenses", "id": license_id}
                    }
                }
            }
        }
        m_code, m_resp = _http_request(mach_url, method="POST", data=mach_payload, license_key=key)
        if m_code in [200, 201]:
            m_data = m_resp.get("data", {})
            machine_id = m_data.get("id")
        elif m_code == 422:
            # Check for machine limit exceeded
            err_code = m_resp.get("errors", [{}])[0].get("code")
            if err_code == "MACHINE_LIMIT_EXCEEDED":
                return False, "This license key is already activated on another server/device. Each license can only be used on 1 system."
            err_msg = m_resp.get("errors", [{}])[0].get("detail", "Machine activation limit exceeded.")
            return False, err_msg
        else:
            err_msg = m_resp.get("errors", [{}])[0].get("detail", "Device activation failed.")
            return False, err_msg
    elif val_code == "FINGERPRINT_SCOPE_MISMATCH":
        return False, "This license is locked to a different hardware fingerprint and cannot run on a second server."
    else:
        detail = meta.get("detail", "License could not be validated for this system.")
        return False, f"License validation error: {detail}"

    # Step 3: Successfully activated! Update state
    with _license_lock:
        _license_state["status"] = "ACTIVE"
        _license_state["key"] = key
        _license_state["license_id"] = license_id
        _license_state["machine_id"] = machine_id or _license_state.get("machine_id")
        _license_state["name"] = attrs.get("name", "Enterprise License")
        _license_state["expiry"] = attrs.get("expiry")
        _license_state["last_validated"] = datetime.now(timezone.utc).isoformat()
        _license_state["next_check_in"] = attrs.get("nextCheckIn")
        _license_state["error_message"] = None

    save_license_state()
    return True, "Panoptext.Q license successfully validated and bound to this server."

def validate_online() -> bool:
    """Re-validates the existing active license online against Keygen."""
    key = _license_state.get("key")
    if not key:
        return False

    fingerprint = get_machine_fingerprint()
    val_url = f"https://api.keygen.sh/v1/accounts/{KEYGEN_ACCOUNT_ID}/licenses/actions/validate-key"
    val_payload = {
        "meta": {
            "key": key,
            "scope": {
                "fingerprint": fingerprint
            }
        }
    }
    status_code, resp = _http_request(val_url, method="POST", data=val_payload)
    if status_code != 200:
        return False

    meta = resp.get("meta", {})
    attrs = resp.get("data", {}).get("attributes", {})
    if meta.get("valid") and attrs.get("status") == "ACTIVE":
        with _license_lock:
            _license_state["status"] = "ACTIVE"
            _license_state["expiry"] = attrs.get("expiry")
            _license_state["last_validated"] = datetime.now(timezone.utc).isoformat()
            _license_state["next_check_in"] = attrs.get("nextCheckIn")
            _license_state["error_message"] = None
        save_license_state()
        return True
    else:
        with _license_lock:
            _license_state["status"] = "INVALID"
            _license_state["error_message"] = meta.get("detail", "License validation failed.")
        save_license_state()
        return False

def deactivate_license() -> tuple[bool, str]:
    """Releases the machine from Keygen and resets local state to UNLICENSED."""
    key = _license_state.get("key")
    machine_id = _license_state.get("machine_id")

    if key and machine_id:
        del_url = f"https://api.keygen.sh/v1/accounts/{KEYGEN_ACCOUNT_ID}/machines/{machine_id}"
        _http_request(del_url, method="DELETE", license_key=key)

    with _license_lock:
        _license_state["status"] = "UNLICENSED"
        _license_state["key"] = None
        _license_state["license_id"] = None
        _license_state["machine_id"] = None
        _license_state["name"] = None
        _license_state["expiry"] = None
        _license_state["error_message"] = None
        _license_state["days_remaining"] = 0

    save_license_state()
    return True, "License deactivated from this server. System is now in unlicensed mode."

def _heartbeat_loop():
    """Background thread for daily check-in and heartbeat."""
    while not _stop_heartbeat.is_set():
        # Sleep for 6 hours between checks
        _stop_heartbeat.wait(21600)
        if _stop_heartbeat.is_set():
            break
        if is_license_active():
            try:
                validate_online()
            except Exception as e:
                sys.stderr.write(f"[LICENSE HEARTBEAT] Check-in error: {e}\n")

def init_license_manager():
    """Initializes license manager and background check-in heartbeat."""
    global _heartbeat_thread
    load_license_state()
    if is_license_active():
        # Quick online re-verification on startup in background
        def _startup_verify():
            try:
                validate_online()
            except Exception as e:
                sys.stderr.write(f"[LICENSE STARTUP] Online verification failed: {e}\n")
        threading.Thread(target=_startup_verify, daemon=True).start()

    if _heartbeat_thread is None or not _heartbeat_thread.is_alive():
        _heartbeat_thread = threading.Thread(target=_heartbeat_loop, daemon=True, name="LicenseHeartbeat")
        _heartbeat_thread.start()

if __name__ == "__main__":
    load_license_state()
    print("Fingerprint:", get_machine_fingerprint())
    print("License state:", json.dumps(get_license_info(), indent=2))
