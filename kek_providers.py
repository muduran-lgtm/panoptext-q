#!/usr/bin/env python3
"""
Panoptext.Q - Abstract KEK (Key Encryption Key) Provider Layer
==============================================================
Decouples master KEK storage/lifecycle from application envelope encryption.

Built-in providers:
  - `file` : Dedicated 0600 key material file (auto-generated on first run;
             never committed to Git). Supports multi-version rotation history.
  - `env`  : 256-bit KEK supplied via environment variable (`PANOPTEXTQ_MASTER_KEK`).

Extensible plugin hooks (adapter interfaces included):
  - `vault`     : HashiCorp Vault Transit / KV2
  - `pkcs11`    : Hardware Security Module (HSM) via PKCS#11
  - `cloud-kms` : AWS KMS / Google Cloud KMS / Azure Key Vault
"""

from __future__ import annotations

import abc
import base64
import json
import os
import secrets
import stat
import time
from datetime import datetime, timezone
from typing import Dict, Optional, Tuple, Type


def _decode_kek_material(raw_value: str) -> bytes:
    """Decodes a 256-bit (32-byte) KEK from base64 or 64-char hex string."""
    val = (raw_value or "").strip()
    if not val:
        raise ValueError("KEK material cannot be empty.")

    # Try hex first if exact 64 hex chars
    if len(val) == 64:
        try:
            key = bytes.fromhex(val)
            if len(key) == 32:
                return key
        except ValueError:
            pass

    # Otherwise base64
    try:
        key = base64.b64decode(val, validate=True)
    except Exception as exc:
        raise ValueError(f"Invalid KEK encoding (expected 32-byte base64 or 64-char hex): {exc}") from exc

    if len(key) != 32:
        raise ValueError(f"Invalid KEK length: expected 32 bytes (256-bit), got {len(key)} bytes.")
    return key


def _write_restricted_file(path: str, content: str) -> None:
    """Atomically writes a secret file with 0600 permissions."""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


class KEKProvider(abc.ABC):
    """Abstract base class for all Panoptext.Q Master KEK providers."""

    @property
    @abc.abstractmethod
    def provider_name(self) -> str:
        """Human-readable identifier of this KEK provider."""

    @property
    @abc.abstractmethod
    def provider_type(self) -> str:
        """Short machine identifier: 'file', 'env', 'vault', 'pkcs11', 'cloud-kms'."""

    @abc.abstractmethod
    def get_active_kek(self) -> Tuple[str, bytes]:
        """Returns (active_key_id, 32-byte KEK)."""

    @abc.abstractmethod
    def get_kek_by_id(self, key_id: str) -> bytes:
        """Returns the 32-byte KEK associated with `key_id` for decrypting historical envelopes."""

    @abc.abstractmethod
    def rotate_kek(self) -> Tuple[str, bytes]:
        """Rotates to a new 256-bit KEK, preserving prior KEKs for decryption where supported."""

    def health_check(self) -> dict:
        key_id, key_bytes = self.get_active_kek()
        return {
            "healthy": len(key_bytes) == 32,
            "provider_type": self.provider_type,
            "provider_name": self.provider_name,
            "active_key_id": key_id,
        }

    def get_metadata(self) -> dict:
        key_id, _ = self.get_active_kek()
        return {
            "provider_type": self.provider_type,
            "provider_name": self.provider_name,
            "active_key_id": key_id,
            "key_type": "AES-256-GCM Master KEK",
        }


class FileKEKProvider(KEKProvider):
    """
    Stores 256-bit Master KEK material in a dedicated 0600 file separate from
    operational metadata (`kms_vault.json`). Automatically initializes a fresh
    KEK on first startup if no key file exists.
    """

    def __init__(self, key_file_path: Optional[str] = None):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.key_file_path = (
            key_file_path
            or os.environ.get("PANOPTEXTQ_KEK_FILE")
            or os.path.join(base_dir, "kms_master.kek")
        )
        self._state = self._load_or_init()

    @property
    def provider_name(self) -> str:
        return "Local Restricted File KEK Provider (0600)"

    @property
    def provider_type(self) -> str:
        return "file"

    def _load_or_init(self) -> dict:
        if os.path.exists(self.key_file_path):
            # Enforce restrictive permissions if possible
            try:
                mode = stat.S_IMODE(os.stat(self.key_file_path).st_mode)
                if mode & 0o077:
                    os.chmod(self.key_file_path, 0o600)
            except OSError:
                pass
            with open(self.key_file_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            active_id = data.get("active_key_id")
            keys = data.get("keys", {})
            if not active_id or active_id not in keys:
                raise ValueError(f"Corrupted KEK file at {self.key_file_path}: missing active_key_id")
            # Validate active key decodes cleanly to 32 bytes
            _decode_kek_material(keys[active_id])
            return data

        # First-run initialization: generate a brand new 256-bit KEK
        kek = secrets.token_bytes(32)
        key_id = f"KMS-KEK-{int(time.time())}-{secrets.token_hex(4).upper()}"
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        state = {
            "version": 1,
            "active_key_id": key_id,
            "created_at": now_str,
            "rotated_at": None,
            "keys": {
                key_id: base64.b64encode(kek).decode("ascii"),
            },
        }
        _write_restricted_file(self.key_file_path, json.dumps(state, indent=2))
        return state

    def get_active_kek(self) -> Tuple[str, bytes]:
        key_id = self._state["active_key_id"]
        return key_id, _decode_kek_material(self._state["keys"][key_id])

    def get_kek_by_id(self, key_id: str) -> bytes:
        if key_id not in self._state["keys"]:
            raise KeyError(f"KEK '{key_id}' not found in FileKEKProvider.")
        return _decode_kek_material(self._state["keys"][key_id])

    def rotate_kek(self) -> Tuple[str, bytes]:
        new_kek = secrets.token_bytes(32)
        new_id = f"KMS-KEK-{int(time.time())}-{secrets.token_hex(4).upper()}"
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        self._state["keys"][new_id] = base64.b64encode(new_kek).decode("ascii")
        self._state["active_key_id"] = new_id
        self._state["rotated_at"] = now_str
        _write_restricted_file(self.key_file_path, json.dumps(self._state, indent=2))
        return new_id, new_kek

    def get_metadata(self) -> dict:
        meta = super().get_metadata()
        meta["key_versions_retained"] = len(self._state.get("keys", {}))
        meta["created_at"] = self._state.get("created_at")
        meta["rotated_at"] = self._state.get("rotated_at")
        return meta


class EnvKEKProvider(KEKProvider):
    """
    Supplies the 256-bit Master KEK via environment variables so no KEK material
    is written to disk.

    Environment variables:
      - PANOPTEXTQ_MASTER_KEK      : Required 32-byte key (base64 or 64-char hex)
      - PANOPTEXTQ_MASTER_KEK_ID   : Optional key ID (default: ENV-KEK-PRIMARY)
      - PANOPTEXTQ_PREVIOUS_KEKS   : Optional JSON object mapping old key_id -> base64/hex key
    """

    def __init__(
        self,
        env_var: str = "PANOPTEXTQ_MASTER_KEK",
        id_env_var: str = "PANOPTEXTQ_MASTER_KEK_ID",
        previous_env_var: str = "PANOPTEXTQ_PREVIOUS_KEKS",
    ):
        self.env_var = env_var
        self.id_env_var = id_env_var
        self.previous_env_var = previous_env_var

        raw_key = os.environ.get(self.env_var, "")
        if not raw_key:
            raise RuntimeError(
                f"EnvKEKProvider requires '{self.env_var}' to be set to a 256-bit "
                "(32-byte base64 or 64-char hex) Master KEK."
            )
        self._active_key = _decode_kek_material(raw_key)
        self._active_key_id = (os.environ.get(self.id_env_var) or "ENV-KEK-PRIMARY").strip()
        self._keys: Dict[str, bytes] = {self._active_key_id: self._active_key}

        prev_raw = os.environ.get(self.previous_env_var, "").strip()
        if prev_raw:
            parsed = json.loads(prev_raw)
            if not isinstance(parsed, dict):
                raise ValueError(f"{self.previous_env_var} must be a JSON object of key_id -> key.")
            for kid, kval in parsed.items():
                self._keys[str(kid)] = _decode_kek_material(str(kval))

    @property
    def provider_name(self) -> str:
        return f"Environment Variable KEK Provider ({self.env_var})"

    @property
    def provider_type(self) -> str:
        return "env"

    def get_active_kek(self) -> Tuple[str, bytes]:
        return self._active_key_id, self._active_key

    def get_kek_by_id(self, key_id: str) -> bytes:
        if key_id not in self._keys:
            raise KeyError(
                f"KEK '{key_id}' not found in EnvKEKProvider. "
                f"Provide rotated keys in '{self.previous_env_var}'."
            )
        return self._keys[key_id]

    def rotate_kek(self) -> Tuple[str, bytes]:
        raise RuntimeError(
            "In-process KEK rotation is not supported for EnvKEKProvider. "
            "Rotate externally by updating PANOPTEXTQ_MASTER_KEK, PANOPTEXTQ_MASTER_KEK_ID, "
            "and adding the prior key to PANOPTEXTQ_PREVIOUS_KEKS, then restart."
        )


# ---------------------------------------------------------------------------
# Future Enterprise KEK Provider Plugin Interfaces (Vault, PKCS#11, Cloud KMS)
# ---------------------------------------------------------------------------
class VaultKEKProvider(KEKProvider):
    """Plugin stub for HashiCorp Vault Transit / KV2 integration."""

    @property
    def provider_name(self) -> str:
        return "HashiCorp Vault KEK Provider (Plugin Adapter)"

    @property
    def provider_type(self) -> str:
        return "vault"

    def get_active_kek(self) -> Tuple[str, bytes]:
        raise NotImplementedError(
            "VaultKEKProvider is an extension interface. Register a concrete "
            "HashiCorp Vault Transit/KV2 adapter via kek_providers.register_kek_provider('vault', MyVaultProvider)."
        )

    def get_kek_by_id(self, key_id: str) -> bytes:
        raise NotImplementedError("VaultKEKProvider plugin not installed.")

    def rotate_kek(self) -> Tuple[str, bytes]:
        raise NotImplementedError("VaultKEKProvider plugin not installed.")


class PKCS11KEKProvider(KEKProvider):
    """Plugin stub for Hardware Security Module (HSM) PKCS#11 integration."""

    @property
    def provider_name(self) -> str:
        return "PKCS#11 Hardware HSM KEK Provider (Plugin Adapter)"

    @property
    def provider_type(self) -> str:
        return "pkcs11"

    def get_active_kek(self) -> Tuple[str, bytes]:
        raise NotImplementedError(
            "PKCS11KEKProvider is an extension interface. Register a concrete "
            "PKCS#11 HSM adapter via kek_providers.register_kek_provider('pkcs11', MyHSMProvider)."
        )

    def get_kek_by_id(self, key_id: str) -> bytes:
        raise NotImplementedError("PKCS11KEKProvider plugin not installed.")

    def rotate_kek(self) -> Tuple[str, bytes]:
        raise NotImplementedError("PKCS11KEKProvider plugin not installed.")


class CloudKMSKEKProvider(KEKProvider):
    """Plugin stub for Cloud KMS (AWS KMS, GCP Cloud KMS, Azure Key Vault)."""

    @property
    def provider_name(self) -> str:
        return "Cloud KMS KEK Provider (Plugin Adapter)"

    @property
    def provider_type(self) -> str:
        return "cloud-kms"

    def get_active_kek(self) -> Tuple[str, bytes]:
        raise NotImplementedError(
            "CloudKMSKEKProvider is an extension interface. Register a concrete "
            "AWS/GCP/Azure KMS adapter via kek_providers.register_kek_provider('cloud-kms', MyCloudKMSProvider)."
        )

    def get_kek_by_id(self, key_id: str) -> bytes:
        raise NotImplementedError("CloudKMSKEKProvider plugin not installed.")

    def rotate_kek(self) -> Tuple[str, bytes]:
        raise NotImplementedError("CloudKMSKEKProvider plugin not installed.")


_PROVIDER_REGISTRY: Dict[str, Type[KEKProvider]] = {
    "file": FileKEKProvider,
    "env": EnvKEKProvider,
    "vault": VaultKEKProvider,
    "pkcs11": PKCS11KEKProvider,
    "cloud-kms": CloudKMSKEKProvider,
}


def register_kek_provider(name: str, provider_cls: Type[KEKProvider]) -> None:
    if not issubclass(provider_cls, KEKProvider):
        raise TypeError("provider_cls must subclass KEKProvider")
    _PROVIDER_REGISTRY[name.strip().lower()] = provider_cls


def list_kek_providers() -> list[str]:
    return sorted(_PROVIDER_REGISTRY.keys())


def create_kek_provider(provider_type: Optional[str] = None, **kwargs) -> KEKProvider:
    selected = (
        provider_type
        or os.environ.get("PANOPTEXTQ_KEK_PROVIDER")
        or ("env" if os.environ.get("PANOPTEXTQ_MASTER_KEK") else "file")
    ).strip().lower()

    if selected not in _PROVIDER_REGISTRY:
        valid = ", ".join(list_kek_providers())
        raise ValueError(f"Unknown KEK provider '{selected}'. Available: {valid}")
    return _PROVIDER_REGISTRY[selected](**kwargs)
