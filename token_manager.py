#!/usr/bin/env python3
"""
Panoptext.Q - Secure Session & API Token Manager
================================================
Security controls:
  1. Short, configurable token lifetime (default: 3600s / 1 hour, configurable
     via PANOPTEXTQ_TOKEN_TTL_SECONDS) plus idle expiration timeout.
  2. Tokens are NEVER stored in plaintext on the server (neither in memory keys
     nor in sessions.json). Only SHA-256 digests (`sha256:<hex>`) are persisted
     with 0600 file permissions.
  3. Explicit token revocation: individual token revocation (logout or by
     non-secret `token_id`), full user revocation (e.g. password rotation or
     compromise), and persistent revocation denylist until natural expiry.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


DEFAULT_TOKEN_TTL_SECONDS = 3600          # 1 hour (short default)
MIN_TOKEN_TTL_SECONDS = 60                # 1 minute minimum
MAX_TOKEN_TTL_SECONDS = 86400             # 24 hours maximum
DEFAULT_IDLE_TIMEOUT_SECONDS = 1800       # 30 minutes idle timeout (0 = disabled)


def hash_token(raw_token: str) -> str:
    """Computes the server-side storage digest for a high-entropy bearer/session token."""
    digest = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    return f"sha256:{digest}"


def _write_restricted_json(path: str, payload: dict) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}.{secrets.token_hex(4)}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False)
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


def _parse_int_env(name: str, default: int, min_val: int, max_val: int) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        val = int(raw.strip())
    except ValueError:
        return default
    return max(min_val, min(max_val, val))


class TokenManager:
    """Thread-safe hashed session & API token store with revocation support."""

    def __init__(
        self,
        sessions_file: str,
        ttl_seconds: Optional[int] = None,
        idle_timeout_seconds: Optional[int] = None,
    ):
        self.sessions_file = sessions_file
        self.ttl_seconds = (
            max(MIN_TOKEN_TTL_SECONDS, min(MAX_TOKEN_TTL_SECONDS, int(ttl_seconds)))
            if ttl_seconds is not None
            else _parse_int_env(
                "PANOPTEXTQ_TOKEN_TTL_SECONDS",
                DEFAULT_TOKEN_TTL_SECONDS,
                MIN_TOKEN_TTL_SECONDS,
                MAX_TOKEN_TTL_SECONDS,
            )
        )
        self.idle_timeout_seconds = (
            max(0, int(idle_timeout_seconds))
            if idle_timeout_seconds is not None
            else _parse_int_env(
                "PANOPTEXTQ_TOKEN_IDLE_TIMEOUT_SECONDS",
                DEFAULT_IDLE_TIMEOUT_SECONDS,
                0,
                MAX_TOKEN_TTL_SECONDS,
            )
        )
        self._lock = threading.RLock()
        self._sessions: Dict[str, dict] = {}
        self._revoked: Dict[str, float] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            self._sessions = {}
            self._revoked = {}
            if not os.path.exists(self.sessions_file):
                return
            try:
                with open(self.sessions_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
            except Exception as exc:
                sys.stderr.write(f"[TOKEN_MANAGER] Could not read {self.sessions_file}: {exc}\n")
                return

            now = time.time()
            # Support structured format v2: {"version": 2, "sessions": {...}, "revoked": {...}}
            if isinstance(data, dict) and "sessions" in data and isinstance(data["sessions"], dict):
                raw_sessions = data["sessions"]
                raw_revoked = data.get("revoked") or {}
            elif isinstance(data, dict):
                # Legacy format: discard any non-hashed plaintext keys for security!
                raw_sessions = data
                raw_revoked = {}
            else:
                return

            purged_legacy = False
            for key, meta in raw_sessions.items():
                if not isinstance(key, str) or not key.startswith("sha256:"):
                    purged_legacy = True
                    continue
                if not isinstance(meta, dict):
                    continue
                if meta.get("expires", 0) > now:
                    self._sessions[key] = meta

            for rhash, rexp in raw_revoked.items():
                if isinstance(rhash, str) and rhash.startswith("sha256:") and float(rexp) > now:
                    self._revoked[rhash] = float(rexp)

            if purged_legacy:
                sys.stderr.write(
                    "[TOKEN_MANAGER] Purged legacy plaintext session tokens; users must re-authenticate.\n"
                )
                self.save()

    def save(self) -> None:
        with self._lock:
            self._prune_locked()
            payload = {
                "version": 2,
                "ttl_seconds": self.ttl_seconds,
                "idle_timeout_seconds": self.idle_timeout_seconds,
                "sessions": self._sessions,
                "revoked": self._revoked,
            }
            try:
                _write_restricted_json(self.sessions_file, payload)
            except Exception as exc:
                sys.stderr.write(f"[TOKEN_MANAGER] Could not save {self.sessions_file}: {exc}\n")

    def _prune_locked(self) -> None:
        now = time.time()
        expired_sessions = [
            h for h, s in self._sessions.items()
            if s.get("expires", 0) <= now
            or (
                self.idle_timeout_seconds > 0
                and (now - s.get("last_seen", s.get("created_ts", now))) > self.idle_timeout_seconds
            )
        ]
        for h in expired_sessions:
            del self._sessions[h]

        expired_revoked = [h for h, exp in self._revoked.items() if exp <= now]
        for h in expired_revoked:
            del self._revoked[h]

    def issue_token(
        self,
        username: str,
        role: str,
        client_ip: str = "",
        ttl_seconds: Optional[int] = None,
        label: str = "web-session",
    ) -> Tuple[str, dict]:
        """
        Generates a 256-bit cryptographically random token, stores ONLY its SHA-256
        hash on the server, and returns `(raw_token, public_metadata)`.
        """
        effective_ttl = (
            max(MIN_TOKEN_TTL_SECONDS, min(MAX_TOKEN_TTL_SECONDS, int(ttl_seconds)))
            if ttl_seconds is not None
            else self.ttl_seconds
        )
        raw_token = secrets.token_urlsafe(32)
        token_hash = hash_token(raw_token)
        token_id = f"tok_{secrets.token_hex(6)}"
        now = time.time()
        expires = now + effective_ttl
        now_iso = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        exp_iso = datetime.fromtimestamp(expires, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        record = {
            "token_id": token_id,
            "username": username,
            "role": role,
            "label": label,
            "client_ip": client_ip,
            "created_ts": now,
            "created_at": now_iso,
            "last_seen": now,
            "expires": expires,
            "expires_at": exp_iso,
            "ttl_seconds": effective_ttl,
        }

        with self._lock:
            self._sessions[token_hash] = record
            self.save()

        return raw_token, dict(record)

    def verify_token(self, raw_token: Optional[str]) -> Tuple[Optional[str], Optional[dict]]:
        """
        Verifies a raw bearer/cookie token against the server-side hashed store.
        Returns `(token_hash, session_record)` or `(None, None)`.
        """
        if not raw_token or not isinstance(raw_token, str):
            return None, None
        token_hash = hash_token(raw_token)
        now = time.time()

        with self._lock:
            if token_hash in self._revoked:
                return None, None
            sess = self._sessions.get(token_hash)
            if not sess:
                return None, None
            if now >= sess.get("expires", 0):
                del self._sessions[token_hash]
                self.save()
                return None, None
            if self.idle_timeout_seconds > 0:
                last_seen = sess.get("last_seen", sess.get("created_ts", now))
                if (now - last_seen) > self.idle_timeout_seconds:
                    del self._sessions[token_hash]
                    self.save()
                    return None, None
                sess["last_seen"] = now
            return token_hash, dict(sess)

    def revoke_token(self, raw_token: str) -> bool:
        """Revokes a session by its raw token (used during logout)."""
        if not raw_token:
            return False
        token_hash = hash_token(raw_token)
        return self._revoke_hash(token_hash)

    def revoke_hash(self, token_hash: str) -> bool:
        return self._revoke_hash(token_hash)

    def _revoke_hash(self, token_hash: str) -> bool:
        with self._lock:
            sess = self._sessions.pop(token_hash, None)
            if sess is None:
                return False
            self._revoked[token_hash] = max(sess.get("expires", time.time() + 60), time.time() + 60)
            self.save()
            return True

    def revoke_by_id(self, token_id: str, username: Optional[str] = None) -> bool:
        """Revokes an active token by its non-secret `token_id`."""
        with self._lock:
            for thash, sess in list(self._sessions.items()):
                if sess.get("token_id") == token_id:
                    if username is not None and sess.get("username") != username:
                        return False
                    return self._revoke_hash(thash)
            return False

    def revoke_user_tokens(self, username: str) -> int:
        """Revokes ALL active tokens belonging to `username`."""
        revoked_count = 0
        with self._lock:
            for thash, sess in list(self._sessions.items()):
                if sess.get("username") == username:
                    if self._revoke_hash(thash):
                        revoked_count += 1
        return revoked_count

    def list_sessions(self, username: Optional[str] = None) -> List[dict]:
        """Returns safe metadata for active sessions (never exposes raw tokens or hashes)."""
        with self._lock:
            self._prune_locked()
            results = []
            for sess in self._sessions.values():
                if username is not None and sess.get("username") != username:
                    continue
                results.append({
                    "token_id": sess.get("token_id"),
                    "username": sess.get("username"),
                    "role": sess.get("role"),
                    "label": sess.get("label", "web-session"),
                    "client_ip": sess.get("client_ip", ""),
                    "created_at": sess.get("created_at"),
                    "expires_at": sess.get("expires_at"),
                    "ttl_seconds": sess.get("ttl_seconds", self.ttl_seconds),
                })
            return results
