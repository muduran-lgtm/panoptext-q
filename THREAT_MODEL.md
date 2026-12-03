# Threat Model — Panoptext.Q

## 1. System Overview & Security Objectives

Panoptext.Q is a post-quantum cryptographic audit and network visibility platform. Its core security objectives are:
1. **Confidentiality against HNDL / CRQC:** Protect management plane, agent telemetry, and API traffic with TLS 1.3 and NIST FIPS 203 ML-KEM hybrid/pure key exchange.
2. **Authenticity & Integrity:** Enforce strong certificate signatures (`ecdsa-with-SHA384` or FIPS 204 `ML-DSA-65/87`), optional Agent/API mutual TLS (mTLS), and signed reproducible releases.
3. **Fail-Closed Cryptography:** Reject missing `libsodium`, weak TLS protocols (`< TLS 1.3`), classical-only handshakes under `strict-pq`/`cnsa2`, and unverified custom-CA or mTLS configurations.
4. **Minimal Blast Radius on Compromise:** Store passwords as Argon2id hashes, tokens as short-lived SHA-256 digests with revocation, and Master KEKs isolated from operational metadata (`0600` keyfile or memory-only env var / external KMS plugin).

---

## 2. Assets & Trust Boundaries

### Protected Assets
- **A1:** TLS server private key (`key.pem` or ML-DSA server key) and optional ML-DSA Root CA key (`ca/mldsa-ca.key`)
- **A2:** 256-bit Master KEK (`kms_master.kek` or `PANOPTEXTQ_MASTER_KEK`) and DEK-wrapped envelopes
- **A3:** User credential store (`users.json` — Argon2id hashes)
- **A4:** Active session/API tokens (`sessions.json` — SHA-256 hashes + revocation table)
- **A5:** Network inventory, CBOM exports, CT/BGP telemetry, and optional LLM API key

### Trust Boundaries
- **TB1 (Network -> Panoptext.Q HTTPS Listener):** Untrusted or partially trusted enterprise/operator networks terminating at TLS 1.3 + optional mTLS.
- **TB2 (Panoptext.Q Scanner -> External/Internal Targets):** Outbound TLS probes, CT log feeds, and RIPE RIS BGP streams (untrusted peer data parsed defensively).
- **TB3 (Application Process -> Host Filesystem / KEK Provider):** Separation of application state (`kms_vault.json`, `sessions.json`) from raw key material (`kms_master.kek` `0600` or `EnvKEKProvider` / external HSM).
- **TB4 (Source Repository -> Build & Release Pipeline):** Separation of clean Apache-2.0 source code from deployment secrets, enforced by `.gitignore`, pre-commit secret scanning, CI, reproducible builds, and Cosign/GPG release signatures.

---

## 3. Adversary Model

| Adversary | Capabilities | Primary Goal |
| --- | --- | --- |
| **Passive HNDL Collector** | Records encrypted TLS traffic today; acquires CRQC in the future | Decrypt recorded management/audit sessions retroactively |
| **Active Network MitM** | Drops/modifies packets, strips PQ groups, performs BGP hijack or rogue CA issuance | Downgrade TLS to classical KEX, impersonate server or agent |
| **Compromised Read-Only Host / Backup Leak** | Reads `sessions.json`, `users.json`, or `kms_vault.json` from disk/backups | Replay session tokens, crack passwords, unwrap encrypted data |
| **Stolen Bearer / Session Token** | Obtains an active cookie or API token via XSS, proxy log, or endpoint compromise | Persistent unauthorized API access |
| **Supply Chain / Repo Leak** | Inspects git history or tampers with release tarballs | Harvest committed keys/tokens or backdoor deployments |

---

## 4. STRIDE Threat Analysis & Mitigations

| Category | Threat | Mitigation in Panoptext.Q | Residual Risk |
| --- | --- | --- | --- |
| **Spoofing** | Classical-only or rogue agent connecting to management/agent API | Optional/required mTLS (`PANOPTEXTQ_MTLS_MODE`) backed by OpenSSL 3.5 **ML-DSA** internal CA (`mldsa_ca.py`) or enterprise CA; CRL revocation support | Operator must enable `mtls=required` and distribute CA cert securely |
| **Spoofing** | Stolen session token replayed indefinitely | Short configurable TTL (default 1h) + idle timeout (30m) + explicit single/bulk revocation + revocation denylist (`token_manager.py`) | Window before detection/revocation (mitigated by short TTL) |
| **Tampering** | TLS downgrade from PQ hybrid to classical KEX | `strict-pq` and `cnsa2` profiles reject classical-only clients at OpenSSL layer; `default` profile inspects ClientHello and logs `TLS_CLASSICAL_FALLBACK` to stderr & SIEM Syslog | In `default` mode, active MitM could still force classical fallback if operators ignore `TLS_CLASSICAL_FALLBACK` alerts |
| **Tampering** | Modified release archive or dependency | Deterministic reproducible builds (`scripts/release_build.py`), CycloneDX 1.6 SBOM & CBOM, Cosign/GPG signing | Users must verify signatures before installing |
| **Repudiation** | Unattributed key rotation, auth events, or classical fallback | Structured audit logs in `kms_vault.json`, Syslog SIEM forwarding (`AUTH_SUCCESS`, `AUTH_FAILURE`, `TOKEN_REVOKED`, `TLS_CLASSICAL_FALLBACK`, `KEY_ROTATION`) | Local log tampering requires forwarding to external WORM SIEM |
| **Information Disclosure** | `sessions.json` read from disk leaks active tokens | Only `SHA-256(token)` digests are stored on disk/in memory (`0600`); legacy plaintext tokens are auto-purged on load | Compromised root user can still read live process memory |
| **Information Disclosure** | `kms_vault.json` backup leaks Master KEK | KEK is decoupled via `KEKProvider` (`kek_providers.py`): `kms_vault.json` never stores `master_kek_b64`; `EnvKEKProvider` keeps KEK off disk entirely; Vault/PKCS#11/Cloud KMS plugins supported | `FileKEKProvider` still relies on host OS `0600` filesystem controls until HSM/KMS plugin is deployed |
| **Information Disclosure** | Offline password cracking if `users.json` leaks | Mandatory `libsodium` RFC 9106 Argon2id (64 MiB memory-hard). Silent fallback to PBKDF2 is removed; fails closed without `libsodium` | Weak user-chosen passwords (mitigated by strong random first-run password) |
| **Information Disclosure** | Secrets committed to Git | Clean history, strict `.gitignore`, pre-commit secret scanner (`.githooks/pre-commit`, `scripts/secret_scan.py`), CI secret scan, GitHub Push Protection | Developers bypassing hooks with `--no-verify` (caught by CI & GitHub Push Protection) |
| **Denial of Service** | Unbounded handshake/API load or slowloris | Socket timeouts on ClientHello peek and outbound probes; LLM rate-limiting/concurrency semaphores | Recommended to deploy behind an enterprise L4/L7 rate-limiting firewall for internet-facing exposure |
| **Elevation of Privilege** | Compromised service modifying OS files | Hardened `systemd` unit (`NoNewPrivileges=true`, `PrivateTmp=true`), non-root `--user` install option | Full sandboxing requires dedicated unprivileged service user |

---

## 5. Out of Scope / Known Limitations

- **Side-channel attacks against host CPU/memory** (relies on constant-time implementations inside OpenSSL 3.5 and `libsodium`).
- **Root compromise of the host OS** (an attacker with root on the Panoptext.Q host can inspect process memory; mitigate by pairing with hardware PKCS#11 HSM / external Vault KEK provider).
- **Browser support for pure ML-DSA certificates:** Mainstream web browsers currently expect ECDSA/RSA certificates for web UI connections; therefore, use `ecdsa-with-SHA384` (with `X25519MLKEM768` KEX) for browser-facing UI and `ML-DSA-65/87` for internal service-to-service and Agent/API mTLS.
