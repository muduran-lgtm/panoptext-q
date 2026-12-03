# Security Policy — Panoptext.Q

## Reporting a Vulnerability

**Please do NOT report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Use one of the following private channels:
1. **GitHub Private Vulnerability Reporting (Preferred):** Navigate to the repository's **Security -> Advisories -> Report a vulnerability** page.
2. **Encrypted Email:** Send details to `security@panoptext.example.invalid` (replace with the project's live security mailbox prior to publication), encrypted with the maintainers' PGP key published in the release artifacts.

### What to Include
- Description of the vulnerability and affected component (TLS profile, KEK provider, Argon2id auth, token manager, ML-DSA CA, scanner, CT/BGP monitor)
- Exact version / commit hash, OpenSSL version, and `libsodium` version
- Minimal proof-of-concept or reproduction steps
- Impact assessment (e.g., downgrade to classical KEX, key disclosure, token replay, auth bypass)

### Coordinated Disclosure Timeline
- **Acknowledgement:** Within 48 hours
- **Triage & Severity Classification (CVSS 3.1 / 4.0):** Within 5 business days
- **Patch & Security Advisory:** Target 14–30 days for critical/high issues; coordinated CVE assignment prior to public disclosure

---

## Supported Versions

| Version | Supported | Notes |
| --- | --- | --- |
| `2.3.x` (Open Source Release) | Yes | Active security updates, OpenSSL 3.5+ ML-KEM/ML-DSA, mandatory libsodium |
| `< 2.3.0` | No | Pre-release internal builds; upgrade and rotate all keys |

---

## Post-Release Key & Credential Hygiene

Anyone running pre-release development or test builds MUST treat all locally generated credentials as compromised and regenerate them after installing a signed release:
1. Delete and regenerate TLS private keys and certificates (`key.pem`, `cert.pem`, internal CA keys).
2. Rotate the 256-bit Master KEK (`kms_master.kek` or `PANOPTEXTQ_MASTER_KEK`) and re-encrypt any stored envelopes.
3. Rotate all user passwords (hashed with mandatory `libsodium` Argon2id).
4. Invalidate all existing session tokens (`sessions.json`) and API keys (LLM provider keys, Keygen credentials).

---

## Release Integrity Verification

Official releases are published with:
- Deterministic, reproducible `.tar.gz` and `.zip` archives (`SOURCE_DATE_EPOCH`)
- `SHA256SUMS` checksum manifest
- **CycloneDX 1.6 SBOM** (`panoptextq-<ver>-sbom.cdx.json`)
- **CycloneDX 1.6 CBOM** (`panoptextq-<ver>-cbom.cdx.json`)
- Cryptographic signatures via **Sigstore Cosign** (`*.bundle` / `*.sig`) and/or **GPG** (`*.asc`)

Verify a release before deployment:
```bash
sha256sum -c SHA256SUMS
# Cosign verification (keyless OIDC)
cosign verify-blob --bundle SHA256SUMS.bundle SHA256SUMS
# Or GPG verification
gpg --verify SHA256SUMS.asc SHA256SUMS
```

---

## Cryptographic Dependency Advisories

Panoptext.Q delegates all cryptographic primitives to **OpenSSL 3.5+** and **libsodium** (plus Python `cryptography`). Maintainers and operators MUST monitor upstream security advisories:
- **OpenSSL Security Advisories:** https://openssl-library.org/news/secadv/
- **libsodium Releases & Security Notes:** https://github.com/jedisct1/libsodium/releases
- **pyca/cryptography Advisories:** https://github.com/pyca/cryptography/security/advisories

Run `python3 scripts/check_crypto_deps.py` to inspect installed versions and verify PQC algorithm availability.

---

## GitHub Repository Hardening Checklist (Maintainers)

Before opening the repository publicly, verify in GitHub Settings:
- [ ] **Secret scanning** enabled + **Push protection** enabled
- [ ] **Dependabot alerts** and **Dependabot security updates** enabled (`.github/dependabot.yml`)
- [ ] **Branch protection** enabled on `main`:
  - Require pull request before merging (at least 1 approving review)
  - Require status checks to pass (`CI / secret-scan-and-tests`)
  - Require signed commits
  - Disallow force-pushes and branch deletions
- [ ] **Private vulnerability reporting** enabled under Security settings

---

## Independent Cryptographic Audit & OSTIF Readiness

Panoptext.Q is structured to support an independent cryptographic review (e.g., via **OSTIF — Open Source Technology Improvement Fund** or accredited third-party security auditors). Primary audit scope:
1. `crypto_profiles.py` — OpenSSL 3.5 profile generation, ClientHello parser, classical fallback detection
2. `kek_providers.py` & `KMSHSMManager` — Envelope encryption (AES-256-GCM DEK wrapping), KEK isolation & rotation
3. `token_manager.py` — 256-bit token generation, SHA-256 server-side storage, idle/absolute expiry, revocation
4. `cert_manager.py` & `mldsa_ca.py` — ECDSA-P384/SHA-384 generation, ACME hooks, FIPS 204 ML-DSA CA & mTLS verification
5. `Argon2idHasher` (`server.py`) — Mandatory `libsodium` FFI binding and fail-closed startup
