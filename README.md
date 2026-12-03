# Panoptext.Q

**Post-Quantum Cryptographic Audit & Network Visibility Platform**  
Licensed under the **Apache License 2.0** (see [LICENSE](LICENSE)).

Panoptext.Q audits enterprise TLS endpoints, SSH services, Certificate Transparency (CT) logs, and BGP routing anomalies against **Harvest Now, Decrypt Later (HNDL)** and future **Cryptanalytically Relevant Quantum Computer (CRQC)** threats, exporting standards-compliant **CycloneDX 1.6 CBOM** and audit reports.

---

## Cryptographic Security Architecture

Panoptext.Q enforces fail-closed security defaults with zero secrets, keys, or certificates shipped in the repository:

| Control | Implementation |
| --- | --- |
| **TLS Protocol** | Mandatory **TLS 1.3** (`MinProtocol = MaxProtocol = TLSv1.3`). TLS 1.0/1.1/1.2 and static RSA disabled. |
| **TLS Security Profiles** | `default` (Hybrid PQ `X25519MLKEM768` / `SecP384r1MLKEM1024` + **logged** classical fallback), `strict-pq` (PQ-only KEX), `cnsa2` (ML-KEM-1024 / `SecP384r1MLKEM1024` + `TLS_AES_256_GCM_SHA384` + ML-DSA-87 / ECDSA P-384). |
| **Server Certificates** | Generated on first run or install (`ecdsa-with-SHA384` on `secp384r1`); selectable source: `self-signed`, `custom-ca`, `acme` (certbot / acme.sh), or `ml-dsa` (OpenSSL 3.5 FIPS 204 internal CA). |
| **Optional ML-DSA Internal CA & mTLS** | Built-in OpenSSL 3.5 FIPS 204 (`ML-DSA-44/65/87`) internal CA tool ([mldsa_ca.py](mldsa_ca.py)) for server certificates and Agent/API mutual TLS (`PANOPTEXTQ_MTLS_MODE=optional\|required`). |
| **Password KDF** | **Mandatory `libsodium` RFC 9106 Argon2id**. Silent fallback to PBKDF2 is explicitly disabled; startup fails closed if `libsodium` is absent. |
| **Session & API Tokens** | Short, configurable lifetime (`PANOPTEXTQ_TOKEN_TTL_SECONDS`, default `3600`s) + idle timeout; stored **SHA-256 hashed** server-side (`0600`), individually or bulk **revocable** (`/api/tokens/revoke`, `/api/tokens/revoke-all`). |
| **Envelope Encryption & KEK Layer** | Abstract `KEKProvider` interface ([kek_providers.py](kek_providers.py)): built-in `file` (isolated `0600` keyfile auto-generated on first run, key-version rotation history) and `env` (`PANOPTEXTQ_MASTER_KEK`), plus pluggable adapters for HashiCorp Vault, PKCS#11 HSM, and Cloud KMS. |

---

## Requirements

- **OS:** 64-bit Linux (Debian/Ubuntu, RHEL/Rocky/AlmaLinux, Fedora, Arch, openSUSE)
- **Python:** Python 3.10+ (tested on Python 3.14)
- **OpenSSL:** OpenSSL 3.5+ (required for native FIPS 203 ML-KEM and FIPS 204 ML-DSA)
- **libsodium:** Required (`apt install libsodium23` / `dnf install libsodium`)
- **Python package:** `cryptography` (`python3-cryptography`)

---

## Quick Start

### 1. Enable Pre-Commit Secret Scanning (Contributors)

```bash
git config core.hooksPath .githooks
# Optional: if using the pre-commit framework
pre-commit install
```

### 2. Configure Environment (Optional)

Copy [.env.example](.env.example) to `.env` (`chmod 600 .env`) and customize as needed. On first run, Panoptext.Q automatically generates:
- A fresh ECDSA P-384 (`ecdsa-with-SHA384`) certificate and `0600` private key (if `PANOPTEXTQ_CERT_SOURCE=self-signed`)
- A fresh 256-bit Master KEK in `kms_master.kek` (`0600`, if `PANOPTEXTQ_KEK_PROVIDER=file`)
- A random initial `admin` password hashed with `libsodium` Argon2id (printed once to stderr if `PANOPTEXTQ_ADMIN_PASSWORD` is not set)

### 3. Run Locally

```bash
python3 server.py
```

Or install as a hardened `systemd` service:

```bash
sudo ./install.sh --profile default --cert-source self-signed --kek-provider file --token-ttl 3600
```

---

## TLS Security Profiles

Select the profile via `PANOPTEXTQ_TLS_PROFILE` (or `install.sh --profile`):

| Profile | Key Exchange Groups | Ciphersuites | Classical Fallback |
| --- | --- | --- | --- |
| `default` | `X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1:secp256r1` | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` | Allowed & **logged** (`TLS_CLASSICAL_FALLBACK`) |
| `strict-pq` | `X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:MLKEM1024:MLKEM768` | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` | Rejected at TLS layer |
| `cnsa2` | `MLKEM1024:SecP384r1MLKEM1024` | `TLS_AES_256_GCM_SHA384` | Rejected at TLS layer |

---

## Certificate Sources

Configure via `PANOPTEXTQ_CERT_SOURCE`:

1. **`self-signed` (default):** Auto-generates ECDSA P-384 + `ecdsa-with-SHA384` on first run.
2. **`custom-ca`:** Provide `PANOPTEXTQ_CERT_FILE`, `PANOPTEXTQ_KEY_FILE`, and optional `PANOPTEXTQ_CA_FILE`.
3. **`acme`:** Provision with `certbot` or `acme.sh`:
   ```bash
   python3 cert_manager.py provision --source acme --domain audit.example.invalid --email sec@example.invalid
   ```
4. **`ml-dsa`:** Uses the built-in OpenSSL 3.5 ML-DSA internal CA.

### Optional ML-DSA Internal CA & Agent/API mTLS

```bash
# 1. Initialize an internal ML-DSA-65 (or ML-DSA-87 for CNSA 2.0) Root CA
python3 mldsa_ca.py init-ca --ca-dir ./ca --alg ML-DSA-65

# 2. Issue an ML-DSA TLS server certificate
python3 mldsa_ca.py issue-server --ca-dir ./ca --cn panoptextq.local --san DNS:localhost,IP:127.0.0.1 --out-dir ./certs

# 3. Issue an ML-DSA client certificate for an Agent / API consumer
python3 mldsa_ca.py issue-agent --ca-dir ./ca --agent-id sensor-01 --out-dir ./certs

# 4. Run Panoptext.Q with ML-DSA server cert + required Agent mTLS
PANOPTEXTQ_CERT_SOURCE=ml-dsa \
PANOPTEXTQ_MTLS_MODE=required \
PANOPTEXTQ_MTLS_CA_FILE=./ca/mldsa-ca.crt \
python3 server.py
```

---

## KEK Providers

Configure via `PANOPTEXTQ_KEK_PROVIDER`:

- **`file` (default):** Stores 256-bit Master KEK in an isolated `0600` file (`PANOPTEXTQ_KEK_FILE`, default `kms_master.kek`), retaining prior KEK versions so rotated envelopes remain decryptable.
- **`env`:** Supply a 32-byte base64 or 64-char hex key via `PANOPTEXTQ_MASTER_KEK` (no KEK written to disk).
- **Enterprise Plugins:** Register custom adapters for HashiCorp Vault (`vault`), PKCS#11 HSM (`pkcs11`), or Cloud KMS (`cloud-kms`) via `kek_providers.register_kek_provider(...)`.

---

## Testing, Reproducible Releases, SBOM & CBOM

```bash
# Run full unit & security test suite
python3 -m unittest discover -s . -p "test_*.py" -v

# Run secret scanner
python3 scripts/secret_scan.py --all

# Build deterministic, reproducible release archives + CycloneDX 1.6 SBOM & CBOM + SHA256SUMS
SOURCE_DATE_EPOCH=1767225600 python3 scripts/release_build.py --version 2.3.0 --verify-reproducible

# Check OpenSSL & libsodium versions and advisory tracking links
python3 scripts/check_crypto_deps.py
```

---

## Security & Threat Model

- Vulnerability disclosure policy: [SECURITY.md](SECURITY.md)
- Cryptographic threat model & audit scope: [THREAT_MODEL.md](THREAT_MODEL.md)
- License: [LICENSE](LICENSE) (Apache-2.0)
