# Panoptext.Q

**Post-Quantum Cryptographic Audit & Network Visibility Platform**  
Licensed under the **Apache License 2.0** ([LICENSE](LICENSE))

Panoptext.Q is a self-hosted cryptographic visibility and post-quantum readiness platform. It audits TLS endpoints, SSH services, non-TLS network ports, Certificate Transparency (CT) logs, and BGP routing anomalies against both classical weaknesses and future **Cryptanalytically Relevant Quantum Computer (CRQC)** / **Harvest Now, Decrypt Later (HNDL)** threats, exporting standards-compliant **CycloneDX 1.6 CBOM** and structured **PDF audit reports**.

---

## Table of Contents

1. [Key Capabilities](#key-capabilities)
2. [System Architecture](#system-architecture)
3. [Dual-Axis Cryptographic Scoring Model](#dual-axis-cryptographic-scoring-model)
4. [Automated Installation (install.sh)](#automated-installation-installsh)
5. [Manual and Development Setup](#manual-and-development-setup)
6. [Platform Usage Guide](#platform-usage-guide)
7. [Security Profiles, Certificates, mTLS, and KEK Providers](#security-profiles-certificates-mtls-and-kek-providers)
8. [Environment Variables Reference](#environment-variables-reference)
9. [Testing, Secret Scanning, and Reproducible Releases](#testing-secret-scanning-and-reproducible-releases)
10. [Security Policy and License](#security-policy-and-license)

---

## Key Capabilities

- **Dual-Axis Cryptographic Risk Engine:** Separates *Classical Security* and *Quantum / Cryptanalysis Risk* into independent axes without averaging, aligned with NSA CNSA 2.0 and Cloudflare RSA-2048 guidance.
- **Active Multi-Protocol Probing & DPI:** Inspects TLS 1.3/1.2/1.1/1.0 negotiation, hybrid post-quantum key exchange (`X25519MLKEM768`, `SecP384r1MLKEM1024`), `TLS_FALLBACK_SCSV` (RFC 7507), load-balancer node divergence, and non-TLS service signatures (SSH, HTTP, DNS, SMB, etc.).
- **Automated Scan Tasks & Passive Sniffing:** Supports on-demand, scheduled, and continuous passive packet capture modes, with mutually exclusive **Manual IP Block / CIDR** or **Network Topology Segment** targeting.
- **HNDL Signal Correlation (CT + BGP):** Monitors Certificate Transparency logs for unauthorized CAs and RIPE RIS Live BGP updates for RPKI-invalid subprefix hijacks correlated against classical CBOM assets.
- **Multi-Provider LLM Reporting (14 Engines):** Integrates with cloud flagship APIs (Gemini, OpenAI, Anthropic Claude, Azure OpenAI, xAI Grok), open-weight cloud APIs (DeepSeek, Mistral, Groq, Cohere, Perplexity, Together, OpenRouter), and local/air-gapped engines (Ollama, vLLM / LM Studio / LocalAI). Deterministic verdicts and severity scores are never delegated to or modified by the LLM.
- **Reporting & Exports:** Exports single-finding and full-inventory color-coded PDF reports with custom branding, plus CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON.
- **Fail-Closed Security Defaults:** Mandatory TLS 1.3, mandatory `libsodium` Argon2id (zero PBKDF2 fallback), short-lived SHA-256 hashed revocable tokens, isolated `0600` Master KEK, and zero pre-shipped secrets or sample customer data.

---

## System Architecture

```mermaid
flowchart TB
    Browser["Web Console / API Client (TLS 1.3 + Hybrid PQC KEX)"]
    HTTP["Threaded HTTPS Server (server.py)"]
    Auth["Auth & Session Layer\n(libsodium Argon2id + token_manager.py)"]
    TLS["TLS & PKI Layer\n(crypto_profiles.py + cert_manager.py + mldsa_ca.py)"]
    KMS["Envelope Encryption & KEK\n(kek_providers.py: File / Env / Plugin)"]

    Scanner["Active Network & DPI Scanner\n(TLS 1.3/1.2/1.1/1.0, SCSV, LB Audit)"]
    Risk["Dual-Axis Risk Engine\n(crypto_risk_model.py)"]
    Tasks["Task Scheduler & Passive Sniffer\n(Manual CIDR or Network Topology)"]
    CT["CT Log Monitor\n(ct_monitor.py)"]
    BGP["BGP Anomaly Monitor\n(bgp_monitor.py)"]
    LLM["Multi-Provider LLM Engine\n(llm_providers.py — 14 Providers)"]
    Exports["Report & Telemetry Outputs\n(PDF Generator, CycloneDX 1.6 CBOM, Syslog/SIEM)"]

    Browser -->|HTTPS / Optional ML-DSA mTLS| TLS
    TLS --> HTTP
    HTTP --> Auth
    HTTP --> KMS
    HTTP --> Scanner
    HTTP --> Tasks
    HTTP --> CT
    HTTP --> BGP
    Scanner --> Risk
    Tasks --> Scanner
    Risk --> Exports
    Risk --> LLM
    LLM --> Exports
    CT --> Exports
    BGP --> Exports
```

### Core Modules

| Module | Responsibility |
| --- | --- |
| [server.py](server.py) | Embedded web UI, REST API handler, TLS/DPI active scanner, task scheduler, passive sniffer, PDF generator, CycloneDX 1.6 CBOM exporter, and Syslog forwarder. |
| [crypto_profiles.py](crypto_profiles.py) | Generates OpenSSL 3.5+ configuration for `default`, `strict-pq`, and `cnsa2` profiles; parses ClientHello offers and logs classical KEX fallbacks (`TLS_CLASSICAL_FALLBACK`). |
| [crypto_risk_model.py](crypto_risk_model.py) | Dual-axis cryptographic scoring engine separating Classical Security, Quantum Risk, Key Exchange (KEX), and Signature / Identity (PKI). |
| [cert_manager.py](cert_manager.py) | Manages server TLS certificates (`self-signed` ECDSA P-384 `ecdsa-with-SHA384`, `custom-ca`, `acme`, and `ml-dsa`). |
| [mldsa_ca.py](mldsa_ca.py) | OpenSSL 3.5 native FIPS 204 (`ML-DSA-44/65/87`) internal Root CA, server/agent certificate issuance, CRL revocation, and mTLS verification. |
| [kek_providers.py](kek_providers.py) | Abstract `KEKProvider` interface with `FileKEKProvider` (`0600` keyfile with versioned rotation history), `EnvKEKProvider`, and enterprise plugin registry (`vault`, `pkcs11`, `cloud-kms`). |
| [token_manager.py](token_manager.py) | Short-lived, configurable TTL + idle timeout session/API tokens stored as SHA-256 digests (`0600`) with single and bulk revocation. |
| [llm_providers.py](llm_providers.py) | Zero-dependency multi-provider LLM client supporting 14 cloud and on-premise providers with strict JSON extraction and deterministic guardrails. |
| [ct_monitor.py](ct_monitor.py) | Real-time Certificate Transparency log monitor (CertStream / crt.sh fallback), authorized CA validation, CDN exemption, and CBOM correlation. |
| [bgp_monitor.py](bgp_monitor.py) | RIPE RIS Live BGP anomaly monitor, RPKI validation, tiered Dwell Time vs. Fast-Track hijack alerting, and Shadow IT triage queue. |

---

## Dual-Axis Cryptographic Scoring Model

Panoptext.Q evaluates every cryptographic finding across independent axes so classical strength never masks quantum exposure and vice versa:

| Rule | Policy Enforcement |
| --- | --- |
| **RSA-2048 Classification** | RSA-2048 is never rated safe or green on any axis. It is labeled `Legacy Classical Margin` (~112-bit) on the Classical axis and `Shor-Vulnerable` on the Quantum/Signature axes. |
| **No Axis Averaging** | Classical Security (`0–100`) and Quantum / Cryptanalysis Risk (`0–100`) are computed, stored, and rendered independently in the UI, detail modal, CBOM, and PDF reports. |
| **Static `TLS_RSA_*` (No PFS)** | Any static RSA key transport cipher (primary or downgrade fallback) is placed in the highest `CRITICAL` crimson band (`100/100`) due to retroactive HNDL exposure. |
| **KEX vs. Signature Separation** | Key Exchange (`ECDHE`, `X25519MLKEM768`, static RSA) and Certificate Signature / Identity (`RSA`, `ECDSA`, `ML-DSA`) are scored and displayed in separate columns and breakdown cards. |
| **RSA and ECC Quantum Parity** | On the Quantum axis, classical RSA (2048/3072/4096) and classical ECC (P-256/P-384/Ed25519) receive identical Shor risk scores (`40`, `DANGER`). ECC receives no quantum advantage over RSA. |
| **Hybrid PQ KEX Behavior** | Enabling `X25519MLKEM768` or `SecP384r1MLKEM1024` turns the **KEX** axis green (`SECURE`, `0`), while a classical RSA/ECDSA certificate keeps the **Signature / Identity** axis open (`DANGER`) until migrated to FIPS 204/205 (`ML-DSA` / `SLH-DSA`). |

---

## Automated Installation (`install.sh`)

### Requirements

- **OS:** 64-bit Linux (Debian/Ubuntu, RHEL/Rocky/AlmaLinux, Fedora, Arch, openSUSE)
- **Python:** Python 3.10+ (tested on Python 3.14)
- **OpenSSL:** OpenSSL 3.5+ (for native FIPS 203 ML-KEM and FIPS 204 ML-DSA)
- **libsodium:** Mandatory (`libsodium23` / `libsodium`) for RFC 9106 Argon2id password hashing
- **Python Package:** `cryptography>=42.0.0` (installed automatically via OS package or isolated `.venv`)

### Option A: Clone and Install (Recommended)

```bash
git clone https://github.com/muduran-lgtm/panoptext-q.git
cd panoptext-q
sudo bash install.sh
```

### Option B: Single-Command Remote Bootstrap

```bash
curl -fsSL https://raw.githubusercontent.com/muduran-lgtm/panoptext-q/main/install.sh | sudo bash
```

### What `install.sh` Does Automatically

1. Detects the OS package manager (`apt`, `dnf`, `yum`, `pacman`, `zypper`) and installs `python3`, `python3-pip`, `python3-venv`, `python3-cryptography`, `libsodium`, `openssl`, `ca-certificates`, `curl`, `git`, and `iputils-ping`.
2. Verifies Python 3.10+, OpenSSL PQ capability, and mandatory `libsodium` Argon2id initialization (fails closed if `libsodium` is unavailable).
3. Copies all platform modules to `/opt/panoptextq` (or `--prefix <dir>`) and falls back to an isolated `.venv` if `python3-cryptography` is not provided by the OS.
4. Generates the OpenSSL PQC configuration (`openssl_pqc.cnf`) for the selected TLS profile.
5. Seeds factory-clean empty configuration files from `default_configs/` (LLM disabled with zero keys, empty scan tasks, empty network topology, BGP/CT/Syslog disabled).
6. Generates a fresh 256-bit Master KEK (`kms_master.kek`, `0600`), a random initial `admin` password hashed with Argon2id, and an ECDSA P-384 (`ecdsa-with-SHA384`) server certificate (`key.pem`, `0600`).
7. Installs, enables, and starts the hardened `systemd` unit (`panoptextq.service`) and performs a live HTTPS health check.

### Installer Options

| Flag | Default | Description |
| --- | --- | --- |
| `--prefix <dir>` | `/opt/panoptextq` | Target installation directory (`~/.local/share/panoptextq` with `--user`). |
| `--user` | `false` | Rootless installation using `systemd --user`. |
| `--port <port>` | `8443` | HTTPS listening port. |
| `--admin-pass <pass>` | Auto-generated | Initial `admin` password (securely generated and printed once if omitted). |
| `--profile <name>` | `default` | TLS profile: `default`, `strict-pq`, or `cnsa2`. |
| `--cert-source <src>` | `self-signed` | Certificate source: `self-signed`, `custom-ca`, `acme`, or `ml-dsa`. |
| `--kek-provider <type>` | `file` | Master KEK backend: `file` or `env`. |
| `--mtls <mode>` | `off` | Agent/API mTLS mode: `off`, `optional`, or `required`. |
| `--token-ttl <sec>` | `3600` | Session/API token lifetime in seconds. |
| `--skip-deps` | `false` | Skip OS package manager dependency installation. |

Example with custom flags:

```bash
sudo bash install.sh \
  --port 8443 \
  --profile default \
  --cert-source self-signed \
  --kek-provider file \
  --token-ttl 3600
```

### Uninstall

```bash
sudo bash /opt/panoptextq/uninstall.sh
```

---

## Manual and Development Setup

```bash
git clone https://github.com/muduran-lgtm/panoptext-q.git
cd panoptext-q

# Enable local pre-commit secret scanning hook
git config core.hooksPath .githooks

# Optional: customize runtime settings
cp .env.example .env
chmod 600 .env

# Install Python dependency if not installed via OS packages
pip install -r requirements.txt

# Run locally (auto-generates first-run cert, KEK, and initial admin password)
python3 server.py
```

Open `https://localhost:8443` in your browser and sign in with `admin` and the generated password printed to the terminal (or journal logs via `journalctl -u panoptextq.service -n 50`).

---

## Platform Usage Guide

### 1. Authentication and Sessions
- Sign in on the HTTPS login screen using `admin` and the initial password created during setup.
- Immediately rotate the default password via the top-right user menu (**Change Password**) or **Settings → User Management**.
- Sessions expire automatically after `PANOPTEXTQ_TOKEN_TTL_SECONDS` (default `3600s`) or idle timeout (`1800s`). Active tokens can be revoked individually or in bulk via `/api/tokens/revoke` and `/api/tokens/revoke-all`.

### 2. Dashboard (Control Panel)
- **Real-Time Network Target Scan (Live Socket):** Enter any `hostname`, `hostname:port`, or `IP:port` (for example `example.com:443` or `198.51.100.10:8443`) to execute a live multi-protocol TLS/DPI probe.
- **Findings Table:** Displays each scanned asset with separate **Classical Security**, **Quantum Risk**, **Key Exchange (KEX)**, and **Signature / Identity (PKI)** indicators alongside protocol fallback and load-balancer consistency badges.
- **Inspect Finding Modal:** Click **Inspect** on any row to review the full dual-axis score breakdown, negotiated cipher/group, certificate details, active fallback probe matrix, load-balancer node audit, and optional AI analyst briefing.
- **Exports:**
  - Click **Download This Finding as PDF** at the bottom of the inspection modal to export a single color-coded finding PDF.
  - Use the dashboard toolbar to export the full inventory as a branded **PDF Report** or **CycloneDX 1.6 CBOM (JSON)**.

### 3. Scan Tasks (Automated Scanning & Passive Capture)
Navigate to **Menu → Scan Tasks**:
- **Mutually Exclusive Target Source:** Choose exactly one source per task:
  - **Manual IP Block / CIDR:** Enter an IP address, comma-separated targets, or CIDR range (e.g., `192.0.2.0/28`).
  - **Network Topology Segment:** Select a pre-defined segment from **Settings → Network Topology**. If the segment's CIDR is updated later, the task automatically resolves the latest CIDR at run time.
- **Port Ranges & Scheduling:** Specify single ports, comma-separated lists, or ranges (e.g., `443, 8443` or `1:65000`), and choose Manual, Run Once, or periodic schedules (5 min / 15 min / hourly / daily).
- **Passive Packet Sniffing:** Toggle Passive Sniffing to convert a task into an On/Off continuous capture listener that correlates observed TLS handshakes against Network Topology segments.
- **Task Controls:** Start, pause/resume from the last checkpoint, stop, edit (including switching between Manual CIDR and Network Topology), inspect live progress, or delete tasks.

### 4. HNDL Signal Monitor (Certificate Transparency)
Navigate to **Menu → HNDL Signal Monitor** (configure under **Settings → CT Log & Signal Settings**):
- Add enterprise domains and wildcard patterns to monitor, define authorized Certificate Authorities, and configure trusted CDN exemptions.
- Flags unauthorized CA issuances and correlates them with quantum-vulnerable assets in the CBOM inventory.

### 5. BGP Route & Hijack Monitor
Navigate to **Menu → BGP Route Monitor** (configure under **Settings → BGP & Prefix Settings**):
- Register enterprise IP prefixes, expected origin ASNs, and ROA states.
- Evaluates RIPE RIS Live announcements with RPKI-invalid Fast-Track alerting, operational Dwell Time observation windows, trusted CDN Anycast exemptions, and a dedicated Shadow IT queue for unmapped prefixes.

### 6. Settings Modules

- **User Settings:** Create/delete RBAC accounts (`System Administrator`, `Security Analyst`, `Auditor`) backed by `libsodium` Argon2id.
- **KMS / HSM & PQC Management:** Inspect active Master KEK provider/key ID, trigger zero-downtime Master KEK rotation, and review envelope encryption metadata.
- **Network Topology:** Define enterprise LAN, DMZ, Data Center, and OT/SCADA CIDR segments for asset tagging, passive sniffing, and Scan Task targeting.
- **LLM Integration (14 Providers):** Disabled by default with zero pre-configured keys. Select any provider below, pick a preset or enter a custom model ID, test connectivity, and configure RPM/concurrency rate limits and custom analyst prompt templates. Keys are stored per provider in `llm_config.json` (`0600`) and never overwrite other providers.

| Category | Supported Providers | API Key Required |
| --- | --- | --- |
| **Cloud Flagship** | Google Gemini, OpenAI (GPT-4.1 / GPT-4o / o3 / o4), Anthropic Claude, Azure OpenAI Service, xAI Grok | Yes |
| **Open-Weight & Fast Cloud** | DeepSeek, Mistral AI, Groq (LPU), Cohere (v2), Perplexity (Sonar), Together AI, OpenRouter (300+ models) | Yes |
| **Local / On-Premise / Air-Gapped** | Ollama (`/api/chat`), OpenAI-Compatible (vLLM, LM Studio, LocalAI, llama.cpp, LiteLLM, corporate gateways) | Optional (not required locally) |

- **Syslog Integration:** Configure one or more UDP/TCP RFC 3164 SIEM targets for real-time audit, auth, scan, CT, and BGP event forwarding.
- **PDF Report Template:** Customize organization name, report title/subtitle, classification banner, corporate primary color, custom logo upload, section visibility toggles, footer text, and legal disclaimer with live preview.

---

## Security Profiles, Certificates, mTLS, and KEK Providers

### TLS Security Profiles (`PANOPTEXTQ_TLS_PROFILE`)

| Profile | Key Exchange Groups | TLS 1.3 Ciphersuites | Classical Fallback |
| --- | --- | --- | --- |
| `default` | `X25519MLKEM768:SecP384r1MLKEM1024:X25519:secp384r1:secp256r1` | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` | Allowed and logged (`TLS_CLASSICAL_FALLBACK`) |
| `strict-pq` | `X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:MLKEM1024:MLKEM768` | `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256` | Rejected at TLS layer |
| `cnsa2` | `MLKEM1024:SecP384r1MLKEM1024` | `TLS_AES_256_GCM_SHA384` | Rejected at TLS layer |

### Certificate Sources (`PANOPTEXTQ_CERT_SOURCE`)
1. `self-signed` (default): Auto-generates ECDSA P-384 (`ecdsa-with-SHA384`) on first run.
2. `custom-ca`: Uses `PANOPTEXTQ_CERT_FILE`, `PANOPTEXTQ_KEY_FILE`, and optional `PANOPTEXTQ_CA_FILE`.
3. `acme`: Provisions via `certbot` or `acme.sh`:
   ```bash
   python3 cert_manager.py provision --source acme --domain audit.example.invalid --email sec@example.invalid
   ```
4. `ml-dsa`: Uses the built-in OpenSSL 3.5 FIPS 204 internal CA (`mldsa_ca.py`).

### Optional ML-DSA Internal CA & Agent/API mTLS

```bash
# 1. Initialize internal ML-DSA-65 (or ML-DSA-87 for CNSA 2.0) Root CA
python3 mldsa_ca.py init-ca --ca-dir ./ca --alg ML-DSA-65

# 2. Issue an ML-DSA TLS server certificate
python3 mldsa_ca.py issue-server --ca-dir ./ca --cn panoptextq.local --san DNS:localhost,IP:127.0.0.1 --out-dir ./certs

# 3. Issue an ML-DSA client certificate for an Agent / API consumer
python3 mldsa_ca.py issue-agent --ca-dir ./ca --agent-id sensor-01 --out-dir ./certs

# 4. Run with ML-DSA server certificate and required mTLS
PANOPTEXTQ_CERT_SOURCE=ml-dsa \
PANOPTEXTQ_MTLS_MODE=required \
PANOPTEXTQ_MTLS_CA_FILE=./ca/mldsa-ca.crt \
python3 server.py
```

### KEK Providers (`PANOPTEXTQ_KEK_PROVIDER`)
- `file` (default): Stores a 256-bit Master KEK in an isolated `0600` file (`PANOPTEXTQ_KEK_FILE`, default `kms_master.kek`) with versioned rotation history.
- `env`: Reads a 32-byte base64 or 64-character hex key from `PANOPTEXTQ_MASTER_KEK` without writing key material to disk.
- Enterprise adapters (`vault`, `pkcs11`, `cloud-kms`) can be registered via `kek_providers.register_kek_provider(...)`.

---

## Environment Variables Reference

See [.env.example](.env.example) for the complete template:

| Variable | Default | Description |
| --- | --- | --- |
| `PANOPTEXTQ_HOST` | `0.0.0.0` | Listening bind address. |
| `PANOPTEXTQ_PORT` | `8443` | HTTPS port. |
| `PANOPTEXTQ_TLS_PROFILE` | `default` | TLS profile (`default`, `strict-pq`, `cnsa2`). |
| `PANOPTEXTQ_CERT_SOURCE` | `self-signed` | Certificate source (`self-signed`, `custom-ca`, `acme`, `ml-dsa`). |
| `PANOPTEXTQ_KEK_PROVIDER` | `file` | KEK backend (`file`, `env`, or registered plugin). |
| `PANOPTEXTQ_KEK_FILE` | `kms_master.kek` | Path to `0600` Master KEK file when using `file` provider. |
| `PANOPTEXTQ_MASTER_KEK` | *(unset)* | 256-bit hex/base64 Master KEK when using `env` provider. |
| `PANOPTEXTQ_MTLS_MODE` | `off` | Agent/API mTLS enforcement (`off`, `optional`, `required`). |
| `PANOPTEXTQ_TOKEN_TTL_SECONDS` | `3600` | Session/API token lifetime (seconds). |
| `PANOPTEXTQ_TOKEN_IDLE_SECONDS` | `1800` | Session/API idle timeout (seconds). |
| `PANOPTEXTQ_ADMIN_PASSWORD` | *(auto-generated)* | Initial first-run `admin` password. |
| `PANOPTEXTQ_MAX_BODY_BYTES` | `2097152` | Maximum allowed HTTP POST body size in bytes. |

---

## Testing, Secret Scanning, and Reproducible Releases

```bash
# Run full unit, dual-axis scoring, LLM provider, and security hardening test suite
python3 -m unittest discover -s . -p "test_*.py" -v

# Run repository-wide secret & leak scanner
python3 scripts/secret_scan.py --all

# Verify OpenSSL and libsodium versions and security advisory links
python3 scripts/check_crypto_deps.py

# Build bit-for-bit reproducible release archive + CycloneDX 1.6 SBOM & CBOM + SHA256SUMS
SOURCE_DATE_EPOCH=1767225600 python3 scripts/release_build.py --version 1.0.0 --verify-reproducible
```

---

## Security Policy and License

- **Vulnerability Reporting:** See [SECURITY.md](SECURITY.md)
- **Threat Model:** See [THREAT_MODEL.md](THREAT_MODEL.md)
- **License:** Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE)
