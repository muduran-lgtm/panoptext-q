#!/usr/bin/env bash
# ==============================================================================
# PANOPTEXT.Q - Automated Full-Stack Installer (install.sh)
# Installs all system/Python/cryptographic prerequisites, configures TLS 1.3 +
# Post-Quantum KEX, initializes a fresh Master KEK & Argon2id admin account,
# and registers the hardened systemd service.
#
# License: Apache-2.0
# Repository: https://github.com/muduran-lgtm/panoptext-q
# ==============================================================================

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${CYAN}${BOLD}PANOPTEXT.Q - Post-Quantum Cryptographic Audit & Network Visibility Platform${NC}"
echo -e "  License: Apache-2.0 | TLS 1.3 + Hybrid PQC KEX + Mandatory libsodium Argon2id\n"

DEFAULT_INSTALL_DIR="/opt/panoptextq"
DEFAULT_REPO_URL="https://github.com/muduran-lgtm/panoptext-q.git"
DEFAULT_BRANCH="main"

INSTALL_DIR=""
USER_MODE=false
PORT=8443
ADMIN_PASS=""
TLS_PROFILE="default"
CERT_SOURCE="self-signed"
KEK_PROVIDER="file"
MTLS_MODE="off"
TOKEN_TTL="3600"
REPO_URL="$DEFAULT_REPO_URL"
REPO_BRANCH="$DEFAULT_BRANCH"
SKIP_DEPS=false
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]:-}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
else
  SCRIPT_DIR="$(pwd)"
fi
TMP_CLONE_DIR=""

cleanup() {
  if [ -n "${TMP_CLONE_DIR:-}" ] && [ -d "$TMP_CLONE_DIR" ]; then
    rm -rf "$TMP_CLONE_DIR"
  fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case $1 in
    --prefix)
      INSTALL_DIR="$2"
      shift 2
      ;;
    --user)
      USER_MODE=true
      shift
      ;;
    --port)
      PORT="$2"
      shift 2
      ;;
    --admin-pass)
      ADMIN_PASS="$2"
      shift 2
      ;;
    --profile)
      TLS_PROFILE="$2"
      shift 2
      ;;
    --cert-source)
      CERT_SOURCE="$2"
      shift 2
      ;;
    --kek-provider)
      KEK_PROVIDER="$2"
      shift 2
      ;;
    --mtls)
      MTLS_MODE="$2"
      shift 2
      ;;
    --token-ttl)
      TOKEN_TTL="$2"
      shift 2
      ;;
    --repo-url)
      REPO_URL="$2"
      shift 2
      ;;
    --branch)
      REPO_BRANCH="$2"
      shift 2
      ;;
    --skip-deps)
      SKIP_DEPS=true
      shift
      ;;
    -h|--help)
      echo "Usage: sudo ./install.sh [OPTIONS]"
      echo ""
      echo "Options:"
      echo "  --prefix <dir>         Target installation directory (Default: /opt/panoptextq)"
      echo "  --user                 Install in user mode (systemd --user) without root"
      echo "  --port <port>          Web UI HTTPS listening port (Default: 8443)"
      echo "  --admin-pass <pass>    Initial 'admin' password (Auto-generated if omitted)"
      echo "  --profile <profile>    TLS profile: default | strict-pq | cnsa2 (Default: default)"
      echo "  --cert-source <source> Certificate source: self-signed | custom-ca | acme | ml-dsa (Default: self-signed)"
      echo "  --kek-provider <type>  KEK provider: file | env (Default: file)"
      echo "  --mtls <mode>          Agent/API mTLS mode: off | optional | required (Default: off)"
      echo "  --token-ttl <seconds>  Session/API token lifetime in seconds (Default: 3600)"
      echo "  --repo-url <url>       Git repository URL for remote bootstrap installs"
      echo "  --branch <name>        Git branch for remote bootstrap installs (Default: main)"
      echo "  --skip-deps            Skip OS package manager installation step"
      echo "  -h, --help             Display this help message"
      exit 0
      ;;
    *)
      echo -e "${RED}[!] Unknown parameter: $1${NC}"
      exit 1
      ;;
  esac
done

case "$TLS_PROFILE" in
  default|strict-pq|cnsa2) ;;
  *) echo -e "${RED}[!] Invalid --profile value: $TLS_PROFILE (default | strict-pq | cnsa2)${NC}"; exit 1 ;;
esac

case "$CERT_SOURCE" in
  self-signed|custom-ca|acme|ml-dsa) ;;
  *) echo -e "${RED}[!] Invalid --cert-source value: $CERT_SOURCE (self-signed | custom-ca | acme | ml-dsa)${NC}"; exit 1 ;;
esac

case "$KEK_PROVIDER" in
  file|env) ;;
  *) echo -e "${RED}[!] Invalid --kek-provider value: $KEK_PROVIDER (file | env)${NC}"; exit 1 ;;
esac

case "$MTLS_MODE" in
  off|optional|required) ;;
  *) echo -e "${RED}[!] Invalid --mtls value: $MTLS_MODE (off | optional | required)${NC}"; exit 1 ;;
esac

if [ "$USER_MODE" = false ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo -e "${RED}[!] ERROR: Root privileges are required for system-wide installation (/opt and /etc/systemd/system).${NC}"
    echo -e "${YELLOW}[*] Run 'sudo ./install.sh' or use './install.sh --user' for user-mode installation.${NC}"
    exit 1
  fi
  if [ -z "$INSTALL_DIR" ]; then
    INSTALL_DIR="$DEFAULT_INSTALL_DIR"
  fi
else
  if [ -z "$INSTALL_DIR" ]; then
    INSTALL_DIR="$HOME/.local/share/panoptextq"
  fi
  echo -e "${BLUE}[*] Installing in user mode: $INSTALL_DIR${NC}"
fi

# ------------------------------------------------------------------------------
# Step 1: OS Package Dependencies & Cryptographic Libraries
# ------------------------------------------------------------------------------
echo -e "${CYAN}[1/8] Installing System Prerequisites and Mandatory Cryptographic Libraries...${NC}"

if [ "$USER_MODE" = false ] && [ "$SKIP_DEPS" = false ]; then
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || true
    apt-get install -y -qq \
      python3 python3-pip python3-venv python3-cryptography \
      openssl ca-certificates curl git tar gzip iputils-ping >/dev/null 2>&1 || true
    apt-get install -y -qq libsodium23 >/dev/null 2>&1 || \
    apt-get install -y -qq libsodium-dev >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q \
      python3 python3-pip python3-cryptography libsodium \
      openssl ca-certificates curl git tar gzip iputils >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q \
      python3 python3-pip python3-cryptography libsodium \
      openssl ca-certificates curl git tar gzip iputils >/dev/null 2>&1 || true
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed \
      python python-pip python-cryptography libsodium \
      openssl ca-certificates curl git tar gzip iputils >/dev/null 2>&1 || true
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive in -y \
      python3 python3-pip python3-cryptography libsodium23 \
      openssl ca-certificates curl git tar gzip iputils >/dev/null 2>&1 || true
  else
    echo -e "${YELLOW}[!] Unsupported package manager; verifying pre-installed dependencies instead.${NC}"
  fi
fi

PYTHON_BIN="$(command -v python3 || true)"
if [ -z "$PYTHON_BIN" ]; then
  echo -e "${RED}[!] ERROR: python3 not found. Python 3.10+ is required.${NC}"
  exit 1
fi

PY_OK=$($PYTHON_BIN -c "import sys; print('OK' if sys.version_info >= (3, 10) else 'OLD')")
PYTHON_VERSION=$($PYTHON_BIN -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')")
if [ "$PY_OK" != "OK" ]; then
  echo -e "${RED}[!] ERROR: Python ${PYTHON_VERSION} detected. Python 3.10+ is required.${NC}"
  exit 1
fi
echo -e "${GREEN}[OK] Python runtime: Python ${PYTHON_VERSION}${NC}"

OPENSSL_BIN="$(command -v openssl || true)"
if [ -z "$OPENSSL_BIN" ]; then
  echo -e "${RED}[!] ERROR: openssl binary not found.${NC}"
  exit 1
fi
OPENSSL_VER="$($OPENSSL_BIN version)"
echo -e "${GREEN}[OK] OpenSSL CLI: ${OPENSSL_VER}${NC}"

# Check OpenSSL Post-Quantum capability (FIPS 203 ML-KEM / FIPS 204 ML-DSA)
if $OPENSSL_BIN list -kem-algorithms 2>/dev/null | grep -qi "ML-KEM\|X25519MLKEM"; then
  echo -e "${GREEN}[OK] Native Post-Quantum KEM (FIPS 203 ML-KEM) detected in OpenSSL.${NC}"
else
  echo -e "${YELLOW}[!] WARNING: Installed OpenSSL does not advertise native ML-KEM (OpenSSL 3.5+ is required for native ML-KEM/ML-DSA).${NC}"
  echo -e "${YELLOW}    The platform will operate with TLS 1.3; upgrade OpenSSL to 3.5+ for full native PQ KEX and ML-DSA CA.${NC}"
fi

# Mandatory libsodium verification — NO silent fallback to PBKDF2
LIBSODIUM_STATUS=$($PYTHON_BIN -c "
import ctypes, ctypes.util
ok = False
paths = [
    ctypes.util.find_library('sodium'),
    '/usr/lib/x86_64-linux-gnu/libsodium.so.23',
    '/usr/lib/x86_64-linux-gnu/libsodium.so.26',
    '/usr/lib/x86_64-linux-gnu/libsodium.so',
    '/usr/lib64/libsodium.so.23',
    '/usr/lib64/libsodium.so.26',
    '/usr/lib/aarch64-linux-gnu/libsodium.so.23',
    '/usr/lib/aarch64-linux-gnu/libsodium.so.26',
    'libsodium.so.23',
    'libsodium.so.26',
    'libsodium.so',
]
for p in paths:
    if not p:
        continue
    try:
        s = ctypes.CDLL(p)
        if hasattr(s, 'sodium_init') and s.sodium_init() >= 0:
            ok = True
            break
    except Exception:
        pass
print('OK' if ok else 'MISSING')
")

if [ "$LIBSODIUM_STATUS" != "OK" ]; then
  echo -e "${RED}[!] CRITICAL ERROR: libsodium not found or failed to initialize.${NC}"
  echo -e "${RED}[!] By security policy, silent fallback to PBKDF2 is disabled.${NC}"
  echo -e "${YELLOW}[*] Install libsodium (e.g., 'apt install libsodium23' or 'dnf install libsodium') and re-run.${NC}"
  exit 1
fi
echo -e "${GREEN}[OK] Mandatory libsodium (RFC 9106 Argon2id) verified.${NC}"

# ------------------------------------------------------------------------------
# Step 2: Locate Source Files (Local Clone or Remote Bootstrap)
# ------------------------------------------------------------------------------
SOURCE_DIR="$SCRIPT_DIR"
if [ ! -f "$SOURCE_DIR/server.py" ]; then
  echo -e "\n${CYAN}[2/8] Fetching Panoptext.Q source from ${REPO_URL} (branch: ${REPO_BRANCH})...${NC}"
  if ! command -v git >/dev/null 2>&1; then
    echo -e "${RED}[!] ERROR: git is required for remote bootstrap installation.${NC}"
    exit 1
  fi
  TMP_CLONE_DIR="$(mktemp -d)"
  git clone --depth 1 --branch "$REPO_BRANCH" "$REPO_URL" "$TMP_CLONE_DIR"
  SOURCE_DIR="$TMP_CLONE_DIR"
else
  echo -e "\n${CYAN}[2/8] Using local Panoptext.Q source directory: ${SOURCE_DIR}${NC}"
fi

# ------------------------------------------------------------------------------
# Step 3: Install Platform Modules & Verify Python 'cryptography' Package
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[3/8] Installing Platform Modules into ${INSTALL_DIR}...${NC}"
mkdir -p "$INSTALL_DIR"

CORE_MODULES=(
  "server.py"
  "crypto_profiles.py"
  "crypto_risk_model.py"
  "kek_providers.py"
  "llm_providers.py"
  "token_manager.py"
  "cert_manager.py"
  "mldsa_ca.py"
  "ct_monitor.py"
  "bgp_monitor.py"
  "license_manager.py"
  "panoptextq.service"
  "requirements.txt"
)

for mod in "${CORE_MODULES[@]}"; do
  if [ -f "$SOURCE_DIR/$mod" ]; then
    cp -f "$SOURCE_DIR/$mod" "$INSTALL_DIR/"
  fi
done

for extra in uninstall.sh LICENSE NOTICE README.md SECURITY.md THREAT_MODEL.md .env.example; do
  if [ -f "$SOURCE_DIR/$extra" ]; then
    cp -f "$SOURCE_DIR/$extra" "$INSTALL_DIR/"
  fi
done

if [ -d "$SOURCE_DIR/default_configs" ]; then
  mkdir -p "$INSTALL_DIR/default_configs"
  cp -rf "$SOURCE_DIR/default_configs/." "$INSTALL_DIR/default_configs/"
fi

chmod +x "$INSTALL_DIR/server.py" "$INSTALL_DIR/cert_manager.py" "$INSTALL_DIR/mldsa_ca.py"
[ -f "$INSTALL_DIR/uninstall.sh" ] && chmod +x "$INSTALL_DIR/uninstall.sh"

# Ensure Python 'cryptography' package is available; fallback to isolated venv if not system-installed
if ! $PYTHON_BIN -c "import cryptography" >/dev/null 2>&1; then
  echo -e "${YELLOW}[*] System python3-cryptography not detected; creating isolated venv at ${INSTALL_DIR}/.venv...${NC}"
  $PYTHON_BIN -m venv "$INSTALL_DIR/.venv"
  "$INSTALL_DIR/.venv/bin/pip" install --quiet --upgrade pip
  if [ -f "$INSTALL_DIR/requirements.txt" ]; then
    "$INSTALL_DIR/.venv/bin/pip" install --quiet -r "$INSTALL_DIR/requirements.txt"
  else
    "$INSTALL_DIR/.venv/bin/pip" install --quiet "cryptography>=42.0.0"
  fi
  PYTHON_BIN="$INSTALL_DIR/.venv/bin/python3"
fi
CRYPTO_VER=$($PYTHON_BIN -c "import cryptography; print(cryptography.__version__)")
echo -e "${GREEN}[OK] Python cryptography library verified: v${CRYPTO_VER} (${PYTHON_BIN})${NC}"

# ------------------------------------------------------------------------------
# Step 4: Generate TLS Profile & OpenSSL Configuration
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[4/8] Generating TLS Profile (${TLS_PROFILE}) and OpenSSL Configuration...${NC}"
$PYTHON_BIN -c "
import sys
sys.path.insert(0, '$INSTALL_DIR')
import crypto_profiles
prof, path = crypto_profiles.configure_openssl_profile('$TLS_PROFILE', '$INSTALL_DIR/openssl_pqc.cnf')
print('Active profile:', prof['name'], '->', path)
"

# ------------------------------------------------------------------------------
# Step 5: Factory-Clean Configuration, Master KEK, and Admin Account
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[5/8] Creating Factory-Clean Configuration, Master KEK, and Initial Admin Account...${NC}"
NON_SECRET_CONFIGS=(
  "pdf_template_config.json"
  "syslog_config.json"
  "ct_config.json"
  "bgp_config.json"
  "network_topology.json"
  "llm_config.json"
  "scheduled_tasks.json"
  "scanned_assets.json"
)
for cfg in "${NON_SECRET_CONFIGS[@]}"; do
  if [ ! -f "$INSTALL_DIR/$cfg" ] && [ -f "$INSTALL_DIR/default_configs/$cfg" ]; then
    cp "$INSTALL_DIR/default_configs/$cfg" "$INSTALL_DIR/$cfg"
    echo -e "  + Clean configuration initialized: ${cfg}"
  fi
done
[ -f "$INSTALL_DIR/llm_config.json" ] && chmod 600 "$INSTALL_DIR/llm_config.json"

GENERATED_PASS_NOTICE=""
if [ -z "$ADMIN_PASS" ]; then
  ADMIN_PASS=$($PYTHON_BIN -c "import secrets; print(secrets.token_urlsafe(18))")
  GENERATED_PASS_NOTICE=" (auto-generated during installation)"
fi

PANOPTEXTQ_KEK_PROVIDER="$KEK_PROVIDER" \
PANOPTEXTQ_KEK_FILE="$INSTALL_DIR/kms_master.kek" \
PANOPTEXTQ_ADMIN_PASSWORD="$ADMIN_PASS" \
$PYTHON_BIN -c "
import os, sys
sys.path.insert(0, '$INSTALL_DIR')
import kek_providers
if os.environ.get('PANOPTEXTQ_KEK_PROVIDER') == 'file':
    kp = kek_providers.FileKEKProvider(os.environ['PANOPTEXTQ_KEK_FILE'])
    kid, _ = kp.get_active_kek()
    print('[OK] 256-bit Master KEK ready (0600):', kid)
import server
print('[OK] Argon2id admin account and KMS metadata initialized.')
"

# ------------------------------------------------------------------------------
# Step 6: Generate / Verify TLS Server Certificates
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[6/8] Generating / Verifying TLS Certificates (Source: ${CERT_SOURCE})...${NC}"
PANOPTEXTQ_CERT_SOURCE="$CERT_SOURCE" \
PANOPTEXTQ_TLS_PROFILE="$TLS_PROFILE" \
$PYTHON_BIN -c "
import sys
sys.path.insert(0, '$INSTALL_DIR')
import cert_manager
res = cert_manager.ensure_server_certificates('$INSTALL_DIR', source='$CERT_SOURCE', profile_name='$TLS_PROFILE')
print('[OK] Certificate ready:', res['cert_file'])
print('[OK] Signature algorithm:', res['info'].get('signature_algorithm'))
"

# ------------------------------------------------------------------------------
# Step 7: Configure and Start systemd Service
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[7/8] Configuring and Starting systemd Service...${NC}"
write_service_file() {
  local svc_path="$1"
  local wanted_by="$2"
  cat > "$svc_path" << EOF_SERVICE
[Unit]
Description=Panoptext.Q Post-Quantum Cryptographic Audit Platform
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=$INSTALL_DIR
ExecStart=$PYTHON_BIN $INSTALL_DIR/server.py
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
Environment=PYTHONUNBUFFERED=1
Environment=OPENSSL_CONF=$INSTALL_DIR/openssl_pqc.cnf
Environment=PANOPTEXTQ_PORT=$PORT
Environment=PANOPTEXTQ_TLS_PROFILE=$TLS_PROFILE
Environment=PANOPTEXTQ_CERT_SOURCE=$CERT_SOURCE
Environment=PANOPTEXTQ_KEK_PROVIDER=$KEK_PROVIDER
Environment=PANOPTEXTQ_MTLS_MODE=$MTLS_MODE
Environment=PANOPTEXTQ_TOKEN_TTL_SECONDS=$TOKEN_TTL
EnvironmentFile=-$INSTALL_DIR/.env
NoNewPrivileges=true
PrivateTmp=true
LimitNOFILE=65535

[Install]
WantedBy=$wanted_by
EOF_SERVICE
}

if command -v systemctl >/dev/null 2>&1; then
  if [ "$USER_MODE" = false ]; then
    SERVICE_FILE="/etc/systemd/system/panoptextq.service"
    write_service_file "$SERVICE_FILE" "multi-user.target"
    chmod 644 "$SERVICE_FILE"
    systemctl daemon-reload
    systemctl enable panoptextq.service >/dev/null 2>&1 || true
    systemctl restart panoptextq.service || true
  else
    USER_SERVICE_DIR="$HOME/.config/systemd/user"
    mkdir -p "$USER_SERVICE_DIR"
    write_service_file "$USER_SERVICE_DIR/panoptextq.service" "default.target"
    systemctl --user daemon-reload || true
    systemctl --user enable panoptextq.service >/dev/null 2>&1 || true
    systemctl --user restart panoptextq.service || true
  fi
else
  echo -e "${YELLOW}[!] systemd not detected. Start manually with: OPENSSL_CONF=$INSTALL_DIR/openssl_pqc.cnf $PYTHON_BIN $INSTALL_DIR/server.py${NC}"
fi

# ------------------------------------------------------------------------------
# Step 8: Live Health Check & Summary
# ------------------------------------------------------------------------------
echo -e "\n${CYAN}[8/8] Verifying Service Health...${NC}"
sleep 2
HEALTH_OK="NO"
if $PYTHON_BIN -c "
import ssl, urllib.request
ctx = ssl._create_unverified_context()
with urllib.request.urlopen('https://127.0.0.1:${PORT}/', context=ctx, timeout=5) as r:
    assert r.status == 200
" >/dev/null 2>&1; then
  HEALTH_OK="YES"
fi

echo -e "${GREEN}${BOLD}==============================================================================${NC}"
echo -e "  Install Dir    : $INSTALL_DIR"
echo -e "  Python Runtime : $PYTHON_BIN"
echo -e "  Web Interface  : https://localhost:${PORT}"
echo -e "  Service Status : $([ "$HEALTH_OK" = "YES" ] && echo "ACTIVE (HTTPS 200 OK)" || echo "Check 'journalctl -u panoptextq.service -n 30'")"
echo -e "  TLS Profile    : ${TLS_PROFILE}"
echo -e "  Certificate    : ${CERT_SOURCE} (ecdsa-with-SHA384 / ML-DSA)"
echo -e "  KEK Provider   : ${KEK_PROVIDER}"
echo -e "  mTLS Mode      : ${MTLS_MODE}"
echo -e "  Token TTL      : ${TOKEN_TTL}s (SHA-256 hashed and revocable on server)"
echo -e ""
echo -e "  ${YELLOW}${BOLD}INITIAL LOGIN CREDENTIALS (Store securely and change after first login):${NC}"
echo -e "  Username       : admin"
echo -e "  Password       : ${ADMIN_PASS}${GENERATED_PASS_NOTICE}"
echo -e "${GREEN}${BOLD}==============================================================================${NC}"
exit 0
