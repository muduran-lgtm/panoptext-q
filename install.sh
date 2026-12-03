#!/usr/bin/env bash
# ==============================================================================
# PANOPTEXT.Q - Automated Installation and Service Configuration Script (install.sh)
# Post-Quantum Cryptographic Audit & Network Visibility Platform (Apache-2.0)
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
echo -e "  License: Apache-2.0 | Mandatory TLS 1.3 + Post-Quantum KEX + Mandatory libsodium Argon2id\n"

DEFAULT_INSTALL_DIR="/opt/panoptextq"
INSTALL_DIR=""
USER_MODE=false
PORT=8443
ADMIN_PASS=""
TLS_PROFILE="default"
CERT_SOURCE="self-signed"
KEK_PROVIDER="file"
MTLS_MODE="off"
TOKEN_TTL="3600"
COMPILE_BINARY=false
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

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
    --no-compile)
      COMPILE_BINARY=false
      shift
      ;;
    --compile)
      COMPILE_BINARY=true
      shift
      ;;
    -h|--help)
      echo "Usage: sudo ./install.sh [OPTIONS]"
      echo ""
      echo "Options:"
      echo "  --prefix <dir>         Target installation directory (Default: /opt/panoptextq)"
      echo "  --user                 Install in user mode (systemd --user) without root privileges"
      echo "  --port <port>          Web UI HTTPS listening port (Default: 8443)"
      echo "  --admin-pass <pass>    Password for the 'admin' account (Auto-generated securely if omitted)"
      echo "  --profile <profile>    TLS profile: default | strict-pq | cnsa2 (Default: default)"
      echo "  --cert-source <source> Certificate source: self-signed | custom-ca | acme | ml-dsa (Default: self-signed)"
      echo "  --kek-provider <type>  KEK provider: file | env (Default: file)"
      echo "  --mtls <mode>          Agent/API mTLS mode: off | optional | required (Default: off)"
      echo "  --token-ttl <seconds>  Session/API token lifetime in seconds (Default: 3600)"
      echo "  --compile              Optional Cython C-binary (.so) compilation"
      echo "  --no-compile           Standard Python (.py) installation (Default)"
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

echo -e "${CYAN}[1/7] Checking System Dependencies and Mandatory Cryptographic Libraries...${NC}"

if [ "$USER_MODE" = false ]; then
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq || true
    apt-get install -y -qq python3 python3-cryptography libsodium23 openssl ca-certificates curl tar gzip >/dev/null 2>&1 || \
    apt-get install -y -qq python3 python3-cryptography libsodium-dev openssl ca-certificates curl tar gzip >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q python3 python3-cryptography libsodium openssl ca-certificates curl tar gzip >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q python3 python3-cryptography libsodium openssl ca-certificates curl tar gzip >/dev/null 2>&1 || true
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed python python-cryptography libsodium openssl ca-certificates curl tar gzip >/dev/null 2>&1 || true
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive in -y python3 python3-cryptography libsodium23 openssl ca-certificates curl tar gzip >/dev/null 2>&1 || true
  fi
fi

PYTHON_BIN="python3"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo -e "${RED}[!] ERROR: python3 not found. Python 3.10+ is required.${NC}"
  exit 1
fi

PYTHON_VERSION=$($PYTHON_BIN -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo -e "${GREEN}[OK] Python runtime: Python ${PYTHON_VERSION}${NC}"

OPENSSL_BIN=$(command -v openssl || true)
if [ -z "$OPENSSL_BIN" ]; then
  echo -e "${RED}[!] ERROR: openssl binary not found.${NC}"
  exit 1
fi
echo -e "${GREEN}[OK] OpenSSL: $($OPENSSL_BIN version)${NC}"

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
  echo -e "${YELLOW}[*] Please install the libsodium package (e.g., 'apt install libsodium23' or 'dnf install libsodium') and try again.${NC}"
  exit 1
fi
echo -e "${GREEN}[OK] Mandatory libsodium (RFC 9106 Argon2id) verified.${NC}"

echo -e "\n${CYAN}[2/7] Installing Panoptext.Q Platform Files: ${INSTALL_DIR}...${NC}"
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
)

for mod in "${CORE_MODULES[@]}"; do
  if [ -f "$SCRIPT_DIR/$mod" ]; then
    cp -f "$SCRIPT_DIR/$mod" "$INSTALL_DIR/"
  fi
done

for extra in uninstall.sh LICENSE README.md SECURITY.md THREAT_MODEL.md; do
  if [ -f "$SCRIPT_DIR/$extra" ]; then
    cp -f "$SCRIPT_DIR/$extra" "$INSTALL_DIR/"
  fi
done

chmod +x "$INSTALL_DIR/server.py" "$INSTALL_DIR/cert_manager.py" "$INSTALL_DIR/mldsa_ca.py"
[ -f "$INSTALL_DIR/uninstall.sh" ] && chmod +x "$INSTALL_DIR/uninstall.sh"
echo -e "${GREEN}[OK] Core and cryptographic modules copied.${NC}"

echo -e "\n${CYAN}[3/7] Generating TLS Profile (${TLS_PROFILE}) and OpenSSL Configuration...${NC}"
$PYTHON_BIN -c "
import sys
sys.path.insert(0, '$INSTALL_DIR')
import crypto_profiles
prof, path = crypto_profiles.configure_openssl_profile('$TLS_PROFILE', '$INSTALL_DIR/openssl_pqc.cnf')
print('Active profile:', prof['name'], '->', path)
"

echo -e "\n${CYAN}[4/7] Creating Clean Configuration, Master KEK, and Initial Admin Account...${NC}"
NON_SECRET_CONFIGS=("pdf_template_config.json" "syslog_config.json" "ct_config.json" "bgp_config.json" "network_topology.json" "llm_config.json" "scheduled_tasks.json" "scanned_assets.json")
for cfg in "${NON_SECRET_CONFIGS[@]}"; do
  if [ ! -f "$INSTALL_DIR/$cfg" ] && [ -f "$SCRIPT_DIR/default_configs/$cfg" ]; then
    cp "$SCRIPT_DIR/default_configs/$cfg" "$INSTALL_DIR/$cfg"
    echo -e "  + Default configuration created: ${cfg}"
  fi
done

# Generate random strong admin password if not passed explicitly
GENERATED_PASS_NOTICE=""
if [ -z "$ADMIN_PASS" ]; then
  ADMIN_PASS=$($PYTHON_BIN -c "import secrets; print(secrets.token_urlsafe(18))")
  GENERATED_PASS_NOTICE=" (randomly generated during installation)"
fi

# Generate fresh Master KEK (if file provider) and Argon2id admin account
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
    print('[OK] Fresh 256-bit Master KEK ready (0600):', kid)
import server
print('[OK] Argon2id admin account and KMS metadata initialized.')
"

echo -e "\n${CYAN}[5/7] Generating / Verifying TLS Certificates (Source: ${CERT_SOURCE})...${NC}"
PANOPTEXTQ_CERT_SOURCE="$CERT_SOURCE" \
PANOPTEXTQ_TLS_PROFILE="$TLS_PROFILE" \
$PYTHON_BIN -c "
import os, sys, json
sys.path.insert(0, '$INSTALL_DIR')
import cert_manager
res = cert_manager.ensure_server_certificates('$INSTALL_DIR', source='$CERT_SOURCE', profile_name='$TLS_PROFILE')
print('[OK] Certificate ready:', res['cert_file'])
print('[OK] Signature algorithm:', res['info'].get('signature_algorithm'))
"

echo -e "\n${CYAN}[6/7] Configuring systemd Service...${NC}"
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

echo -e "\n${CYAN}[7/7] Installation Summary${NC}"
echo -e "${GREEN}${BOLD}==============================================================================${NC}"
echo -e "  Install Dir    : $INSTALL_DIR"
echo -e "  Web Interface  : https://localhost:${PORT}"
echo -e "  TLS Profile    : ${TLS_PROFILE}"
echo -e "  Certificate    : ${CERT_SOURCE} (ecdsa-with-SHA384 / ML-DSA)"
echo -e "  KEK Provider   : ${KEK_PROVIDER}"
echo -e "  mTLS Mode      : ${MTLS_MODE}"
echo -e "  Token TTL      : ${TOKEN_TTL}s (SHA-256 hashed and revocable on server)"
echo -e ""
echo -e "  ${YELLOW}${BOLD}INITIAL LOGIN CREDENTIALS (Please store securely and change immediately):${NC}"
echo -e "  Username       : admin"
echo -e "  Password       : ${ADMIN_PASS}${GENERATED_PASS_NOTICE}"
echo -e "${GREEN}${BOLD}==============================================================================${NC}"
exit 0
