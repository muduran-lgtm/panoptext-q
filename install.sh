#!/usr/bin/env bash
# ==============================================================================
# PANOPTEXT.Q - Otomatik Kurulum ve Servis Yapilandirma Betigi (install.sh)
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
echo -e "  Lisans: Apache-2.0 | Zorunlu TLS 1.3 + Post-Quantum KEX + Zorunlu libsodium Argon2id\n"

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
      echo "Kullanim: sudo ./install.sh [SECENEKLER]"
      echo ""
      echo "Secenekler:"
      echo "  --prefix <dizin>       Kurulum hedef dizini (Varsayilan: /opt/panoptextq)"
      echo "  --user                 Root yetkisi olmadan kullanici bazli (systemd --user) kurar"
      echo "  --port <port>          Web arayuzu HTTPS dinleme portu (Varsayilan: 8443)"
      echo "  --admin-pass <sifre>   Yonetici 'admin' hesabi sifresi (Bos birakilirsa guclu rastgele uretilir)"
      echo "  --profile <profil>     TLS profili: default | strict-pq | cnsa2 (Varsayilan: default)"
      echo "  --cert-source <kaynak> Sertifika kaynagi: self-signed | custom-ca | acme | ml-dsa (Varsayilan: self-signed)"
      echo "  --kek-provider <tip>   KEK saglayicisi: file | env (Varsayilan: file)"
      echo "  --mtls <mod>           Ajan/API mTLS modu: off | optional | required (Varsayilan: off)"
      echo "  --token-ttl <saniye>   Oturum/API token omru (Varsayilan: 3600)"
      echo "  --compile              Istege bagli Cython C-Binary (.so) derlemesi"
      echo "  --no-compile           Standart Python (.py) kurulumu (Varsayilan)"
      echo "  -h, --help             Bu yardim mesajini goruntuler"
      exit 0
      ;;
    *)
      echo -e "${RED}[!] Bilinmeyen parametre: $1${NC}"
      exit 1
      ;;
  esac
done

case "$TLS_PROFILE" in
  default|strict-pq|cnsa2) ;;
  *) echo -e "${RED}[!] Gecersiz --profile degeri: $TLS_PROFILE (default | strict-pq | cnsa2)${NC}"; exit 1 ;;
esac

case "$CERT_SOURCE" in
  self-signed|custom-ca|acme|ml-dsa) ;;
  *) echo -e "${RED}[!] Gecersiz --cert-source degeri: $CERT_SOURCE (self-signed | custom-ca | acme | ml-dsa)${NC}"; exit 1 ;;
esac

case "$KEK_PROVIDER" in
  file|env) ;;
  *) echo -e "${RED}[!] Gecersiz --kek-provider degeri: $KEK_PROVIDER (file | env)${NC}"; exit 1 ;;
esac

if [ "$USER_MODE" = false ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo -e "${RED}[!] HATA: Sistem genelinde kurulum (/opt ve /etc/systemd/system) icin root yetkisi gereklidir.${NC}"
    echo -e "${YELLOW}[*] 'sudo ./install.sh' veya kullanici modu icin './install.sh --user' kullanin.${NC}"
    exit 1
  fi
  if [ -z "$INSTALL_DIR" ]; then
    INSTALL_DIR="$DEFAULT_INSTALL_DIR"
  fi
else
  if [ -z "$INSTALL_DIR" ]; then
    INSTALL_DIR="$HOME/.local/share/panoptextq"
  fi
  echo -e "${BLUE}[*] Kullanici modunda kurulum yapiliyor: $INSTALL_DIR${NC}"
fi

echo -e "${CYAN}[1/7] Sistem Bagimliliklari ve Zorunlu Kriptografi Kutuphaneleri Kontrol Ediliyor...${NC}"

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
  echo -e "${RED}[!] HATA: python3 bulunamadi. Python 3.10+ gereklidir.${NC}"
  exit 1
fi

PYTHON_VERSION=$($PYTHON_BIN -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo -e "${GREEN}[OK] Python calisma ortami: Python ${PYTHON_VERSION}${NC}"

OPENSSL_BIN=$(command -v openssl || true)
if [ -z "$OPENSSL_BIN" ]; then
  echo -e "${RED}[!] HATA: openssl binary bulunamadi.${NC}"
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
  echo -e "${RED}[!] KRITIK HATA: libsodium bulunamadi veya baslatilamadi.${NC}"
  echo -e "${RED}[!] Guvenlik politikasi geregi PBKDF2 yedegine sessiz dusus devre disidir.${NC}"
  echo -e "${YELLOW}[*] Lutfen libsodium paketini yukleyin (ornegin: 'apt install libsodium23' veya 'dnf install libsodium') ve tekrar deneyin.${NC}"
  exit 1
fi
echo -e "${GREEN}[OK] Zorunlu libsodium (RFC 9106 Argon2id) dogrulandi.${NC}"

echo -e "\n${CYAN}[2/7] Panoptext.Q Platform Dosyalari Kuruluyor: ${INSTALL_DIR}...${NC}"
mkdir -p "$INSTALL_DIR"

CORE_MODULES=(
  "server.py"
  "crypto_profiles.py"
  "kek_providers.py"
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
echo -e "${GREEN}[OK] Cekirdek ve kriptografi modulleri kopyalandi.${NC}"

echo -e "\n${CYAN}[3/7] TLS Profili (${TLS_PROFILE}) ve OpenSSL Konfigurasyonu Uretiliyor...${NC}"
$PYTHON_BIN -c "
import sys
sys.path.insert(0, '$INSTALL_DIR')
import crypto_profiles
prof, path = crypto_profiles.configure_openssl_profile('$TLS_PROFILE', '$INSTALL_DIR/openssl_pqc.cnf')
print('Active profile:', prof['name'], '->', path)
"

echo -e "\n${CYAN}[4/7] Temiz Yapilandirma, Master KEK ve Ilk Yonetici Hesabi Olusturuluyor...${NC}"
NON_SECRET_CONFIGS=("pdf_template_config.json" "syslog_config.json" "ct_config.json" "bgp_config.json" "network_topology.json" "llm_config.json")
for cfg in "${NON_SECRET_CONFIGS[@]}"; do
  if [ ! -f "$INSTALL_DIR/$cfg" ] && [ -f "$SCRIPT_DIR/default_configs/$cfg" ]; then
    cp "$SCRIPT_DIR/default_configs/$cfg" "$INSTALL_DIR/$cfg"
    echo -e "  + Varsayilan yapilandirma olusturuldu: ${cfg}"
  fi
done

# Generate random strong admin password if not passed explicitly
GENERATED_PASS_NOTICE=""
if [ -z "$ADMIN_PASS" ]; then
  ADMIN_PASS=$($PYTHON_BIN -c "import secrets; print(secrets.token_urlsafe(18))")
  GENERATED_PASS_NOTICE=" (kurulum sirasinda rastgele uretildi)"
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
    print('[OK] Yeni 256-bit Master KEK hazir (0600):', kid)
import server
print('[OK] Argon2id yonetici hesabi ve KMS metadata hazirlandi.')
"

echo -e "\n${CYAN}[5/7] TLS Sertifikalari Olusturuluyor / Dogrulaniyor (Kaynak: ${CERT_SOURCE})...${NC}"
PANOPTEXTQ_CERT_SOURCE="$CERT_SOURCE" \
PANOPTEXTQ_TLS_PROFILE="$TLS_PROFILE" \
$PYTHON_BIN -c "
import os, sys, json
sys.path.insert(0, '$INSTALL_DIR')
import cert_manager
res = cert_manager.ensure_server_certificates('$INSTALL_DIR', source='$CERT_SOURCE', profile_name='$TLS_PROFILE')
print('[OK] Sertifika hazir:', res['cert_file'])
print('[OK] Imza algoritmasi:', res['info'].get('signature_algorithm'))
"

echo -e "\n${CYAN}[6/7] systemd Servisi Yapilandiriliyor...${NC}"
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

echo -e "\n${CYAN}[7/7] Kurulum Ozeti${NC}"
echo -e "${GREEN}${BOLD}==============================================================================${NC}"
echo -e "  Kurulum Dizini : $INSTALL_DIR"
echo -e "  Web Arayuzu    : https://localhost:${PORT}"
echo -e "  TLS Profili    : ${TLS_PROFILE}"
echo -e "  Sertifika      : ${CERT_SOURCE} (ecdsa-with-SHA384 / ML-DSA)"
echo -e "  KEK Saglayici  : ${KEK_PROVIDER}"
echo -e "  mTLS Modu      : ${MTLS_MODE}"
echo -e "  Token Omru     : ${TOKEN_TTL}s (sunucuda SHA-256 hash'li ve iptal edilebilir)"
echo -e ""
echo -e "  ${YELLOW}${BOLD}ILK GIRIS BILGILERI (Lutfen hemen guvenli bir yere kaydedip degistirin):${NC}"
echo -e "  Kullanici Adi  : admin"
echo -e "  Sifre          : ${ADMIN_PASS}${GENERATED_PASS_NOTICE}"
echo -e "${GREEN}${BOLD}==============================================================================${NC}"
exit 0
