#!/usr/bin/env bash
# ==============================================================================
# PANOPTEXT.Q - Kaldirma ve Temizleme Betigi (uninstall.sh)
# ==============================================================================

set -euo pipefail

PURGE=false
USER_MODE=false
INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

while [[ $# -gt 0 ]]; do
  case $1 in
    --purge) PURGE=true; shift ;;
    --user) USER_MODE=true; shift ;;
    -h|--help)
      echo "Kullanim: sudo ./uninstall.sh [--purge] [--user]"
      exit 0
      ;;
    *) echo "[!] Bilinmeyen parametre: $1"; exit 1 ;;
  esac
done

if [ "$USER_MODE" = false ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo "[!] HATA: Sistem servisini kaldirmak icin root yetkisi gereklidir."
    exit 1
  fi
  systemctl stop panoptextq.service >/dev/null 2>&1 || true
  systemctl disable panoptextq.service >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/panoptextq.service
  systemctl daemon-reload
else
  systemctl --user stop panoptextq.service >/dev/null 2>&1 || true
  systemctl --user disable panoptextq.service >/dev/null 2>&1 || true
  rm -f "$HOME/.config/systemd/user/panoptextq.service"
  systemctl --user daemon-reload
fi

if [ "$PURGE" = true ]; then
  rm -rf "$INSTALL_DIR"
  echo "[OK] Tum dosyalar ve yapilandirma silindi."
else
  echo "[i] Yapilandirma ve anahtar dosyalari korundu: $INSTALL_DIR"
fi
exit 0
