#!/usr/bin/env bash
# ==============================================================================
# PANOPTEXT.Q - Uninstallation and Cleanup Script (uninstall.sh)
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
      echo "Usage: sudo ./uninstall.sh [--purge] [--user]"
      exit 0
      ;;
    *) echo "[!] Unknown parameter: $1"; exit 1 ;;
  esac
done

if [ "$USER_MODE" = false ]; then
  if [ "$(id -u)" -ne 0 ]; then
    echo "[!] ERROR: Root privileges are required to remove the system service."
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
  echo "[OK] All files and configuration have been removed."
else
  echo "[i] Configuration and key files preserved: $INSTALL_DIR"
fi
exit 0
