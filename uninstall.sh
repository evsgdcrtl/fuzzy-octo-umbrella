#!/usr/bin/env bash
# Remove the dead man's switch. Keeps config and the encrypted vault unless --purge.
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo ./uninstall.sh [--purge]" >&2
  exit 1
fi

systemctl disable --now deadman.timer 2>/dev/null || true
systemctl stop deadman.service 2>/dev/null || true
rm -f /etc/systemd/system/deadman.timer /etc/systemd/system/deadman.service
systemctl daemon-reload
rm -f /usr/local/sbin/deadman
rm -rf /opt/deadman

if [[ "${1:-}" == "--purge" ]]; then
  # Never deletes the encrypted vault: it may be the only copy of your data.
  rm -rf /etc/deadman
  rm -f /var/lib/deadman/state.json /var/lib/deadman/state.json.tmp /var/lib/deadman/lock
  echo "Removed config and state. Encrypted archives (if any) are still in /var/lib/deadman/vault"
  echo "or wherever vault_dir pointed. Delete them yourself once you are sure."
else
  echo "Uninstalled. Config kept in /etc/deadman, state and vault in /var/lib/deadman."
fi
