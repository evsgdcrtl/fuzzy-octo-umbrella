#!/usr/bin/env bash
# Install the dead man's switch on Ubuntu. Run: sudo ./install.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo ./install.sh" >&2
  exit 1
fi

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

apt-get update -qq
apt-get install -y -qq python3 gnupg tar util-linux cryptsetup psmisc >/dev/null

install -d -m 700 -o root -g root /etc/deadman /var/lib/deadman /opt/deadman
install -m 755 -o root -g root "$here/deadman.py" /opt/deadman/deadman.py
ln -sf /opt/deadman/deadman.py /usr/local/sbin/deadman
install -m 644 "$here/deadman.service" /etc/systemd/system/deadman.service
install -m 644 "$here/deadman.timer"   /etc/systemd/system/deadman.timer
systemctl daemon-reload

if [[ ! -f /etc/deadman/config.json ]]; then
  echo
  echo "No configuration yet - starting setup."
  deadman configure
fi

systemctl enable --now deadman.timer
echo
echo "Installed. The timer is running:"
systemctl list-timers deadman.timer --no-pager || true
echo
echo "Check in:   sudo deadman checkin"
echo "Time left:  sudo deadman status"
echo "Dry run:    sudo deadman test"
