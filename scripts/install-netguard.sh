#!/usr/bin/env bash
# Install the KESTREL netguard as a root systemd timer.
#
#   sudo scripts/install-netguard.sh                    # install + enable
#   sudo scripts/install-netguard.sh --restart-tailscaled  # also fix the tailnet now
#   sudo scripts/install-netguard.sh --uninstall
#
# The guard itself is scripts/netguard.sh; the units are in scripts/systemd/.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN=/usr/local/sbin/kestrel-netguard.sh
UNIT_DIR=/etc/systemd/system

[[ "$(id -u)" -eq 0 ]] || { echo "install-netguard: run me with sudo" >&2; exit 1; }

if [[ "${1:-}" == "--uninstall" ]]; then
  systemctl disable --now kestrel-netguard.timer 2>/dev/null || true
  rm -f "$UNIT_DIR/kestrel-netguard.service" "$UNIT_DIR/kestrel-netguard.timer" "$BIN"
  systemctl daemon-reload
  echo "netguard removed"
  exit 0
fi

install -m 0755 "$REPO/scripts/netguard.sh" "$BIN"
install -m 0644 "$REPO/scripts/systemd/kestrel-netguard.service" "$UNIT_DIR/kestrel-netguard.service"
install -m 0644 "$REPO/scripts/systemd/kestrel-netguard.timer" "$UNIT_DIR/kestrel-netguard.timer"
systemctl daemon-reload
systemctl enable --now kestrel-netguard.timer

echo "installed: $BIN"
systemctl list-timers kestrel-netguard.timer --no-pager | sed -n '1,3p'

if [[ "${1:-}" == "--restart-tailscaled" ]]; then
  echo "restarting tailscaled to recover the control connection…"
  systemctl restart tailscaled
  for _ in $(seq 1 12); do
    sleep 5
    if tailscale status --json 2>/dev/null | grep -q '"Online": true'; then
      echo "tailnet: online"
      exit 0
    fi
  done
  echo "tailnet: still offline — run: tailscale status; tailscale netcheck" >&2
  exit 1
fi
