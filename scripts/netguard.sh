#!/usr/bin/env bash
# Keep the tailnet alive on a box that also runs host-level VPN tooling.
#
# Why this exists: the host Mullvad tunnel routes everything, including
# tailscaled's control connection. When it comes up, this node goes offline in the
# tailnet — and tailscaled does not re-dial by itself once the tunnel is removed
# (observed 2026-11-26: Self.Online stayed false, netcheck reported "UDP: false,
# IPv4: no addr found", and only a restart brought it back).
#
# So two independent repairs:
#   1. the host Mullvad tunnel is torn down if it is up (CHIMERA's container is
#      the only VPN that should be carrying traffic);
#   2. if the tailnet stays offline for OFFLINE_GRACE seconds with no host tunnel,
#      tailscaled is restarted, at most once every RESTART_COOLDOWN seconds.
#
# This never touches CHIMERA's own egress: it only speaks to the host `mullvad`
# CLI and to tailscaled. Targets scanned through kestrel-vpn are unaffected.
#
# Install (root): see scripts/install-netguard.sh
# Pause while you deliberately use the host VPN:  touch /etc/kestrel-netguard.pause
# Dry run as any user:                            scripts/netguard.sh --dry-run
set -uo pipefail

STATE_DIR="${NETGUARD_STATE_DIR:-/run/kestrel-netguard}"
PAUSE_FILE="${NETGUARD_PAUSE_FILE:-/etc/kestrel-netguard.pause}"
OFFLINE_GRACE="${NETGUARD_OFFLINE_GRACE:-120}"     # seconds offline before a restart
RESTART_COOLDOWN="${NETGUARD_RESTART_COOLDOWN:-600}"

DRY=0
[[ "${1:-}" == "--dry-run" ]] && DRY=1

# /run is root-only; fall back to a temp dir so --dry-run works for anyone.
mkdir -p "$STATE_DIR" 2>/dev/null || STATE_DIR="${TMPDIR:-/tmp}/kestrel-netguard"
mkdir -p "$STATE_DIR" 2>/dev/null || true
log() { printf '%s netguard: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"; }
run() {
  if [[ $DRY -eq 1 ]]; then log "[dry-run] would run: $*"; else "$@"; fi
}

if [[ -e "$PAUSE_FILE" ]]; then
  log "paused ($PAUSE_FILE exists)"
  exit 0
fi

# --- 1. the host tunnel must not be up ------------------------------------
host_vpn=0
if command -v mullvad >/dev/null 2>&1; then
  mstate="$(mullvad status 2>/dev/null | head -1)"
  if [[ "$mstate" == Connected* ]]; then
    host_vpn=1
    log "host Mullvad is connected ($(mullvad status 2>/dev/null | sed -n 's/.*Relay: *//p' | head -1)) — disconnecting: it starves the tailnet"
    run mullvad disconnect >/dev/null 2>&1
    [[ $DRY -eq 1 ]] || sleep 3
    host_vpn=0
  fi
fi

# --- 2. the tailnet must be online ----------------------------------------
if ! command -v tailscale >/dev/null 2>&1; then
  log "tailscale not installed; nothing to do"
  exit 0
fi

online="$(tailscale status --json 2>/dev/null | python3 -c \
  'import json,sys
try: print((json.load(sys.stdin).get("Self") or {}).get("Online"))
except Exception: print("None")' 2>/dev/null)"

if [[ "$online" == "True" ]]; then
  rm -f "$STATE_DIR/offline_since" 2>/dev/null
  exit 0
fi

now="$(date +%s)"
since="$(cat "$STATE_DIR/offline_since" 2>/dev/null || echo "")"
if [[ -z "$since" ]]; then
  printf '%s' "$now" > "$STATE_DIR/offline_since" 2>/dev/null
  log "tailnet offline — starting the ${OFFLINE_GRACE}s grace window"
  exit 0
fi

waited=$(( now - since ))
if (( waited < OFFLINE_GRACE )); then
  log "tailnet still offline after ${waited}s (grace ${OFFLINE_GRACE}s)"
  exit 0
fi

last="$(cat "$STATE_DIR/last_restart" 2>/dev/null || echo 0)"
if (( now - last < RESTART_COOLDOWN )); then
  log "tailnet offline for ${waited}s but tailscaled was restarted $(( now - last ))s ago (cooldown ${RESTART_COOLDOWN}s)"
  exit 0
fi

log "tailnet offline for ${waited}s with no host tunnel — restarting tailscaled"
run systemctl restart tailscaled >/dev/null 2>&1
printf '%s' "$now" > "$STATE_DIR/last_restart" 2>/dev/null
rm -f "$STATE_DIR/offline_since" 2>/dev/null

if [[ $DRY -eq 1 ]]; then
  exit 0
fi

# Give the control connection time to come back, then say what happened, so the
# journal contains the outcome and not just the intent.
for _ in $(seq 1 12); do
  sleep 5
  online="$(tailscale status --json 2>/dev/null | python3 -c \
    'import json,sys
try: print((json.load(sys.stdin).get("Self") or {}).get("Online"))
except Exception: print("None")' 2>/dev/null)"
  [[ "$online" == "True" ]] && { log "tailnet back online"; exit 0; }
done
log "tailnet still offline 60s after the restart — needs a look (tailscale status, netcheck)"
exit 1
