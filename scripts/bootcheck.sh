#!/usr/bin/env bash
# Verify that the platform came back correctly after a reboot — and say so in
# plain words instead of leaving you to notice a half-empty start.
#
# This is the check that would have caught the 2026-11-26 incident within a
# minute of boot: the app was healthy and answering, but /app/skills was empty
# and the VPN secrets could not be decrypted because the JWT key had been
# regenerated. A health endpoint says none of that.
#
# Checks (FAIL = exit non-zero):
#   1. container running, /api/health 200
#   2. doctor: no FAIL, and the summary is printed
#   3. skills present (the mount is not an empty directory)
#   4. keys/jwt.key present (the VPN secrets depend on it)
#   5. VPN: if a scope is set, the container is up, secrets decrypt, egress is a
#      Mullvad exit and the router is the one we started
#   6. tailnet: tailscaled online and the :8446 front answers
#   7. host Mullvad is NOT connected (a host tunnel starves Tailscale), and the
#      netguard timer that enforces it is running
#   8. database reachable (task/intent counts)
#
# Usage: scripts/bootcheck.sh [--quiet]
#   writes a PASS/FAIL line per check; exit 1 if any check failed.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"
QUIET=0
[[ "${1:-}" == "--quiet" ]] && QUIET=1

URL="${CHIMERA_URL:-http://127.0.0.1:8793}"
TOKEN_FILE="${CHIMERA_TOKEN_FILE:-$HOME/.config/chimera/token}"
TOKEN=""
[[ -r "$TOKEN_FILE" ]] && TOKEN="$(cat "$TOKEN_FILE")"

fails=0
warns=0
say() { [[ $QUIET -eq 1 ]] || printf '%s\n' "$*"; }
ok()   { say "  [OK]   $*"; }
warn() { say "  [WARN] $*"; warns=$((warns+1)); }
bad()  { printf '  [FAIL] %s\n' "$*"; fails=$((fails+1)); }

api() { # api <method> <path> [body]
  local method="$1" path="$2" body="${3:-}"
  if [[ -n "$body" ]]; then
    curl -sS --max-time 15 -X "$method" -H "Authorization: Bearer $TOKEN" \
      -H 'Content-Type: application/json' -d "$body" "$URL$path"
  else
    curl -sS --max-time 15 -X "$method" -H "Authorization: Bearer $TOKEN" "$URL$path"
  fi
}

say "CHIMERA boot check — $(date -u '+%Y-%m-%dT%H:%M:%SZ')"

# 1. container + health ----------------------------------------------------
status="$(docker inspect kestrel-server-1 --format '{{.State.Status}}' 2>/dev/null || echo missing)"
if [[ "$status" == "running" ]]; then ok "container running"; else bad "container state: $status"; fi
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$URL/api/health" 2>/dev/null || echo 000)"
if [[ "$code" == "200" ]]; then ok "health 200"; else bad "health $code"; fi

# 2. doctor ----------------------------------------------------------------
doctor="$(docker exec kestrel-server-1 /kestrel/kestrel doctor 2>&1 | tail -1 || true)"
if [[ "$doctor" == *"FAIL 0"* ]]; then
  ok "doctor: ${doctor#Summary: }"
else
  bad "doctor: ${doctor:-no output}"
fi

# 3. skills ----------------------------------------------------------------
# The skills mount is the classic casualty of a checkout that moved or vanished:
# Docker recreates a missing bind-mount directory as empty and the app starts
# with no skills at all.
skills="$(docker exec kestrel-server-1 sh -c 'ls /kestrel/skills 2>/dev/null | wc -l' | tr -dc 0-9)"
if [[ "${skills:-0}" -ge 20 ]]; then
  ok "skills: $skills entries"
else
  bad "skills: ${skills:-0} entries — the ./skills mount is empty or wrong"
fi

# 4. encryption key --------------------------------------------------------
if [[ -s keys/jwt.key ]]; then
  ok "keys/jwt.key present ($(stat -c %y keys/jwt.key | cut -d. -f1))"
else
  bad "keys/jwt.key missing — VPN secrets and sessions cannot be restored"
fi

# 5. VPN -------------------------------------------------------------------
if [[ -z "$TOKEN" ]]; then
  warn "no API token at $TOKEN_FILE — skipping the VPN detail checks"
else
  vpn="$(api GET /api/vpn/status 2>/dev/null)"
  if printf '%s' "$vpn" | grep -q '"mode"'; then
    read -r vmode vmullvad vrouter vacct vkey vwarn < <(printf '%s' "$vpn" | python3 -c '
import json,sys
d=json.load(sys.stdin); e=d.get("egress") or {}; r=d.get("router") or {}
print(d.get("mode","off"), e.get("mullvad"), r.get("running"), d.get("account_set"), d.get("key_set"), len(d.get("warnings") or []))
' 2>/dev/null)
    if [[ "$vmode" == "off" ]]; then
      ok "vpn: off (nothing to verify)"
    else
      [[ "$vacct" == "True" && "$vkey" == "True" ]] && ok "vpn secrets decrypt" \
        || bad "vpn secrets cannot be decrypted — keys/jwt.key was regenerated? re-enter the account"
      [[ "$vmullvad" == "True" ]] && ok "vpn egress is a Mullvad exit" \
        || bad "vpn egress is not Mullvad (mode=$vmode) — target traffic is not tunnelled"
      [[ "$vrouter" == "True" ]] && ok "vpn router running (managed)" \
        || bad "vpn router not running — per-target routing is down"
      [[ "${vwarn:-0}" -gt 0 ]] && warn "vpn reported $vwarn warning(s)"
    fi
  else
    warn "vpn status unavailable (token rejected? key regenerated?)"
  fi
fi

# 6. tailnet ---------------------------------------------------------------
if command -v tailscale >/dev/null 2>&1; then
  tsjson="$(tailscale status --json 2>/dev/null)"
  online="$(printf '%s' "$tsjson" | python3 -c 'import json,sys; print((json.load(sys.stdin).get("Self") or {}).get("Online"))' 2>/dev/null)"
  dnsname="$(printf '%s' "$tsjson" | python3 -c 'import json,sys; print((json.load(sys.stdin).get("Self") or {}).get("DNSName","").rstrip("."))' 2>/dev/null)"
  [[ "$online" == "True" ]] && ok "tailnet online" || bad "tailnet offline — check the host VPN and tailscaled"
  if [[ -n "$dnsname" ]]; then
    # No "|| echo 000" here: curl already prints 000 on failure, and appending a
    # second one produced "000000" in the incident report.
    code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 12 "https://$dnsname:8446/" 2>/dev/null)"
    code="${code:-000}"
    [[ "$code" == "200" ]] && ok "tailnet front :8446 answers" || bad "tailnet front :8446 answered $code"
  else
    bad "tailnet: no self DNS name (tailscaled has not finished starting)"
  fi
else
  warn "tailscale not installed — skipping"
fi

# 7. host-level VPN --------------------------------------------------------
# A host Mullvad tunnel routes the whole machine, including Tailscale's control
# connection. That is what took the tailnet down after the 2026-11-26 reboot.
if command -v mullvad >/dev/null 2>&1; then
  mstate="$(mullvad status 2>/dev/null | head -1)"
  if [[ "$mstate" == Connected* ]]; then
    bad "host Mullvad is connected — it starves Tailscale; run: mullvad disconnect"
  else
    ok "host Mullvad disconnected"
  fi
fi

# 7b. the guard that keeps it that way -------------------------------------
# Without this timer a legacy agent or a manual `mullvad connect` takes the
# tailnet down and nothing brings it back (tailscaled does not re-dial on its own).
if systemctl is-enabled kestrel-netguard.timer >/dev/null 2>&1; then
  if systemctl is-active kestrel-netguard.timer >/dev/null 2>&1; then
    ok "netguard timer active (host VPN + tailnet)"
  else
    bad "netguard timer is enabled but not running — systemctl start kestrel-netguard.timer"
  fi
else
  warn "netguard timer not installed — a host VPN will take the tailnet down for good"
fi

# 8. database --------------------------------------------------------------
counts="$(docker compose exec -T postgres psql -U "${POSTGRES_USER:-chimera}" -d "${POSTGRES_DB:-chimera}" -t -A -c \
  "select (select count(*) from tasks)||' tasks / '||(select count(*) from exploration_nodes where kind='intent')||' intents';" 2>/dev/null | head -1)"
[[ -n "$counts" ]] && ok "database: $counts" || bad "database unreachable"

say ""
if [[ $fails -eq 0 ]]; then
  say "boot check: PASS${warns:+ ($warns warning(s))}"
  exit 0
fi
say "boot check: FAIL — $fails check(s) failed"
exit 1
