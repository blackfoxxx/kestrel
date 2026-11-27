#!/usr/bin/env bash
# Redeploy KESTREL without destroying work that is already running.
#
# A rebuild + `up -d --force-recreate` sends SIGTERM to the backend. Since the
# shutdown drain landed, the backend stops claiming work and waits for the runs in
# flight — but a main-agent chat turn can legitimately run for an hour, so the set
# of things worth waiting for is not the same as the set of things you can wait for.
# This script refuses to start a restart while a human chat turn is running (or
# while intents are in flight) unless you explicitly ask for it.
#
# Usage:
#   scripts/redeploy.sh --check            # report what is running, change nothing
#   scripts/redeploy.sh                    # build + restart, refuse if busy
#   scripts/redeploy.sh --wait 600         # wait up to 600s for a chat to finish
#   scripts/redeploy.sh --pause            # pause tasks, drain, restart, resume
#   scripts/redeploy.sh --force            # restart even with a chat running
#
# Env:
#   KESTREL_URL    default http://127.0.0.1:8787
#   KESTREL_TOKEN  bearer token; or put it in $HOME/.config/kestrel/token
set -uo pipefail

URL="${KESTREL_URL:-http://127.0.0.1:8787}"
COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TOKEN="${KESTREL_TOKEN:-}"
[[ -z "$TOKEN" && -r "$HOME/.config/kestrel/token" ]] && TOKEN="$(cat "$HOME/.config/kestrel/token")"

CHECK_ONLY=0 FORCE=0 PAUSE=0 WAIT_SECS=0 BUILD=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_ONLY=1 ;;
    --force) FORCE=1 ;;
    --pause) PAUSE=1 ;;
    --no-build) BUILD=0 ;;
    --wait) WAIT_SECS="${2:?--wait needs seconds}"; shift ;;
    -h|--help) sed -n '2,25p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [[ -z "$TOKEN" ]]; then
  echo "no token: set KESTREL_TOKEN or write it to \$HOME/.config/kestrel/token" >&2
  exit 2
fi

api() { curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }

# Report every task's status and whether a main-agent turn is running.
report() {
  api "$URL/api/tasks" | python3 -c '
import json,sys
d=json.load(sys.stdin); rows=d if isinstance(d,list) else d.get("tasks",[])
live=[t for t in rows if t.get("status") in ("running","paused")]
for t in live: print(t["id"], t["status"], t.get("in_flight") or 0, (t.get("name") or "")[:28])
' > /tmp/.kestrel_redeploy_tasks || { echo "cannot read /api/tasks" >&2; exit 1; }
  while read -r id status inflight name; do
    [[ -z "$id" ]] && continue
    chat=$(api "$URL/api/tasks/$id/chat/status" | python3 -c 'import json,sys;print("yes" if json.load(sys.stdin).get("running") else "no")' 2>/dev/null)
    printf '  task %-4s %-8s in_flight=%-2s chat=%-3s %s\n' "$id" "$status" "$inflight" "$chat" "$name"
    [[ "$chat" == "yes" ]] && BUSY_CHAT=1
    [[ "$(echo "$inflight" | tr -dc 0-9)" != "0" ]] && BUSY_WORK=1
  done < /tmp/.kestrel_redeploy_tasks
}

BUSY_CHAT=0
BUSY_WORK=0
echo "KESTREL at $URL"
echo "running work:"
report
echo

if [[ $CHECK_ONLY -eq 1 ]]; then
  [[ $BUSY_CHAT -eq 1 ]] && echo "a main-agent chat turn is in progress"
  [[ $BUSY_WORK -eq 1 ]] && echo "intents are in flight"
  [[ $BUSY_CHAT -eq 0 && $BUSY_WORK -eq 0 ]] && echo "idle — safe to restart"
  exit 0
fi

waited=0
while [[ $BUSY_CHAT -eq 1 && $waited -lt $WAIT_SECS ]]; do
  sleep 15; waited=$((waited+15))
  echo "waiting for the chat turn to finish (${waited}s/${WAIT_SECS}s)..."
  BUSY_CHAT=0; BUSY_WORK=0; report >/dev/null
done

if [[ $BUSY_CHAT -eq 1 && $FORCE -eq 0 ]]; then
  echo "refusing to restart: a main-agent chat turn is running." >&2
  echo "  finish it, use --wait N, or pass --force to cancel it deliberately." >&2
  exit 1
fi

PAUSED=()
if [[ $BUSY_WORK -eq 1 && $FORCE -eq 0 && $PAUSE -eq 1 ]]; then
  while read -r id status inflight name; do
    [[ -z "$id" || "$status" != "running" ]] && continue
    if api -X POST "$URL/api/tasks/$id/pause" >/dev/null; then PAUSED+=("$id"); fi
  done < /tmp/.kestrel_redeploy_tasks
  echo "paused ${#PAUSED[@]} task(s) to let in-flight intents drain"
  for _ in $(seq 1 24); do
    sleep 5
    left=$(api "$URL/api/tasks" | python3 -c '
import json,sys
d=json.load(sys.stdin); rows=d if isinstance(d,list) else d.get("tasks",[])
print(sum((t.get("in_flight") or 0) for t in rows))')
    [[ "$left" == "0" ]] && break
  done
fi

cd "$COMPOSE_DIR" || exit 1
if [[ $BUILD -eq 1 ]]; then
  echo "building..."
  docker compose build server || exit 1
fi

echo "restarting (drain window: ${KESTREL_SHUTDOWN_DRAIN:-90s})..."
docker compose up -d --force-recreate server || exit 1
for _ in $(seq 1 60); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "$URL/api/health")
  [[ "$code" == "200" ]] && break
  sleep 2
done
echo "health: $code"

for id in "${PAUSED[@]:-}"; do
  [[ -n "$id" ]] && api -X POST "$URL/api/tasks/$id/resume" >/dev/null && echo "resumed task $id"
done
