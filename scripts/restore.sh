#!/usr/bin/env bash
# Restore a snapshot written by scripts/backup.sh.
#
# The order matters and is the whole point of this script:
#   1. stop the app (so the database has no clients)
#   2. verify every file against MANIFEST before touching anything
#   3. restore keys/ BEFORE data/ — the VPN secrets are encrypted with that key
#   4. restore the database
#   5. start the app, wait for health, then run scripts/bootcheck.sh
#
# Usage:
#   scripts/restore.sh                 # show the latest snapshot and what it would do
#   scripts/restore.sh <snapshot-dir>  # same, for a specific snapshot
#   scripts/restore.sh <snapshot-dir> --yes   # actually restore
#
# The current data/ and keys/ are moved aside to *.pre-restore-<stamp>, never
# deleted, so a wrong restore can be undone by hand.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

DEST="${KESTREL_BACKUP_DIR:-$HOME/backups/kestrel}"
SRC="${1:-}"
APPLY=0
[[ "${2:-}" == "--yes" || "${1:-}" == "--yes" ]] && APPLY=1
[[ "${1:-}" == "--yes" ]] && SRC=""

if [[ -z "$SRC" ]]; then
  SRC="$(find "$DEST" -mindepth 1 -maxdepth 1 -type d -name '20*T*Z' 2>/dev/null | sort | tail -1)"
fi
[[ -n "$SRC" && -d "$SRC" ]] || { echo "restore: no snapshot found in $DEST" >&2; exit 1; }
[[ -f "$SRC/MANIFEST" ]] || { echo "restore: $SRC has no MANIFEST — refusing an unverified snapshot" >&2; exit 1; }

echo "snapshot: $SRC"
sed -n '1,5p' "$SRC/MANIFEST" | sed 's/^/  /'

# --- verify before touching anything --------------------------------------
echo "verifying checksums…"
( cd "$SRC" && grep -A100 '^sha256:' MANIFEST | tail -n +2 | sha256sum -c - ) || {
  echo "restore: checksum mismatch — the snapshot is damaged" >&2; exit 1; }

if [[ $APPLY -eq 0 ]]; then
  cat <<EOF

Would now:
  1. docker compose stop server
  2. move data/ and keys/ aside (data.pre-restore-<stamp>, keys.pre-restore-<stamp>)
  3. untar keys/, data/, skills/ and the operator credentials
  4. pg_restore --clean --if-exists pg.dump into the ${POSTGRES_DB:-kestrel} database
  5. docker compose up -d server, wait for health, run scripts/bootcheck.sh
  6. leave the git bundle at $SRC/repo.bundle for history recovery

Re-run with --yes to apply.
EOF
  exit 0
fi

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DB="${POSTGRES_DB:-kestrel}"
DBUSER="${POSTGRES_USER:-kestrel}"

echo "stopping the app…"
docker compose stop server >/dev/null

echo "moving the current state aside…"
[[ -d data ]] && mv data "data.pre-restore-$STAMP"
[[ -d keys ]] && mv keys "keys.pre-restore-$STAMP"

echo "restoring keys, data, skills…"
tar -C . -xzpf "$SRC/keys.tar.gz"
tar -C . -xzpf "$SRC/data.tar.gz"
tar -C . -xzpf "$SRC/skills.tar.gz"
[[ -f "$SRC/env" ]] && install -m 600 "$SRC/env" .env

# Operator credentials (API token, admin password). They live outside the repo, so
# they are restored to their own directory, never into the checkout.
if [[ -f "$SRC/credentials.tar.gz" ]]; then
  CRED_DIR="${KESTREL_CRED_DIR:-$HOME/.config/kestrel}"
  mkdir -p "$(dirname "$CRED_DIR")"
  tar -C "$(dirname "$CRED_DIR")" -xzpf "$SRC/credentials.tar.gz"
  echo "credentials restored to $CRED_DIR"
fi

echo "restoring the database…"
# Terminate leftover sessions first: pg_restore --clean drops objects, and a
# lingering client holds locks that make the drop fail halfway.
docker compose exec -T postgres psql -U "$DBUSER" -d postgres -c \
  "select pg_terminate_backend(pid) from pg_stat_activity where datname='$DB' and pid<>pg_backend_pid();" >/dev/null
docker compose exec -T postgres pg_restore --clean --if-exists --no-owner -U "$DBUSER" -d "$DB" < "$SRC/pg.dump"

echo "starting the app…"
docker compose up -d server >/dev/null
for _ in $(seq 1 60); do
  code="$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/api/health 2>/dev/null || echo 000)"
  [[ "$code" == "200" ]] && break
  sleep 2
done
echo "health: $code"

echo
echo "restore complete. The previous state is at data.pre-restore-$STAMP / keys.pre-restore-$STAMP."
echo "Repository history (if .git is gone): git clone $SRC/repo.bundle ${HOME:-~}/KESTREL-history"
echo
"$REPO/scripts/bootcheck.sh"
