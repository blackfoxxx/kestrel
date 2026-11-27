#!/usr/bin/env bash
# One-command snapshot of everything CHIMERA needs to come back after a reboot,
# a disk failure, or a bad upgrade.
#
# What is in a snapshot and why:
#   pg.dump        the PostgreSQL database (tasks, goals, intents, facts, findings,
#                  activity, LLM profiles, settings, audit ledger, MCP servers).
#                  A custom-format dump, verified with `pg_restore --list` before
#                  the snapshot is declared good.
#   keys.tar.gz    keys/jwt.key. This is NOT only a signing key: the Mullvad
#                  account and private key are AES-GCM encrypted with a key
#                  derived from it. Losing it means re-registering the VPN device
#                  and resetting the admin password (it happened on 2026-11-26).
#   data.tar.gz    transcripts, per-intent work dirs, stage, tunnels. Excludes
#                  data/backups so snapshots do not nest.
#   skills.tar.gz  the skill tree the agents load.
#   repo.bundle    a git bundle of every ref, so the source AND its history
#                  survive even if the checkout is lost.
#   .env           deployment secrets (Postgres password, ports), mode 600.
#   MANIFEST       sha256 of every file, git HEAD, DB row counts, versions.
#
# Usage: scripts/backup.sh [destination]
#   default destination: ${CHIMERA_BACKUP_DIR:-$HOME/backups/chimera}
# Env: CHIMERA_BACKUP_KEEP (default 14 snapshots)
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

DEST="${1:-${CHIMERA_BACKUP_DIR:-$HOME/backups/chimera}}"
KEEP="${CHIMERA_BACKUP_KEEP:-14}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$DEST/$STAMP"
DB="${POSTGRES_DB:-chimera}"
DBUSER="${POSTGRES_USER:-chimera}"

say() { printf '%s\n' "$*"; }
die() { printf 'backup: %s\n' "$*" >&2; exit 1; }

# A snapshot without the encryption key is not a snapshot: it restores a database
# whose VPN secrets can never be decrypted again.
[[ -s keys/jwt.key ]] || die "keys/jwt.key is missing or empty — refusing to write a snapshot that cannot restore the VPN secrets"

mkdir -p "$OUT"
chmod 700 "$DEST" "$OUT"

say "snapshot: $OUT"

# --- database -------------------------------------------------------------
# Custom format (-Fc): restorable with pg_restore, supports --clean and selective
# restore, and can be listed to prove it is not a truncated file.
#
# llm_records is excluded by default. It is the LLM request/response audit log —
# 65k rows and 14 GB on this deployment because every row keeps the full prompt
# and completion bodies — and nothing in it is needed to resume an engagement.
# The schema is still dumped, so a restore recreates an empty table. Set
# CHIMERA_BACKUP_FULL=1 for a complete dump (it is measured in minutes and GB).
DUMP_ARGS=(-Fc --lock-wait-timeout=30s)
if [[ "${CHIMERA_BACKUP_FULL:-0}" != "1" ]]; then
  DUMP_ARGS+=(--exclude-table-data=llm_records)
  say "  note             llm_records data excluded (telemetry; CHIMERA_BACKUP_FULL=1 to include)"
fi

# The nightly run must not fail just because the app is down (a reboot, a bad
# deploy, a manual stop). Starting the database container does not touch data and
# is a no-op when it is already up.
if [[ "$(docker inspect kestrel-postgres-1 --format '{{.State.Running}}' 2>/dev/null)" != "true" ]]; then
  say "  note             postgres was not running — starting it"
  docker compose up -d postgres >/dev/null || die "could not start the postgres container"
  for _ in $(seq 1 30); do
    docker compose exec -T postgres pg_isready -U "$DBUSER" >/dev/null 2>&1 && break
    sleep 2
  done
fi
timeout 1800 docker compose exec -T postgres pg_dump -U "$DBUSER" "${DUMP_ARGS[@]}" "$DB" > "$OUT/pg.dump" \
  || die "pg_dump failed or timed out"
docker compose exec -T postgres pg_restore --list < "$OUT/pg.dump" > /dev/null \
  || die "pg.dump failed pg_restore --list (truncated or corrupt)"
say "  pg.dump          $(du -h "$OUT/pg.dump" | cut -f1)"

# --- keys, data, skills, env ---------------------------------------------
# Read them through a container. The app runs as root and leaves root-only files
# behind — keys/jwt.key is 0600 root — so a backup running as the login user (or
# from cron) cannot read the one file the whole snapshot depends on. The same
# container writes the archives, then hands them back to the caller's uid.
docker run --rm -v "$REPO":/src:ro -v "$OUT":/out alpine sh -c '
  tar -C /src -czf /out/keys.tar.gz keys &&
  tar -C /src --exclude=data/backups -czf /out/data.tar.gz data &&
  tar -C /src -czf /out/skills.tar.gz skills' || die "archiving keys/data/skills failed"
docker run --rm -v "$OUT":/out alpine chown -R "$(id -u):$(id -g)" /out
say "  keys.tar.gz      $(du -h "$OUT/keys.tar.gz" | cut -f1)"
say "  data.tar.gz      $(du -h "$OUT/data.tar.gz" | cut -f1)"
say "  skills.tar.gz    $(du -h "$OUT/skills.tar.gz" | cut -f1)"
[[ -f .env ]] && install -m 600 .env "$OUT/env"

# The operator's own credentials live outside the repo: the API bearer token and
# the admin password. Without them a restored platform is up but you cannot log in
# (the reboot cost exactly that). 0600 inside a 0700 snapshot directory.
CRED_DIR="${CHIMERA_CRED_DIR:-$HOME/.config/chimera}"
if [[ -d "$CRED_DIR" ]]; then
  tar -C "$(dirname "$CRED_DIR")" -czf "$OUT/credentials.tar.gz" "$(basename "$CRED_DIR")" \
    && chmod 600 "$OUT/credentials.tar.gz" \
    && say "  credentials.tar.gz $(du -h "$OUT/credentials.tar.gz" | cut -f1)"
fi

# --- repository + history -------------------------------------------------
if [[ -d .git ]]; then
  git bundle create "$OUT/repo.bundle" --all >/dev/null 2>&1 \
    && say "  repo.bundle      $(du -h "$OUT/repo.bundle" | cut -f1)" \
    || say "  repo.bundle      FAILED (continuing: the snapshot is still usable)"
fi

# --- manifest -------------------------------------------------------------
HEAD_REV="$(git rev-parse --short HEAD 2>/dev/null || echo none)"
COUNTS="$(docker compose exec -T postgres psql -U "$DBUSER" -d "$DB" -t -A -F' ' -c \
  "select (select count(*) from tasks)||' tasks, '||(select count(*) from exploration_nodes where kind='intent')||' intents, '||(select count(*) from findings)||' findings';" 2>/dev/null | head -1)"
{
  echo "created_at: $STAMP"
  echo "git_head:   $HEAD_REV"
  echo "database:   $COUNTS"
  echo "image:      $(docker image inspect chimera:local --format '{{.Id}}' 2>/dev/null || echo none)"
  echo
  echo "sha256:"
  ( cd "$OUT" && sha256sum pg.dump keys.tar.gz data.tar.gz skills.tar.gz 2>/dev/null; \
    [[ -f env ]] && sha256sum env; \
    [[ -f credentials.tar.gz ]] && sha256sum credentials.tar.gz; \
    [[ -f repo.bundle ]] && sha256sum repo.bundle )
} > "$OUT/MANIFEST"
say "  manifest         git $HEAD_REV · $COUNTS"

# --- retention ------------------------------------------------------------
# Keep the newest $KEEP snapshots; never delete the one just written.
mapfile -t old < <(find "$DEST" -mindepth 1 -maxdepth 1 -type d -name '20*T*Z' | sort | head -n -"$KEEP")
for d in "${old[@]:-}"; do
  [[ -n "$d" && "$d" != "$OUT" ]] && rm -rf "$d" && say "  pruned           $(basename "$d")"
done

say "done: $(du -sh "$OUT" | cut -f1) in $OUT"
