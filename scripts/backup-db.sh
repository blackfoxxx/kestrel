#!/usr/bin/env bash
# KESTREL PostgreSQL backup: pg_dump to data/backups with 14-day retention.
# Usage: ./scripts/backup-db.sh [dbname]
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

DB="${1:-${POSTGRES_DB:-kestrel}}"
OUT="data/backups"
mkdir -p "$OUT"
STAMP="$(date -u +%Y%m%d-%H%M%S)"
FILE="$OUT/kestrel-$DB-$STAMP.sql.gz"

# Runs inside the postgres container via docker compose.
docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-kestrel}" "$DB" | gzip > "$FILE"
echo "backup written: $FILE ($(du -h "$FILE" | cut -f1))"

# retention: keep the newest 14
ls -1t "$OUT"/kestrel-"$DB"-*.sql.gz 2>/dev/null | tail -n +15 | while read -r old; do
  rm -f "$old" && echo "pruned: $old"
done
