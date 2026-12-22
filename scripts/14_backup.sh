#!/usr/bin/env bash
# 14_backup.sh: backup di PostgreSQL con pgBackRest (repository cifrato)
# Uso: ./scripts/14_backup.sh [full|diff|incr]   (predefinito: full)
# Esce con codice diverso da 0 se il controllo o il backup falliscono.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/.."

TYPE="${1:-full}"
case "$TYPE" in
  full|diff|incr) ;;
  *) echo "uso: $0 [full|diff|incr]" >&2; exit 2 ;;
esac

docker compose exec -T postgres pgbackrest --stanza=gym check
docker compose exec -T postgres pgbackrest --stanza=gym backup --type="$TYPE"
docker compose exec -T postgres pgbackrest --stanza=gym info
echo "[OK] backup $TYPE completato"