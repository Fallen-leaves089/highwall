#!/bin/sh
set -eu

mkdir -p "$PGDATA"

if [ ! -s "$PGDATA/PG_VERSION" ]; then
  find "$PGDATA" -mindepth 1 -maxdepth 1 -exec rm -rf {} +
  until pg_isready -h postgres-primary -p 5432 -U highwall >/dev/null 2>&1; do
    sleep 1
  done
  PGPASSWORD="$POSTGRES_REPLICATION_PASSWORD" pg_basebackup \
    -h postgres-primary \
    -p 5432 \
    -D "$PGDATA" \
    -U replication \
    -Fp \
    -Xs \
    -R
  chmod 700 "$PGDATA"
fi

exec docker-entrypoint.sh postgres
