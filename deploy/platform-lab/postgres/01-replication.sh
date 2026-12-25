#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --set=repl_password="$POSTGRES_REPLICATION_PASSWORD" <<'SQL'
CREATE ROLE replication WITH REPLICATION LOGIN PASSWORD :'repl_password';
SQL

echo "host replication replication 0.0.0.0/0 scram-sha-256" >> "$PGDATA/pg_hba.conf"
