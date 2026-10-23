#!/bin/sh
# Runs once, when the postgres container initialises an empty data volume
# (docker-entrypoint-initdb.d). Creates the role the api and workers connect
# as. It owns nothing: `bgk-vuln-radar migrate` (as radar_owner) creates the
# schema and grants this role row access, and nothing else.
set -eu

APP_PASSWORD="$(cat /run/secrets/db_app_password)"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    --set=app_password="$APP_PASSWORD" <<'EOSQL'
CREATE ROLE radar_app LOGIN PASSWORD :'app_password';
-- Nobody but the owner creates objects in the schema (default since PostgreSQL 15).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
EOSQL
