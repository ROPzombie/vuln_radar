#!/bin/sh
# Throwaway local PostgreSQL 18 for development and tests, without Docker.
#
#   scripts/dev-db.sh start          create (first time) and start, TCP 127.0.0.1 only
#   scripts/dev-db.sh url [DB]       print the SQLAlchemy URL (default database: postgres)
#   scripts/dev-db.sh createdb NAME  create a database, e.g. radar_dev
#   scripts/dev-db.sh stop
#
# Data lives in $RADAR_DEVDB_DIR (default .devdb/ in the repository, git-ignored).
# Keep it out of synced folders (Nextcloud): set RADAR_DEVDB_DIR to a local path.
set -eu

PGBIN="${PGBIN:-/usr/lib/postgresql/18/bin}"
DIR="${RADAR_DEVDB_DIR:-$(cd "$(dirname "$0")/.." && pwd)/.devdb}"
PORT="${RADAR_DEVDB_PORT:-55432}"

case "${1:-}" in
start)
    if [ ! -d "$DIR/data" ]; then
        mkdir -p "$DIR"
        umask 077
        # Random superuser password; scram-sha-256 for every connection.
        head -c 24 /dev/urandom | base64 | tr -d '/+=' >"$DIR/password"
        "$PGBIN/initdb" -D "$DIR/data" -U postgres --auth=scram-sha-256 --pwfile="$DIR/password" \
            -E UTF8 --locale=C.UTF-8 >"$DIR/initdb.log"
    fi
    # No unix socket: its path would be too long under deep directories.
    "$PGBIN/pg_ctl" -D "$DIR/data" -l "$DIR/postgres.log" -w \
        -o "-c listen_addresses=127.0.0.1 -p $PORT -c unix_socket_directories=''" start >/dev/null
    echo "PostgreSQL running on 127.0.0.1:$PORT (data in $DIR)"
    ;;
stop)
    "$PGBIN/pg_ctl" -D "$DIR/data" -m fast -w stop
    ;;
url)
    echo "postgresql+psycopg://postgres:$(cat "$DIR/password")@127.0.0.1:$PORT/${2:-postgres}"
    ;;
createdb)
    PGPASSWORD="$(cat "$DIR/password")" "$PGBIN/createdb" -h 127.0.0.1 -p "$PORT" -U postgres "${2:?database name}"
    ;;
*)
    echo "usage: $0 start|stop|url [DB]|createdb NAME" >&2
    exit 2
    ;;
esac
