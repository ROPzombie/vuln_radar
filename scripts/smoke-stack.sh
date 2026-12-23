#!/bin/bash
# Build and start the whole stack once on a development machine, the way the
# host does it from a release archive, then take it down again. Run it before
# handing a release over: it catches what the unit tests cannot, such as a
# build that fails in the image (tsc, uv.lock), a migration that fails on an
# empty database, a container that starts and dies, or a file missing from the
# archive.
#
#   bash scripts/smoke-stack.sh [--keep] [--port N] [--work DIR]
#
#   --keep      leave the stack running for a look (prints how to stop it)
#   --port N    the TLS port on 127.0.0.1 (default 8444)
#   --work DIR  where the archive is unpacked (default: a directory under $TMPDIR)
#
# What it does:
#   1. scripts/make-release.sh into the work directory, unpacks the archive there
#   2. writes a throwaway .env, random secrets and a self-signed certificate
#   3. docker compose build, up --wait, and the same checks as install-update.sh
#   4. requests through the proxy, the CLI in the image, the schema check
#   5. docker compose down -v, work directory removed (not with --keep)
#
# Everything is separate from a real installation: compose project radar-smoke,
# image tag "smoke", its own volumes. The container names of the compose file
# are fixed (radar-db, ...), so it refuses to run next to a radar stack.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
keep=0
port=8444
work=""
while [ $# -gt 0 ]; do
    case "$1" in
    --keep) keep=1; shift ;;
    --port) port="$2"; shift 2 ;;
    --work) work="$2"; shift 2 ;;
    *) echo "usage: $0 [--keep] [--port N] [--work DIR]" >&2; exit 2 ;;
    esac
done

die() { echo "error: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

for tool in docker openssl tar curl; do
    command -v "$tool" >/dev/null || die "$tool is not installed"
done
docker compose version >/dev/null || die "docker compose is not available"
# The compose file names its containers; a second stack with the same names cannot start.
if busy="$(docker ps -a --format '{{.Names}} {{.Label "com.docker.compose.project"}}' |
    awk '$1 ~ /^radar-/ && $2 != "radar-smoke" {print $1}')" && [ -n "$busy" ]; then
    die "containers of another radar stack exist ($(echo "$busy" | tr '\n' ' ')); the smoke run is for development machines"
fi

[ -n "$work" ] || work="$(mktemp -d "${TMPDIR:-/tmp}/radar-smoke.XXXXXX")"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
case "$work/" in "$repo"/*) die "the work directory must be outside the repository" ;; esac
stack="$work/stack"
[ ! -e "$stack" ] || die "$stack exists; remove it or pass another --work directory"

compose() { docker compose --project-name radar-smoke "$@"; }

cleanup() {
    status=$?
    if [ "$keep" = 1 ]; then
        echo
        echo "stack left running in $stack; stop it with:"
        echo "  (cd $stack && docker compose --project-name radar-smoke down -v) && rm -rf $work"
        return
    fi
    if [ -f "$stack/docker-compose.yml" ]; then
        if [ "$status" != 0 ]; then
            echo
            echo "== logs of the failed run (last lines per service)"
            (cd "$stack" && compose logs --tail 15 2>/dev/null) || true
        fi
        (cd "$stack" && compose down -v --remove-orphans >/dev/null 2>&1) || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

step "1/5 Release archive"
made="$(bash "$repo/scripts/make-release.sh" "$work")" || die "make-release.sh failed"
echo "$made" | head -n 2
archive="$(ls "$work"/bgk-vuln-radar-*.tar.gz)"
mkdir "$stack"
tar -C "$stack" -xzf "$archive"
cat "$stack/RELEASE"

step "2/5 Throwaway configuration"
cd "$stack"
# Networks: the compose file's defaults are for dcvmcp01; other stacks on a
# development machine may use them (SMOKE_NET_* in the environment to change).
cat >.env <<ENV
RADAR_HOSTNAME=localhost
TLS_BIND_ADDRESS=127.0.0.1
TLS_PUBLIC_PORT=$port
TLS_TRUSTED_PROXY=127.0.0.1
TLS_HSTS_MAX_AGE=0
RADAR_LOCAL_LOGIN_ENABLED=true
RADAR_NET_EDGE=${SMOKE_NET_EDGE:-172.30.250.0/28}
RADAR_NET_EGRESS=${SMOKE_NET_EGRESS:-172.30.251.0/28}
RADAR_NET_PUBLIC=${SMOKE_NET_PUBLIC:-172.30.252.0/28}
RADAR_VERSION=smoke
RADAR_LOG_LEVEL=INFO
ENV
# The containers run as 70 (db) and 10010 (app); without root here the files
# cannot be given to them, so they are world-readable. They are random and
# die with the directory.
mkdir -m 755 secrets certs mail-templates
for name in db_owner_password db_app_password app_secret_key; do
    openssl rand -hex 32 >"secrets/$name"
done
for name in oidc_client_secret rapid7_api_key github_token nvd_api_key smtp_ca smtp_password teams_webhook; do
    : >"secrets/$name"
done
chmod 444 secrets/*
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
    -subj "/CN=localhost" -keyout certs/privkey.pem -out certs/fullchain.pem 2>/dev/null
chmod 444 certs/*
echo "stack in $stack, https://127.0.0.1:$port"

step "3/5 Build and start"
# The build's output goes to a file; on failure its end is shown, so the failing step's
# error is in the output and not lost.
if ! compose build --progress plain >"$work/build.log" 2>&1; then
    tail -n 80 "$work/build.log"
    die "the build failed (output above)"
fi
for image in bgk-vuln-radar:smoke bgk-vuln-radar-ui:smoke bgk-vuln-radar-db:smoke; do
    docker image ls --format 'built {{.Repository}}:{{.Tag}} ({{.Size}})' "$image"
done
# --no-build: the images were just built (migrate would otherwise build again on every up).
compose up -d --wait --wait-timeout 300 --quiet-pull --no-build || die "the stack did not start"
# As install-update.sh: a worker without a health check counts as started even
# if it dies a second later and restarts in a loop.
sleep 20
broken=""
for id in $(compose ps -a -q); do
    read -r name state restarts code <<<"$(docker inspect -f '{{.Name}} {{.State.Status}} {{.RestartCount}} {{.State.ExitCode}}' "$id")"
    case "$name" in
    */radar-migrate) [ "$state" = exited ] && [ "$code" = 0 ] || broken="$broken ${name#/}" ;;
    *) [ "$state" = running ] && [ "$restarts" = 0 ] || broken="$broken ${name#/}" ;;
    esac
done
[ -z "$broken" ] || die "these containers keep failing:$broken"
compose ps -a --format 'table {{.Name}}\t{{.Status}}'
compose logs migrate 2>/dev/null | tail -n 1

step "4/5 Checks"
failed=0
check() {
    local label="$1"
    shift
    if "$@"; then echo "ok   $label"; else echo "FAIL $label"; failed=1; fi
}
http() { curl -sk -m 10 -o /dev/null -w '%{http_code}' "https://127.0.0.1:$port$1"; }
expect_http() { [ "$(http "$1")" = "$2" ]; }
has_header() { curl -skI -m 10 "https://127.0.0.1:$port$1" | grep -qi "^$2:"; }
check "/api/session answers 401 through the proxy" expect_http /api/session 401
check "/ serves the UI" expect_http / 200
check "/api/health/ is not reachable from outside" expect_http /api/health/ready 404
check "the UI comes with a Content-Security-Policy" has_header / content-security-policy
check "api answers carry Cache-Control" has_header /api/session cache-control
# The UI's files are in the proxy image, with the hashed assets index.html names.
asset="$(curl -sk -m 10 "https://127.0.0.1:$port/" | grep -o '/assets/[^"]*\.js' | head -n 1)"
check "index.html names a built asset" [ -n "$asset" ]
[ -z "$asset" ] || check "the asset is served: $asset" expect_http "$asset" 200
# The CLI in the backend image, and the schema check against the migrated database.
# (quiet: the command's output is dropped, not the check's own line.)
quiet() { "$@" >/dev/null; }
check "the CLI runs in the image" quiet compose exec -T api bgk-vuln-radar --help
check "the migrated schema matches the code" quiet compose exec -T worker bgk-vuln-radar check-schema
# What a monitoring system asks (scripts/checkmk-radar.sh): a line for the feeds and one for the matching.
# The feeds' state is not checked: this stack has no Rapid7 key, and that feed fails as soon as it has run.
health="$(compose exec -T worker bgk-vuln-radar health || true)"
answers() { [ "$(printf '%s\n' "$health" | grep -c "^$1 ")" = 1 ]; }
check "the health command answers for the feeds" answers '[0-2] feeds'
check "the health command finds no site's matching overdue" answers '0 matching'
# The database is the image built from db/Dockerfile (the official one with Alpine's updates).
check "the database runs the image built here" [ "$(docker inspect -f '{{.Config.Image}}' "$(compose ps -q db)")" = bgk-vuln-radar-db:smoke ]
# A container that outgrows its memory limit is ended at once and does not swap first.
swapping=""
for id in $(compose ps -q); do
    read -r name memory swap <<<"$(docker inspect -f '{{.Name}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' "$id")"
    [ "$memory" != 0 ] && [ "$memory" = "$swap" ] || swapping="$swapping ${name#/}"
done
check "every container's swap limit is its memory limit${swapping:+ (not:$swapping)}" [ -z "$swapping" ]
# Containers of the image run as the app user with a read-only root file system.
check "api runs as the app user (10010)" [ "$(compose exec -T api id -u)" = 10010 ]
check "the image's files cannot be changed" compose exec -T api sh -c '! touch /opt/venv/x 2>/dev/null'
# Errors logged while starting (an exception in a worker or the api).
errors="$(compose logs --no-log-prefix 2>/dev/null | grep -c '"level": *"error"' || true)"
check "no errors logged while starting" [ "$errors" = 0 ]
[ "$errors" = 0 ] || compose logs --no-log-prefix 2>/dev/null | grep '"level": *"error"' | head -n 5
[ "$failed" = 0 ] || die "checks failed (FAIL lines above)"

step "5/5 Done"
echo "built and ran $(sed -n 1p "$stack/RELEASE"), archive $(basename "$archive")"
