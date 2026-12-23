#!/bin/bash
# Install an unpacked release over an existing installation, keeping its
# configuration, secrets and data (DEPLOYMENT.md, "Upgrades without git").
#
# As root on the host, with the release unpacked next to the installation:
#   mkdir /opt/radar-new && tar -C /opt/radar-new -xzf bgk-vuln-radar-<version>-<date>.tar.gz
#   bash /opt/radar-new/scripts/install-update.sh
#
# Options:
#   --target DIR       the installation (default /opt/radar)
#   --backup-dir DIR   where the backup goes (default /root/radar-backups)
#
# Steps; the script stops at the first error and deletes nothing of the installation:
#   1. backs up the database (pg_dump) and .env, backup.env, secrets/, certs/
#   2. copies those into the release; creates missing optional secret files empty
#   3. builds the new images (backend, UI, database) while the old version keeps running
#   4. moves the installation aside (<target>-old-<time>, its compose file renamed to
#      docker-compose.yml.disabled) and the release in its place
#   5. starts it (the migrations run first), checks that no container keeps
#      failing, and refreshes installed systemd units
# The database lives in a Docker volume and is not touched by the move. If the
# script stops before step 4, it removes the configuration it copied into the
# release, and it can simply run again.
set -euo pipefail

release="$(cd "$(dirname "$0")/.." && pwd)"
target=/opt/radar
backups=/root/radar-backups
while [ $# -gt 0 ]; do
    case "$1" in
    --target) target="$2"; shift 2 ;;
    --backup-dir) backups="$2"; shift 2 ;;
    *) echo "usage: $0 [--target DIR] [--backup-dir DIR]" >&2; exit 2 ;;
    esac
done

die() { echo "error: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

[ -d "$target" ] || die "no installation at $target (use --target)"
target="$(cd "$target" && pwd)"
[ "$release" != "$target" ] || die "unpack the release next to $target, not into it"
for path in .env secrets certs docker-compose.yml; do
    [ -e "$target/$path" ] || die "$target/$path is missing: is $target an installation?"
done
for path in .env secrets certs backup.env mail-templates; do
    [ ! -e "$release/$path" ] || die "$release/$path exists; unpack the release archive into a new, empty directory"
done
[ -r "$target/secrets/db_owner_password" ] || die "cannot read $target/secrets: run it as root (sudo)"
docker compose version >/dev/null || die "docker compose is not available"

# Secret files the new compose file declares; only these may be created empty.
OPTIONAL_SECRETS=" oidc_client_secret rapid7_api_key github_token nvd_api_key smtp_ca smtp_password "
needed="$(sed -n 's|^ *file: \./secrets/\([A-Za-z0-9_]*\) *$|\1|p' "$release/docker-compose.yml")"
for name in $needed; do
    if [ ! -e "$target/secrets/$name" ] && [[ "$OPTIONAL_SECRETS" != *" $name "* ]]; then
        die "the new version needs secrets/$name, which cannot be empty: create it first (DEPLOYMENT.md, step 3)"
    fi
done

stamp="$(date +%Y%m%d-%H%M%S)"
saved="$backups/$stamp"
old="$target-old-$stamp"
cat "$release/RELEASE" 2>/dev/null || true
echo "installing $release into $target"

step "1/5 Backup to $saved"
umask 077
mkdir -p "$saved"
(cd "$target" && docker compose exec -T db sh -c \
    'PGPASSWORD="$(cat /run/secrets/db_owner_password)" exec pg_dump --username=radar_owner --dbname=radar --format=custom') \
    >"$saved/radar.dump" || die "database backup failed (is the stack running?); nothing was changed"
[ -s "$saved/radar.dump" ] || die "the database backup is empty; nothing was changed"
config=(.env secrets certs)
[ -f "$target/backup.env" ] && config+=(backup.env)
# Mail templates changed on this host (DEPLOYMENT.md, step 16).
[ -d "$target/mail-templates" ] && config+=(mail-templates)
tar -C "$target" -czpf "$saved/config.tgz" "${config[@]}" ||
    die "the backup of the configuration failed (output above); nothing was changed"
ls -l "$saved"

step "2/5 Configuration"
switched=0
# Until the switch, the copies in the release are the only thing this script added.
remove_copies() {
    if [ "$switched" = 0 ]; then
        for path in "${config[@]}"; do rm -rf "${release:?}/$path"; done
    fi
}
trap remove_copies EXIT
for path in "${config[@]}"; do
    cp -a "$target/$path" "$release/"
done
for name in $needed; do
    if [ ! -e "$release/secrets/$name" ]; then
        install -m 400 /dev/null "$release/secrets/$name"
        if ! chown 10010:10010 "$release/secrets/$name" 2>/dev/null; then
            # The application (UID 10010) must be able to read it; empty, it reveals
            # nothing, and secrets/ itself stays closed (0700).
            chmod 444 "$release/secrets/$name"
            echo "warning: could not chown secrets/$name to 10010; made the empty file readable instead" >&2
        fi
        echo "created an empty secrets/$name (new in this version)"
    fi
done
# Settings of the new .env.example that the installation's .env does not set.
new_keys="$(comm -23 <(sed -n 's/^\([A-Z][A-Z0-9_]*\)=.*/\1/p' "$release/.env.example" | sort -u) \
    <(sed -n 's/^[[:space:]]*\([A-Z][A-Z0-9_]*\)=.*/\1/p' "$release/.env" | sort -u))"
if [ -n "$new_keys" ]; then
    echo "settings in .env.example that .env does not set (defaults apply; see DEPLOYMENT.md):"
    echo "$new_keys" | sed 's/^/  /'
fi

step "3/5 Build (the old version keeps running)"
# All three images are built here, the database's too (db/Dockerfile, since 2026-12-23), so a
# registry that does not answer stops the update before the switch and not after it.
(cd "$release" && docker compose build) ||
    die "the build failed (output above); nothing was changed and the old version keeps running. Fix the cause and run the script again (a base image that could not be fetched: Docker Hub limits anonymous pulls per hour; try again later, or sign in with docker login)"

step "4/5 Switch"
mv "$target" "$old"
if ! mv "$release" "$target"; then
    mv "$old" "$target"
    die "could not move $release to $target; the old installation is back in place"
fi
switched=1
# A shell that was in $target is now in $old. docker compose run there would
# rebuild the backend image from the old source and restart api and workers on it.
mv "$old/docker-compose.yml" "$old/docker-compose.yml.disabled"
echo "old installation: $old (docker-compose.yml renamed to docker-compose.yml.disabled)"

step "5/5 Start"
cd "$target"
failed() {
    docker compose ps -a >&2 || true
    echo >&2
    echo "error: $1. The old installation is in $old," >&2
    echo "the backup in $saved; to go back, follow DEPLOYMENT.md, \"Rollback of an update\"." >&2
    exit 1
}
docker compose up -d --wait || failed "the new version did not start"
# Containers without a health check (the workers) count as started as soon as
# they run, even if they fail a second later and restart in a loop. Watch them.
sleep 20
broken=""
for id in $(docker compose ps -a -q); do
    read -r name state restarts code <<<"$(docker inspect -f '{{.Name}} {{.State.Status}} {{.RestartCount}} {{.State.ExitCode}}' "$id")"
    case "$name" in
    */radar-migrate) [ "$state" = exited ] && [ "$code" = 0 ] || broken="$broken ${name#/}" ;;
    *) [ "$state" = running ] && [ "$restarts" = 0 ] || broken="$broken ${name#/}" ;;
    esac
done
[ -z "$broken" ] || failed "these containers keep failing:$broken (docker compose logs <service>)"
docker compose ps -a
docker compose logs migrate 2>/dev/null | tail -n 1 || true
# The previous version's images lost their tags to the new build; running containers keep theirs.
# A rollback rebuilds from the old directory anyway (DEPLOYMENT.md, "Rollback of an update").
docker image prune -f >/dev/null 2>&1 && echo "removed the untagged images of earlier versions" || true

changed=0
for unit in systemd/*.service systemd/*.timer; do
    installed="/etc/systemd/system/$(basename "$unit")"
    if [ -e "$installed" ] && ! cmp -s "$unit" "$installed"; then
        if cp "$unit" "$installed" 2>/dev/null; then
            echo "updated $installed"
            changed=1
        else
            echo "warning: $installed differs from $unit; copy it as root" >&2
        fi
    fi
done
if [ "$changed" = 1 ]; then
    systemctl daemon-reload
    if systemctl is-active -q radar-egress-firewall.service; then
        systemctl restart radar-egress-firewall.service
    fi
fi

# Last assignment in .env, without quotes or a trailing comment.
env_value() {
    sed -n "s/^$1=//p" .env | tail -n 1 | sed -e 's/[[:space:]]#.*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}
url="https://$(env_value TLS_BIND_ADDRESS):$(env_value TLS_PUBLIC_PORT)/api/session"
echo
echo "check: $url answers $(curl -sk -m 5 -o /dev/null -w '%{http_code}' "$url" || true) (expected: 401)"
echo
echo "Done. Backup: $saved. Old installation: $old."
echo "Both contain secrets: delete them once the new version has run fine for a while."
echo "A shell that was in $target is now in $old: cd $target again."
