#!/bin/bash
# Build a release archive of this repository, for hosts without git access.
#
#   bash scripts/make-release.sh [output-directory]       default: $HOME
#
# Writes bgk-vuln-radar-<version>-<date>.tar.gz and a .sha256 file next to it.
# The archive holds the software only, taken from a fixed list of paths: no
# .env, backup.env, secrets/ or certs/, no git metadata, nothing local (caches,
# node_modules, build output, stray notes). A RELEASE file in it names the
# version and the git commit. Install it on the host with
# scripts/install-update.sh (DEPLOYMENT.md, "Upgrades without git").
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-$HOME}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
case "$out/" in
"$repo"/*)
    echo "error: write the archive outside the repository, not into $out" >&2
    exit 2
    ;;
esac

# What makes up the software; anything else in the repository stays behind.
PATHS=(
    .env.example .gitignore .gitlab-ci.yml DEPLOYMENT.md Makefile README.md THIRD_PARTY_NOTICES.md
    docker-compose.yml backend db docs frontend nginx scripts systemd
)
for path in "${PATHS[@]}"; do
    [ -e "$repo/$path" ] || { echo "error: $path is missing in $repo" >&2; exit 1; }
done

version="$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$repo/backend/src/bgk_vuln_radar/__init__.py")"
name="bgk-vuln-radar-${version:?no version found}-$(date +%Y%m%d-%H%M)"
archive="$out/$name.tar.gz"

commit="unknown (no git)"
if git -C "$repo" rev-parse --verify -q HEAD >/dev/null 2>&1; then
    commit="$(git -C "$repo" rev-parse HEAD)"
    [ -z "$(git -C "$repo" status --porcelain 2>/dev/null)" ] || commit="$commit, with uncommitted changes"
fi
meta="$(mktemp -d)"
trap 'rm -rf "$meta"' EXIT
printf 'bgk-vuln-radar %s\nbuilt %s\ncommit %s\n' "$version" "$(date -Iseconds)" "$commit" >"$meta/RELEASE"

tar --create --gzip --file "$archive" --owner=0 --group=0 --numeric-owner --sort=name \
    --exclude=node_modules --exclude=dist --exclude=.vite --exclude='*.tsbuildinfo' --exclude=__pycache__ --exclude='*.py[cod]' \
    --exclude=.pytest_cache --exclude=.mypy_cache --exclude=.ruff_cache --exclude=.hypothesis \
    --exclude=.venv --exclude=.devdb --exclude=.coverage --exclude=coverage.xml --exclude=report.xml \
    -C "$repo" "${PATHS[@]}" -C "$meta" RELEASE

# Never ship host secrets, whatever the folders contain.
if tar -tzf "$archive" | grep -E '(^|/)(\.env|backup\.env)$|(^|/)(secrets|certs)/' >&2; then
    rm -f "$archive"
    echo "error: the archive would contain the files above; nothing written" >&2
    exit 1
fi
(cd "$out" && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")

echo "$archive ($(du -h "$archive" | cut -f1), $(tar -tzf "$archive" | wc -l) entries)"
echo "commit $commit"
echo
echo "Copy both files to the host, e.g.:"
echo "  scp -J <you>@<jumphost> $archive $archive.sha256 <you>@dcvmcp01.bgk-it.de:/tmp/"
echo "Then on the host, as root (DEPLOYMENT.md, \"Upgrades without git\"):"
echo "  cd /tmp && sha256sum -c $name.tar.gz.sha256"
echo "  mkdir /opt/radar-new && tar -C /opt/radar-new -xzf /tmp/$name.tar.gz"
echo "  bash /opt/radar-new/scripts/install-update.sh"
