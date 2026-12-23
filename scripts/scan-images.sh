#!/bin/bash
# Known vulnerabilities in the images' OS packages and bundled binaries (Trivy), what `make audit`
# cannot see: it audits the Python and npm dependencies, not the Debian and Alpine packages of the
# base images. Scans the backend, UI and database images that `make smoke` built. Fails on a HIGH
# or CRITICAL finding that has a fix (the cure is moving the pinned digest to a newer base image,
# or the day of OS_UPDATES in the Dockerfile); unfixed ones are counted and listed. A finding the owner
# accepted (ACCEPTED below: reason and last day) is listed and does not fail the scan until then.
#
#   bash scripts/scan-images.sh [--tag TAG] [--all]
#
#   --tag TAG   the tag of the built images (default smoke, as `make smoke` tags them)
#   --all       list every finding, not only the fixable HIGH and CRITICAL ones
#
# Needs Docker. Trivy runs from its image (pinned by digest below; `TRIVY_IMAGE=` to change it)
# against saved image archives, so it needs no access to the Docker socket. Its vulnerability
# database (about 60 MB) is cached in TRIVY_CACHE (default: under $TMPDIR).
set -euo pipefail

tag=smoke
all=0
while [ $# -gt 0 ]; do
    case "$1" in
    --tag) tag="$2"; shift 2 ;;
    --all) all=1; shift ;;
    *) echo "usage: $0 [--tag TAG] [--all]" >&2; exit 2 ;;
    esac
done
die() { echo "error: $*" >&2; exit 1; }

# Trivy 0.76.2. When upgrading, update tag and digest together:
#   docker buildx imagetools inspect ghcr.io/aquasecurity/trivy:<version>
TRIVY_IMAGE="${TRIVY_IMAGE:-ghcr.io/aquasecurity/trivy:0.76.2@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb}"
TRIVY_CACHE="${TRIVY_CACHE:-${TMPDIR:-/tmp}/radar-trivy-cache}"
command -v docker >/dev/null || die "docker is not installed"
command -v python3 >/dev/null || die "python3 is not installed"

images=("bgk-vuln-radar:$tag" "bgk-vuln-radar-ui:$tag" "bgk-vuln-radar-db:$tag")
for image in "${images[@]}"; do
    docker image inspect "$image" >/dev/null 2>&1 || die "$image is not built: run make smoke first"
done

work="$(mktemp -d "${TMPDIR:-/tmp}/radar-scan.XXXXXX")"
mkdir -p "$TRIVY_CACHE"
trap 'rm -rf "$work"' EXIT
failed=0
for image in "${images[@]}"; do
    name="$(echo "$image" | tr '/:@' '___')"
    docker save "$image" -o "$work/$name.tar"
    # As the calling user, so the cache and the reports are not root's.
    docker run --rm -u "$(id -u):$(id -g)" -v "$work:/work" -v "$TRIVY_CACHE:/cache" "$TRIVY_IMAGE" \
        image --cache-dir /cache --input "/work/$name.tar" --scanners vuln --format json --quiet \
        --output "/work/$name.json" || die "trivy failed on $image"
    rm -f "$work/$name.tar"
    python3 - "$work/$name.json" "$image" "$all" <<'PY' || failed=1
import datetime, json, sys
from collections import Counter
report, image, show_all = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3] == "1"
# Findings the radar's owner accepted: (image prefix, CVE, package) -> (last day, who and when, why).
# They are listed on every run and do not fail it until that day; a finding that is gone needs no
# entry any more, so delete it then. Accepting is the owner's decision, not the developer's.
# None at present: libxml2's CVE-2026-86144 in the PostgreSQL image, accepted 2026-11-26, went with the
# image's rebuild of 2026-12-16. An entry looks like this:
#   ("bgk-vuln-radar-db:", "CVE-0000-00000", "package"): ("2027-02-28", "the owner, 2026-11-26", "why it cannot be reached here"),
ACCEPTED = {}
today = datetime.date.today().isoformat()
def acceptance(v):
    for (prefix, cve, package), entry in ACCEPTED.items():
        if image.startswith(prefix) and v.get("VulnerabilityID") == cve and v.get("PkgName") == package:
            return entry
    return None
# Binaries the containers never run, with the reason; their findings are counted, not judged.
NOT_RUN = {"usr/local/bin/gosu": "the db container starts as user 70 (docker-compose.yml), so its entrypoint never calls gosu"}
rows = [(r.get("Target", ""), v) for r in report.get("Results") or [] for v in r.get("Vulnerabilities") or []]
skipped = Counter(t for t, _ in rows if t in NOT_RUN)
rows = [(t, v) for t, v in rows if t not in NOT_RUN]
by_severity, fixable, to_fix, accepted = Counter(), Counter(), 0, []
for _, v in rows:
    severity = v.get("Severity", "UNKNOWN")
    by_severity[severity] += 1
    if v.get("FixedVersion"):
        fixable[severity] += 1
        entry = acceptance(v)
        if entry is not None:
            accepted.append((v, entry))
        if severity in ("CRITICAL", "HIGH") and (entry is None or today > entry[0]):
            to_fix += 1
order = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
summary = ", ".join(f"{s.lower()} {by_severity[s]} ({fixable[s]} fixable)" for s in order if by_severity[s]) or "none"
print(f"\n{image}: {summary}")
for target, n in skipped.items():
    print(f"  ({n} in {target} not judged: {NOT_RUN[target]})")
shown = [(t, v) for t, v in rows if show_all or (v.get("FixedVersion") and v.get("Severity") in ("CRITICAL", "HIGH"))]
for target, v in sorted(shown, key=lambda tv: (order.index(tv[1].get("Severity", "UNKNOWN")), tv[1].get("PkgName", ""))):
    fix = f"fixed in {v['FixedVersion']}" if v.get("FixedVersion") else "no fix yet"
    where = "os package" if target.endswith(".tar") else target
    print(f"  {v.get('Severity', '?'):<8} {v.get('VulnerabilityID', '?'):<18} {v.get('PkgName', '?')} {v.get('InstalledVersion', '')} ({fix}) [{where}]")
for v, (until, who, why) in accepted:
    state = f"accepted until {until}" if today <= until else f"the acceptance ended {until}: fix it or decide again"
    print(f"  {state} ({who}): {v.get('VulnerabilityID')} in {v.get('PkgName')}: {why}")
sys.exit(1 if to_fix else 0)
PY
done
echo
[ "$failed" = 0 ] || die "fixable HIGH or CRITICAL findings (above): move the pinned base images forward"
echo "ok: no fixable HIGH or CRITICAL finding in the images"
