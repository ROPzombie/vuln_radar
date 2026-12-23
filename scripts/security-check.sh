#!/bin/bash
# Security check of the release against a throwaway stack, nothing near a real installation:
#   - ZAP baseline scan (passive: spider, AJAX spider, headers, cookies, leaks) as a signed-in admin
#   - ZAP API scan (active: injection, traversal, ... on every endpoint of backend/openapi.json)
#   - a headless Chromium over every page of the UI, signed in and out: CSP violations, page errors
#   - the TLS versions and ciphers of the proxy (sslscan, if installed)
#
#   bash scripts/security-check.sh [--keep] [--port N] [--work DIR] [--no-api-scan]
#
#   --keep         leave the stack and the work directory (reports, the scan session) in place
#   --port N       the TLS port on 127.0.0.1 (default 8444)
#   --work DIR     where the stack and the reports go (default: a directory under $TMPDIR)
#   --no-api-scan  skip the active scan (the slow part, about 5 minutes)
#
# Needs Docker (pulls ghcr.io/zaproxy/zaproxy:stable once, about 2 GB), uv for the backend's
# environment (httpx and pyotp sign the scan account in), the UI's node_modules (playwright-core)
# and a Chromium (CHROMIUM=/path if it is not /usr/bin/chromium). Reports: <work>/zap/*.html.
# Rules that are not findings here are listed in scripts/security-check/zap.conf with their reason.
# Exit status 1 if ZAP reports a failure or the browser sees a CSP violation or a page error.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
keep=0
port=8444
work=""
api_scan=1
while [ $# -gt 0 ]; do
    case "$1" in
    --keep) keep=1; shift ;;
    --port) port="$2"; shift 2 ;;
    --work) work="$2"; shift 2 ;;
    --no-api-scan) api_scan=0; shift ;;
    *) echo "usage: $0 [--keep] [--port N] [--work DIR] [--no-api-scan]" >&2; exit 2 ;;
    esac
done

die() { echo "error: $*" >&2; exit 1; }
step() { echo; echo "== $*"; }

UV="${UV:-uv}"
PNPM="${PNPM:-pnpm}"
ZAP_IMAGE="${ZAP_IMAGE:-ghcr.io/zaproxy/zaproxy:stable}"
CHROMIUM="${CHROMIUM:-$(command -v chromium || command -v chromium-browser || command -v google-chrome || true)}"
# UV and PNPM may carry arguments ("corepack pnpm"); the first word is the command.
for tool in docker "${UV%% *}" "${PNPM%% *}" curl python3; do
    command -v "$tool" >/dev/null || die "$tool is not installed"
done
[ -x "$CHROMIUM" ] || die "no Chromium found; set CHROMIUM=/path/to/chromium"
[ -d "$repo/frontend/node_modules/playwright-core" ] || die "frontend/node_modules lacks playwright-core: run pnpm install in frontend/"

[ -n "$work" ] || work="$(mktemp -d "${TMPDIR:-/tmp}/radar-security.XXXXXX")"
mkdir -p "$work"
work="$(cd "$work" && pwd)"
case "$work/" in "$repo"/*) die "the work directory must be outside the repository" ;; esac
base="https://127.0.0.1:$port"
stack="$work/smoke/stack"
# ZAP runs as its own user inside the image and writes the reports here.
mkdir -p -m 777 "$work/zap"

compose() { (cd "$stack" && docker compose --project-name radar-smoke "$@"); }
cleanup() {
    if [ "$keep" = 1 ]; then
        echo
        echo "stack and reports left in $work (the scan session is in auth.json); clean up with:"
        echo "  (cd $stack && docker compose --project-name radar-smoke down -v) && rm -rf $work"
        return
    fi
    [ -f "$stack/docker-compose.yml" ] && compose down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

step "1/6 Throwaway stack"
bash "$repo/scripts/smoke-stack.sh" --keep --port "$port" --work "$work/smoke" | grep -E '^(ok|FAIL|error|built)' || die "the stack did not come up (scripts/smoke-stack.sh)"

step "2/6 Scan account"
# shellcheck disable=SC2086  # UV and PNPM may carry arguments
(cd "$repo/backend" && $UV run --no-sync python "$repo/scripts/security-check/account.py" "$stack" "$work/auth.json" "$base" 2>&1 | grep -v 'InsecureRequestWarning\|warnings.warn')
cookie="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['cookie'])" "$work/auth.json")"
csrf="$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['csrf'])" "$work/auth.json")"
# ZAP sends the session cookie and the CSRF token with every request (its replacer add-on).
zap_auth="-config replacer.full_list(0).description=cookie -config replacer.full_list(0).enabled=true \
-config replacer.full_list(0).matchtype=REQ_HEADER -config replacer.full_list(0).matchstr=Cookie \
-config replacer.full_list(0).regex=false -config replacer.full_list(0).replacement=${cookie// /} \
-config replacer.full_list(1).description=csrf -config replacer.full_list(1).enabled=true \
-config replacer.full_list(1).matchtype=REQ_HEADER -config replacer.full_list(1).matchstr=X-CSRF-Token \
-config replacer.full_list(1).regex=false -config replacer.full_list(1).replacement=$csrf"
cp "$repo/scripts/security-check/zap.conf" "$work/zap/zap.conf"
zap() { docker run --rm --network host -v "$work/zap:/zap/wrk:rw" "$ZAP_IMAGE" "$@"; }
totals() { grep -E '^FAIL-NEW: [0-9]' "$1" || echo "FAIL-NEW: ?"; }

step "3/6 ZAP baseline scan (passive)"
zap zap-baseline.py -t "$base/" -j -m 3 -I -c zap.conf -r baseline.html -J baseline.json -z "$zap_auth" \
    >"$work/zap/baseline.log" 2>&1 || true
grep -E '^(WARN-NEW|FAIL-NEW):' "$work/zap/baseline.log" | grep -v '^FAIL-NEW: [0-9]' || true
totals "$work/zap/baseline.log"

if [ "$api_scan" = 1 ]; then
    step "4/6 ZAP API scan (active, from backend/openapi.json)"
    # The spec with the stack as server and the scan site in the paths; sign-in and sign-out endpoints
    # stay out, so the session survives the scan.
    python3 - "$repo/backend/openapi.json" "$work/zap/openapi.json" "$base" <<'PY'
import json, sys
spec = json.load(open(sys.argv[1]))
spec["servers"] = [{"url": sys.argv[3]}]
skip = {"/api/auth/logout", "/api/auth/setup/start", "/api/auth/setup/complete", "/api/auth/local/login",
        "/api/auth/oidc/login", "/api/auth/oidc/callback", "/api/auth/password"}
paths = {}
for path, item in spec["paths"].items():
    if path in skip:
        continue
    for op in item.values():
        if isinstance(op, dict):
            op["parameters"] = [p for p in op.get("parameters", []) if not (p.get("in") == "path" and p.get("name") == "slug")]
    paths[path.replace("{slug}", "scan")] = item
spec["paths"] = paths
json.dump(spec, open(sys.argv[2], "w"))
PY
    # No feed downloads during the active scan: it would queue runs of every source.
    compose stop worker-egress >/dev/null 2>&1
    zap zap-api-scan.py -t /zap/wrk/openapi.json -f openapi -I -T 20 -c zap.conf -r api.html -J api.json -z "$zap_auth" \
        >"$work/zap/api.log" 2>&1 || true
    grep -E '^(WARN-NEW|FAIL-NEW):' "$work/zap/api.log" | grep -v '^FAIL-NEW: [0-9]' || true
    totals "$work/zap/api.log"
    compose start worker-egress >/dev/null 2>&1
fi

step "5/6 Browser: CSP violations and errors on every page of the UI"
# Chromium's profile goes to TMPDIR and holds a Unix socket, whose path may not exceed 108 characters.
# shellcheck disable=SC2086
(cd "$repo/frontend" && TMPDIR="${CHROMIUM_TMPDIR:-/tmp}" $PNPM exec node scripts/csp-check.mjs "$work/auth.json" "$base" "$CHROMIUM" \
    /lookup /lookup/CVE-2024-3400 /lookup/WID-SEC-W-2026-1437 /sites/scan /software /mapping /findings /radar) \
    >"$work/csp.txt" 2>&1 || true
grep -vE '^\{' "$work/csp.txt" | head -n 20
browser="$(tail -n 1 "$work/csp.txt")"
case "$browser" in \{*) echo "$browser" ;; *) browser='{"failed":1}'; echo "the browser check did not finish (csp.txt above)" ;; esac

step "6/6 TLS"
if command -v sslscan >/dev/null; then
    sslscan --no-colour "127.0.0.1:$port" 2>/dev/null | grep -E 'enabled|Accepted|Preferred' | sed 's/  */ /g'
else
    echo "sslscan is not installed; skipped"
fi

echo
echo "== Result (reports in $work/zap, kept with --keep)"
failed=0
for log in "$work/zap/baseline.log" "$work/zap/api.log"; do
    [ -f "$log" ] || continue
    fails="$(sed -n 's/^FAIL-NEW: \([0-9]*\).*/\1/p' "$log")"
    echo "$(basename "$log" .log): $(grep -E '^FAIL-NEW: [0-9]' "$log" || echo 'no totals (the scan did not finish: see the log)')"
    [ "${fails:-1}" = 0 ] || failed=1
done
violations="$(python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(d.get('csp',0)+d.get('pageerror',0)+d.get('failed',0))" "$browser" 2>/dev/null || echo 1)"
echo "browser: $browser"
[ "$violations" = 0 ] || failed=1
[ "$failed" = 0 ] || die "the check found something (above)"
echo "ok: no failures, no CSP violations, no page errors"
