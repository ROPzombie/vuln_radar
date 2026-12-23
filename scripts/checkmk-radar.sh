#!/bin/bash
# Checkmk local check for the host the radar runs on. The agent runs it as root:
#
#   sudo install -m 755 scripts/checkmk-radar.sh /usr/lib/check_mk_agent/local/300/radar
#
# The directory's name is the seconds between two runs: every five minutes. Then let
# Checkmk discover the host's services (DEPLOYMENT.md, "Monitoring with Checkmk").
# To see what it reports: sudo bash scripts/checkmk-radar.sh
#
#   Radar_containers  CRIT: a container is missing, not running or unhealthy.
#                     WARN: one restarted RADAR_RESTARTS_WARN times (3) or more since it
#                     was created. An update creates the containers anew: the count
#                     starts at 0 then. The restarts of each are metrics.
#   Radar_oom_kills   Processes the kernel killed for lack of memory in the last 24
#                     hours, on the whole host: WARN from one, CRIT from RADAR_OOM_CRIT (3).
#   Radar_feeds       WARN: a feed is failing or stale.           Asked from the worker:
#   Radar_matching    CRIT: a site's matching is overdue.         bgk-vuln-radar health
#
# On 2026-12-09 the worker had been killed 308 times in nine days, and a site had gone
# without a matching for hours, before the host's swapping made somebody look.
set -u

CONTAINERS="radar-db radar-api radar-worker radar-worker-egress radar-proxy"
RESTARTS_WARN="${RADAR_RESTARTS_WARN:-3}"
OOM_CRIT="${RADAR_OOM_CRIT:-3}"

# -- containers
state=0
text=""
metrics=""
for name in $CONTAINERS; do
    if ! line="$(docker inspect -f \
        '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}} {{.RestartCount}}' \
        "$name" 2>/dev/null)"; then
        state=2
        text="$text, $name is missing"
        continue
    fi
    read -r status health restarts <<<"$line"
    metrics="$metrics|restarts_$(echo "${name#radar-}" | tr - _)=$restarts"
    if [ "$status" != running ]; then
        state=2
        text="$text, $name is $status"
    elif [ "$health" = unhealthy ]; then
        state=2
        text="$text, $name is unhealthy"
    elif [ "$restarts" -ge "$RESTARTS_WARN" ]; then
        [ "$state" -ge 1 ] || state=1
        text="$text, $name restarted $restarts times since it was created"
    fi
done
[ -n "$text" ] || text=", all $(echo "$CONTAINERS" | wc -w) run"
[ -n "$metrics" ] || metrics="|-"
echo "$state Radar_containers ${metrics#|} ${text#, }"

# -- processes killed for lack of memory ("Memory cgroup out of memory: Killed process 4711
#    (bgk-vuln-radar) ..." for a container at its limit, "Out of memory: Killed process ..."
#    for the host)
if log="$(journalctl -k --since '24 hours ago' --no-pager -o cat 2>/dev/null)"; then
    killed="$(printf '%s\n' "$log" | sed -n 's/.*Killed process [0-9]* (\([^)]*\)).*/\1/p')"
    count="$(printf '%s' "$killed" | grep -c . || true)"
    if [ "$count" = 0 ]; then
        echo "0 Radar_oom_kills kills=0 none in the last 24 hours"
    else
        who="$(printf '%s\n' "$killed" | sort | uniq -c | sort -rn |
            awk '{printf "%s%s x %s", sep, $1, $2; sep = ", "}')"
        state=1
        [ "$count" -lt "$OOM_CRIT" ] || state=2
        echo "$state Radar_oom_kills kills=$count $count in the last 24 hours: $who (journalctl -k | grep 'Killed process')"
    fi
else
    echo "3 Radar_oom_kills - the kernel log could not be read (journalctl -k)"
fi

# -- what the radar says about itself: "<state> <check> <text>" per line
answer="$(timeout 60 docker exec radar-worker bgk-vuln-radar health 2>/dev/null)"
for check in feeds matching; do
    line="$(printf '%s\n' "$answer" | grep -E "^[0-2] $check " | head -n 1)"
    if [ -n "$line" ]; then
        echo "${line%% *} Radar_$check - ${line#* * }"
    else
        echo "3 Radar_$check - the worker did not answer (docker exec radar-worker bgk-vuln-radar health)"
    fi
done
