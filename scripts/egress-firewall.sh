#!/bin/bash
# Firewall rules for the radar's Docker networks, in Docker's DOCKER-USER chain
# (evaluated before Docker's own rules; works with iptables-nft and ufw on
# Ubuntu). ufw itself cannot do this: Docker's rules for published ports and
# container traffic bypass it.
#
#   inbound to the radar's port:          only from INGRESS_ALLOW, if set
#   egress network (worker-egress, api):  DNS, HTTPS to the internet, and the
#                                         internal hosts in EGRESS_ALLOW only
#   public network (proxy):               no new outbound connections at all
#
# Without a corporate proxy (the default) the egress network may open HTTPS
# (tcp/443) to public addresses; every private, loopback, link-local and
# multicast range stays closed, so a compromised feed worker cannot reach the
# internal network. Which feed hosts are fetched is decided by the app's own
# allowlist on top. With EGRESS_PROXY set, the proxy is the only way out.
#
# Settings come from .env:
#   TLS_BIND_ADDRESS, TLS_PUBLIC_PORT   the radar's published address and port
#   INGRESS_ALLOW  space-separated addresses or networks that may connect to it,
#                  e.g. the NetScaler's SNIP "10.254.1.30"; empty: everyone. The
#                  host itself always can (its traffic does not pass these rules)
#   RADAR_NET_EGRESS, RADAR_NET_PUBLIC  the Docker subnets
#   EGRESS_DNS     space-separated DNS servers (default: the host's nameservers)
#   EGRESS_ALLOW   space-separated internal ip:port the egress network may reach,
#                  e.g. the SMTP relay or an on-prem IdP: "10.150.1.25:25"
#   EGRESS_PROXY   ip:port of a corporate proxy; replaces direct HTTPS
#
#   scripts/egress-firewall.sh apply      add the rules (idempotent)
#   scripts/egress-firewall.sh remove     take them out again
#   scripts/egress-firewall.sh show       print the rules that would be added
#
# remove takes out the rules of the current .env: to change a value, stop the
# service, edit .env, start it again. Run by systemd/radar-egress-firewall.service
# after Docker has started.
set -euo pipefail

cd "$(dirname "$0")/.."
# Value of $1 in .env as docker compose reads it: the last assignment counts;
# quotes, a trailing "# comment", trailing spaces and CRLF line ends are removed.
env_value() {
    local line value
    line="$(grep -E "^[[:space:]]*$1=" .env 2>/dev/null | tail -n 1 | tr -d '\r')" || true
    value="${line#*=}"
    case "$value" in
    \"*) value="${value#\"}"; value="${value%%\"*}" ;;
    \'*) value="${value#\'}"; value="${value%%\'*}" ;;
    *) value="$(printf '%s' "${value%%[[:space:]]#*}" | sed 's/[[:space:]]*$//')" ;;
    esac
    printf '%s\n' "$value"
}
BIND="$(env_value TLS_BIND_ADDRESS)"
TLS_PORT="$(env_value TLS_PUBLIC_PORT)"; TLS_PORT="${TLS_PORT:-443}"
INGRESS="$(env_value INGRESS_ALLOW)"
EGRESS_NET="$(env_value RADAR_NET_EGRESS)"; EGRESS_NET="${EGRESS_NET:-172.30.241.0/28}"
PUBLIC_NET="$(env_value RADAR_NET_PUBLIC)"; PUBLIC_NET="${PUBLIC_NET:-172.30.242.0/28}"
PROXY="$(env_value EGRESS_PROXY)"
ALLOW="$(env_value EGRESS_ALLOW)"
DNS="$(env_value EGRESS_DNS)"
if [ -z "$DNS" ]; then
    # systemd-resolved's stub (127.0.0.53) is not what containers use: take its upstreams.
    resolv=/etc/resolv.conf
    [ -f /run/systemd/resolve/resolv.conf ] && resolv=/run/systemd/resolve/resolv.conf
    DNS="$(awk '$1 == "nameserver" && $2 !~ /^127\./ && $2 !~ /:/ {print $2}' "$resolv" | xargs)"
fi
if [ -n "$INGRESS" ] && [ -z "$BIND" ]; then
    echo "error: INGRESS_ALLOW needs TLS_BIND_ADDRESS in .env" >&2
    exit 1
fi
# Check every value before iptables sees one, so a typo never leaves half the rules in place.
IPV4='[0-9]{1,3}(\.[0-9]{1,3}){3}'
for value in $BIND $INGRESS $DNS; do
    [[ "$value" =~ ^$IPV4(/[0-9]{1,2})?$ ]] || { echo "error: '$value' in .env is not an IPv4 address or network" >&2; exit 1; }
done
for value in $ALLOW $PROXY; do
    [[ "$value" =~ ^$IPV4:[0-9]{1,5}$ ]] || { echo "error: '$value' in .env is not ip:port" >&2; exit 1; }
done
# Never reachable directly from the egress network (RFC 1918, CGNAT, loopback,
# link-local, multicast and reserved).
PRIVATE="10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 0.0.0.0/8 224.0.0.0/3"

rules() {
    # Printed in the order they must end up in the chain (first match wins).
    if [ -n "$INGRESS" ]; then
        # Matched on the address users connect to, before Docker rewrites it to the
        # container. Allowed sources go on to Docker's own rules, others are dropped.
        local target="-p tcp -m conntrack --ctorigdst $BIND --ctorigdstport $TLS_PORT"
        for source in $INGRESS; do
            echo "-s $source $target -j RETURN"
        done
        echo "$target --ctstate NEW -j DROP"
    fi
    for target in $ALLOW; do
        echo "-s $EGRESS_NET -d ${target%:*} -p tcp --dport ${target##*:} -j ACCEPT"
    done
    for server in $DNS; do
        echo "-s $EGRESS_NET -d $server -p udp --dport 53 -j ACCEPT"
        echo "-s $EGRESS_NET -d $server -p tcp --dport 53 -j ACCEPT"
    done
    if [ -n "$PROXY" ]; then
        echo "-s $EGRESS_NET -d ${PROXY%:*} -p tcp --dport ${PROXY##*:} -j ACCEPT"
    else
        for range in $PRIVATE; do
            echo "-s $EGRESS_NET -d $range -m conntrack --ctstate NEW -j DROP"
        done
        echo "-s $EGRESS_NET -p tcp --dport 443 -m conntrack --ctstate NEW -j ACCEPT"
    fi
    echo "-s $EGRESS_NET -m conntrack --ctstate NEW -j DROP"
    echo "-s $PUBLIC_NET -m conntrack --ctstate NEW -j DROP"
}

case "${1:-}" in
show)
    rules | sed 's/^/iptables -I DOCKER-USER <n> /'
    ;;
apply)
    [ -n "$DNS" ] || echo "warning: no DNS servers found; set EGRESS_DNS in .env" >&2
    [ -n "$INGRESS" ] || echo "warning: INGRESS_ALLOW is not set; port $TLS_PORT is open to every network" >&2
    position=1
    while read -r rule; do
        # shellcheck disable=SC2086
        if ! iptables -C DOCKER-USER $rule 2>/dev/null; then
            # shellcheck disable=SC2086
            iptables -I DOCKER-USER "$position" $rule
        fi
        position=$((position + 1))
    done < <(rules)
    if [ -n "$PROXY" ]; then mode="via proxy $PROXY"; else mode="direct HTTPS"; fi
    echo "rules in place: port $TLS_PORT from ${INGRESS:-everywhere}; $EGRESS_NET out ($mode); $PUBLIC_NET closed"
    ;;
remove)
    while read -r rule; do
        # shellcheck disable=SC2086
        while iptables -C DOCKER-USER $rule 2>/dev/null; do iptables -D DOCKER-USER $rule; done
    done < <(rules)
    echo "rules removed"
    ;;
*)
    echo "usage: $0 apply|remove|show" >&2
    exit 2
    ;;
esac
