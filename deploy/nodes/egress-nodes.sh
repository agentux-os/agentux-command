#!/bin/sh
# Host-enforced nftables egress allowlist for autonomous agentux-node
# containers (ADR 0024 / ADR 0032 Phase 3).
#
#   egress-nodes.sh apply   resolve allowed hosts and atomically replace rules (default)
#   egress-nodes.sh print   print the nftables rules without applying them
#   egress-nodes.sh off     remove the agentux_nodes_egress table
#
# Allows outbound traffic from NODES_SUBNET only to:
# - replies of established/related connections;
# - Command's HTTPS port on COMMAND_NODES_IP (when set);
# - optional DNS forwarder NODES_DNS_IP (UDP/TCP 53);
# - TCP 443 (and TCP 22 when NODES_ALLOW_SSH=1) to hosts/IPv4 ranges listed in
#   NODES_EGRESS_FILE.
#
# Explicitly logs and drops:
# - Command's private DB/NATS subnet (COMMAND_SUBNET);
# - inter-node traffic inside NODES_SUBNET;
# - link-local / cloud metadata (169.254.0.0/16, 100.100.100.200/32), CGNAT
#   (100.64.0.0/10), and RFC1918 ranges (10.0.0.0/8, 172.16.0.0/12,
#   192.168.0.0/16);
# - IPv6 link-local, ULA, and EC2 metadata destinations when NODES_IPV6_SUBNET
#   is configured.
#
# Fail safe: if any host in NODES_EGRESS_FILE fails to resolve, nothing is
# changed and the existing rules remain in place.
set -eu

NODES_EGRESS_FILE=${NODES_EGRESS_FILE:-/var/lib/agentux/nodes/nodes-egress.conf}
NODES_SUBNET=${NODES_SUBNET:-10.89.43.0/24}
COMMAND_SUBNET=${COMMAND_SUBNET:-10.89.42.0/24}
COMMAND_NODES_IP=${COMMAND_NODES_IP:-}
COMMAND_HTTPS_PORT=${COMMAND_HTTPS_PORT:-8080}
NODES_DNS_IP=${NODES_DNS_IP:-}
NODES_ALLOW_SSH=${NODES_ALLOW_SSH:-0}
NODES_IPV6_SUBNET=${NODES_IPV6_SUBNET:-}
TABLE=agentux_nodes_egress

mode=${1:-apply}

die() {
    echo "agentux-nodes-egress: $*" >&2
    exit 1
}

is_ipv4() {
    printf '%s\n' "$1" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$'
}

is_port() {
    printf '%s\n' "$1" | grep -Eq '^[0-9]{1,5}$' && [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

safe_host() {
    printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$'
}

wanted() {
    if [ -r "$NODES_EGRESS_FILE" ]; then
        sed 's/#.*//; s/[[:space:]]//g' "$NODES_EGRESS_FILE"
    fi
}

addresses() {
    wanted | sort -u | while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        if is_ipv4 "$entry"; then
            printf '%s\n' "$entry"
        elif printf '%s\n' "$entry" | grep -q ':'; then
            echo "agentux-nodes-egress: $entry: IPv6 entry skipped (configure IPv4 hosts or ranges)" >&2
        elif safe_host "$entry"; then
            found=$(getent ahostsv4 "$entry" | awk '{print $1}' | sort -u) || true
            if [ -n "$found" ]; then
                printf '%s\n' "$found"
            else
                echo "unresolved:$entry"
            fi
        else
            echo "unresolved:$entry"
        fi
    done | sort -u
}

ruleset() {
    echo "table inet $TABLE {}"
    echo "delete table inet $TABLE"
    echo "table inet $TABLE {"
    echo "    set allowed_v4 {"
    echo "        type ipv4_addr"
    echo "        flags interval"
    echo "        auto-merge"
    [ -z "$1" ] || echo "        elements = { $1 }"
    echo "    }"
    echo "    chain forward {"
    echo "        type filter hook forward priority filter - 10; policy accept;"
    echo "        ip saddr $NODES_SUBNET ct state established,related accept"
    if [ -n "$COMMAND_NODES_IP" ]; then
        echo "        ip saddr $NODES_SUBNET ip daddr $COMMAND_NODES_IP tcp dport $COMMAND_HTTPS_PORT accept"
    fi
    if [ -n "$NODES_DNS_IP" ]; then
        echo "        ip saddr $NODES_SUBNET ip daddr $NODES_DNS_IP udp dport 53 accept"
        echo "        ip saddr $NODES_SUBNET ip daddr $NODES_DNS_IP tcp dport 53 accept"
    fi
    echo "        ip saddr $NODES_SUBNET ip daddr $COMMAND_SUBNET limit rate 6/minute log prefix \"agentux-nodes egress drop cmdnet: \""
    echo "        ip saddr $NODES_SUBNET ip daddr $COMMAND_SUBNET drop"
    echo "        ip saddr $NODES_SUBNET ip daddr $NODES_SUBNET limit rate 6/minute log prefix \"agentux-nodes egress drop internode: \""
    echo "        ip saddr $NODES_SUBNET ip daddr $NODES_SUBNET drop"
    echo "        ip saddr $NODES_SUBNET ip daddr { 169.254.0.0/16, 100.100.100.200/32, 100.64.0.0/10, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } limit rate 6/minute log prefix \"agentux-nodes egress drop private: \""
    echo "        ip saddr $NODES_SUBNET ip daddr { 169.254.0.0/16, 100.100.100.200/32, 100.64.0.0/10, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } drop"
    echo "        ip saddr $NODES_SUBNET ip daddr @allowed_v4 tcp dport 443 accept"
    if [ "$NODES_ALLOW_SSH" = "1" ]; then
        echo "        ip saddr $NODES_SUBNET ip daddr @allowed_v4 tcp dport 22 accept"
    fi
    echo "        ip saddr $NODES_SUBNET limit rate 6/minute log prefix \"agentux-nodes egress drop: \""
    echo "        ip saddr $NODES_SUBNET drop"
    if [ -n "$NODES_IPV6_SUBNET" ]; then
        echo "        ip6 saddr $NODES_IPV6_SUBNET ip6 daddr { fe80::/10, fc00::/7, fd00:ec2::254 } limit rate 6/minute log prefix \"agentux-nodes egress drop v6: \""
        echo "        ip6 saddr $NODES_IPV6_SUBNET ip6 daddr { fe80::/10, fc00::/7, fd00:ec2::254 } drop"
    fi
    echo "    }"
    echo "}"
}

case "$mode" in
    off)
        nft delete table inet "$TABLE" 2>/dev/null || true
        echo "agentux-nodes-egress: rules removed; autonomous nodes are unrestricted"
        exit 0
        ;;
    apply | print) ;;
    *) die "usage: egress-nodes.sh [apply|print|off]" ;;
esac

if ! is_port "$COMMAND_HTTPS_PORT"; then
    die "invalid COMMAND_HTTPS_PORT: $COMMAND_HTTPS_PORT"
fi
if [ -n "$COMMAND_NODES_IP" ] && ! is_ipv4 "$COMMAND_NODES_IP"; then
    die "invalid COMMAND_NODES_IP: $COMMAND_NODES_IP"
fi
if [ -n "$NODES_DNS_IP" ] && ! is_ipv4 "$NODES_DNS_IP"; then
    die "invalid NODES_DNS_IP: $NODES_DNS_IP"
fi

list=$(addresses)
missing=$(printf '%s\n' "$list" | sed -n 's/^unresolved://p')
if [ -n "$missing" ]; then
    die "not resolved, rules left as they were: $(printf '%s' "$missing" | tr '\n' ' ')"
fi
elements=$(printf '%s\n' "$list" | sed '/^$/d' | paste -sd, - | sed 's/,/, /g')
rules=$(ruleset "$elements")
if [ "$mode" = print ]; then
    printf '%s\n' "$rules"
    exit 0
fi
printf '%s\n' "$rules" | nft -f - || die "nft refused the rules; the ones in place stay"
count=$(printf '%s\n' "$list" | sed '/^$/d' | wc -l | tr -d ' ')
echo "agentux-nodes-egress: autonomous nodes may reach $count allowed IPv4 entries"
