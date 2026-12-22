#!/bin/sh
# Restricts where the AgentUX Command container may connect (agentux ADR
# 0029): its traffic leaving the host goes only to the addresses of the
# hosts it needs, or is dropped. A backstop to Command's own checks on
# external A2A peers, so a resolver, proxy or routing change cannot widen
# what Command reaches.
#
#   egress.sh apply   resolve the allowed hosts and replace the rules (default)
#   egress.sh print   print the rules without applying them
#   egress.sh off     remove the rules
#
# The allowed hosts are:
# - the hosts of AGENTUX_COMMAND_OIDC_ISSUER and AGENTUX_COMMAND_EVENTS_URL in
#   the Command env file;
# - the hosts of the external A2A peers in each organization's newest
#   published definition;
# - every line of the egress file: a host name, or an IPv4 address or range
#   (notification channels, OIDC endpoints on other hosts, SMTP).
#
# Resolution happens here, at each run (the timer runs it every 5 minutes).
# If a host does not resolve, nothing is changed: the rules in place stay.
set -eu

COMMAND_ENV=${COMMAND_ENV:-/var/lib/agentux/command/command.env}
EGRESS_FILE=${EGRESS_FILE:-/var/lib/agentux/command/egress.conf}
COMMAND_IP=${COMMAND_IP:-10.89.42.10}
COMMAND_SUBNET=${COMMAND_SUBNET:-10.89.42.0/24}
COMMAND_NODES_IP=${COMMAND_NODES_IP:-}
NODES_SUBNET=${NODES_SUBNET:-10.89.43.0/24}
POSTGRES_CONTAINER=${POSTGRES_CONTAINER:-agentux-command-postgres}
TABLE=agentux_command_egress

mode=${1:-apply}

die() {
    echo "agentux-command-egress: $*" >&2
    exit 1
}

# The host of a URL: no scheme, credentials, port, path or brackets.
url_host() {
    printf '%s\n' "$1" | sed -n 's|^[A-Za-z][A-Za-z0-9+.-]*://\([^/?#]*\).*|\1|p' |
        sed 's|.*@||; s|^\[\(.*\)\].*|\1|; s|:[0-9]*$||'
}

env_value() {
    [ -r "$COMMAND_ENV" ] || return 0
    sed -n "s/^$1=//p" "$COMMAND_ENV" | tail -n 1 | sed "s/^[\"']//; s/[\"']\$//"
}

# One host name, address or range per line.
wanted() {
    for name in AGENTUX_COMMAND_OIDC_ISSUER AGENTUX_COMMAND_EVENTS_URL; do
        value=$(env_value "$name")
        [ -z "$value" ] || url_host "$value"
    done
    if [ -r "$EGRESS_FILE" ]; then
        sed 's/#.*//; s/[[:space:]]//g' "$EGRESS_FILE"
    fi
    printf '%s\n' "$peers" | while IFS= read -r url; do
        [ -z "$url" ] || url_host "$url"
    done
}

is_ipv4() {
    printf '%s\n' "$1" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$'
}

safe_host() {
    printf '%s\n' "$1" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$'
}

# The IPv4 addresses and ranges Command may reach, one per line; a host
# that does not resolve comes out as "unresolved:<host>".
addresses() {
    wanted | sort -u | while IFS= read -r entry; do
        [ -n "$entry" ] || continue
        if is_ipv4 "$entry"; then
            printf '%s\n' "$entry"
        elif printf '%s\n' "$entry" | grep -q ':'; then
            echo "agentux-command-egress: $entry: Command's network has no IPv6; skipped" >&2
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

# Replaces the table in one transaction: the old rules hold until the new
# ones are in.
ruleset() {
    echo "table inet $TABLE {}"
    echo "delete table inet $TABLE"
    echo "table inet $TABLE {"
    echo "    set allowed {"
    echo "        type ipv4_addr"
    echo "        flags interval"
    echo "        auto-merge"
    [ -z "$1" ] || echo "        elements = { $1 }"
    echo "    }"
    echo "    chain forward {"
    echo "        type filter hook forward priority filter - 10; policy accept;"
    echo "        ip saddr $COMMAND_IP ct state established,related accept"
    echo "        ip saddr $COMMAND_IP ip daddr $COMMAND_SUBNET accept"
    if [ -n "$COMMAND_NODES_IP" ]; then
        echo "        ip saddr $COMMAND_NODES_IP ct state established,related accept"
        echo "        ip saddr $COMMAND_IP ip daddr $NODES_SUBNET ct state established,related accept"
        echo "        ip saddr $COMMAND_NODES_IP limit rate 6/minute log prefix \"agentux-command nodes egress drop: \""
        echo "        ip saddr $COMMAND_NODES_IP drop"
        echo "        ip saddr $COMMAND_IP ip daddr $NODES_SUBNET limit rate 6/minute log prefix \"agentux-command nodes egress drop: \""
        echo "        ip saddr $COMMAND_IP ip daddr $NODES_SUBNET drop"
    fi
    echo "        ip saddr $COMMAND_IP ip daddr @allowed accept"
    echo "        ip saddr $COMMAND_IP limit rate 6/minute log prefix \"agentux-command egress drop: \""
    echo "        ip saddr $COMMAND_IP drop"
    echo "    }"
    echo "}"
}

case "$mode" in
    off)
        nft delete table inet "$TABLE" 2>/dev/null || true
        echo "agentux-command-egress: rules removed; Command may connect anywhere"
        exit 0
        ;;
    apply | print) ;;
    *) die "usage: egress.sh [apply|print|off]" ;;
esac

# Read here, not in a pipeline, so that a failure stops the run.
peers=$(podman exec "$POSTGRES_CONTAINER" psql -U agentux -d agentux -tA -c \
    "SELECT DISTINCT p->>'url' FROM (SELECT DISTINCT ON (organization_id) document FROM organization_definitions WHERE status = 'published' ORDER BY organization_id, definition_version DESC) d, jsonb_array_elements(COALESCE(d.document->'a2a'->'peers', '[]'::jsonb)) p") ||
    die "cannot read the published definitions from $POSTGRES_CONTAINER; rules left as they were"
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
echo "agentux-command-egress: Command may reach $count addresses"
