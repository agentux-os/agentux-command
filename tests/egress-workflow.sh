#!/bin/sh
# deploy/scripts/egress.sh against stand-ins for podman, getent and nft:
# which hosts become allowed addresses, what the rules say, and that a
# failure leaves the rules in place.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export PATH="$work/bin:$PATH"
export COMMAND_ENV="$work/command.env"
export EGRESS_FILE="$work/egress.conf"
export FAKE_NFT_LOG="$work/nft.log"
export FAKE_PEERS="$work/peers"
mkdir -p "$work/bin"

cat >"$work/bin/podman" <<'MOCK'
#!/bin/sh
[ "${FAKE_PSQL_FAIL:-0}" = 0 ] || exit 1
case "$*" in *organization_definitions*"'peers'"*) ;; *) echo "unexpected: $*" >&2; exit 1 ;; esac
cat "$FAKE_PEERS"
MOCK
cat >"$work/bin/getent" <<'MOCK'
#!/bin/sh
[ "$1" = ahostsv4 ] || exit 2
case "$2" in
    id.example.org) printf '203.0.114.10    STREAM id.example.org\n203.0.114.10    DGRAM\n' ;;
    events.example.org) printf '198.51.101.7    STREAM events.example.org\n' ;;
    agents.example.org) printf '192.0.3.20      STREAM agents.example.org\n192.0.3.21      STREAM\n' ;;
    hooks.slack.com) printf '54.0.0.1        STREAM hooks.slack.com\n' ;;
    *) exit 2 ;;
esac
MOCK
cat >"$work/bin/nft" <<'MOCK'
#!/bin/sh
[ "${FAKE_NFT_FAIL:-0}" = 0 ] || exit 1
{ echo "nft $*"; if [ "${1:-}" = -f ]; then cat; fi; } >>"$FAKE_NFT_LOG"
MOCK
chmod +x "$work/bin/"*

fail() {
    echo "egress-workflow: $*" >&2
    exit 1
}

cat >"$COMMAND_ENV" <<'ENV'
AGENTUX_COMMAND_PUBLIC_URL=https://command.example.org
AGENTUX_COMMAND_OIDC_ISSUER=https://id.example.org/realms/acme
AGENTUX_COMMAND_EVENTS_URL="https://user@events.example.org:8443/agentux"
ENV
cat >"$EGRESS_FILE" <<'CONF'
# Notification channels.
hooks.slack.com
10.20.0.0/16   # the mail relay
CONF
printf 'https://agents.example.org/a2a\nhttps://agents.example.org:8443/other\n' >"$FAKE_PEERS"

# Every needed host, resolved; peers from the published definitions.
rules=$(sh "$root/deploy/scripts/egress.sh" print)
for expected in 203.0.114.10 198.51.101.7 192.0.3.20 192.0.3.21 54.0.0.1 10.20.0.0/16; do
    printf '%s\n' "$rules" | grep -q "elements = {.*$expected" || fail "missing $expected in: $rules"
done
if printf '%s\n' "$rules" | grep -q 'command.example.org'; then fail "the public URL is not a destination"; fi
printf '%s\n' "$rules" | grep -q 'ip saddr 10.89.42.10 ip daddr @allowed accept' || fail "no allow rule"
printf '%s\n' "$rules" | tail -n 3 | grep -q 'ip saddr 10.89.42.10 drop' || fail "drop is not last"
printf '%s\n' "$rules" | grep -q 'ct state established,related accept' || fail "replies would be dropped"
if [ -s "$FAKE_NFT_LOG" ]; then fail "print applied rules"; fi

# Applying replaces the table in one transaction.
sh "$root/deploy/scripts/egress.sh" apply >/dev/null
grep -q '^nft -f -' "$FAKE_NFT_LOG" || fail "nft was not called"
sed -n 3p "$FAKE_NFT_LOG" | grep -q 'delete table inet agentux_command_egress' || fail "no atomic replace"

# A host that does not resolve leaves the rules alone.
: >"$FAKE_NFT_LOG"
printf 'https://gone.example.org/a2a\n' >"$FAKE_PEERS"
if sh "$root/deploy/scripts/egress.sh" apply 2>"$work/err"; then fail "an unresolved peer was accepted"; fi
grep -q 'gone.example.org' "$work/err" || fail "the unresolved host is not named"
if [ -s "$FAKE_NFT_LOG" ]; then fail "rules changed despite an unresolved host"; fi

# So does a database that does not answer.
printf 'https://agents.example.org/a2a\n' >"$FAKE_PEERS"
if FAKE_PSQL_FAIL=1 sh "$root/deploy/scripts/egress.sh" apply 2>/dev/null; then fail "a failed peer query was ignored"; fi
if [ -s "$FAKE_NFT_LOG" ]; then fail "rules changed without the peer list"; fi

# Nothing allowed: no empty element list, everything leaving is dropped.
: >"$COMMAND_ENV"
: >"$EGRESS_FILE"
: >"$FAKE_PEERS"
rules=$(sh "$root/deploy/scripts/egress.sh" print)
if printf '%s\n' "$rules" | grep -q 'elements'; then fail "an empty set has no elements line"; fi

# Off removes the table.
sh "$root/deploy/scripts/egress.sh" off >/dev/null
grep -q '^nft delete table inet agentux_command_egress' "$FAKE_NFT_LOG" || fail "off did not remove the table"

echo "egress workflow: ok"
