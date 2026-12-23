#!/bin/sh
# The scaler's docker driver against stand-ins for docker and Command: a node
# counts as started only once it is connected and can sandbox its agents, one
# that isn't leaves nothing behind, and its token stays off command lines.
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() {
    echo "nodes-scaler: $*" >&2
    sed 's/^/    /' "$work/out" "$work/docker.log" >&2
    exit 1
}

mkdir "$work/bin"
export PATH="$work/bin:$PATH" FAKE="$work"
cat >"$work/bin/docker" <<'MOCK'
#!/bin/sh
echo "$*" >>"$FAKE/docker.log"
case "$1 $*" in
    run*' --rm '*) cat >"$FAKE/token" ;;
    run*) [ "${FAKE_RUN_FAIL:-0}" = 0 ] || exit 125; : >"$FAKE/running" ;;
    inspect*) [ "${FAKE_STOPPED:-0}" = 0 ] && echo true || echo false ;;
    exec*bwrap*) [ "${FAKE_NO_SANDBOX:-0}" = 0 ] || exit 1 ;;
esac
MOCK
cat >"$work/bin/curl" <<'MOCK'
#!/bin/sh
cat >/dev/null
for last; do case "$last" in https://*) url=$last ;; esac; done
echo "$url" >>"$FAKE/curl.log"
case "$url" in
    */enrollment-tokens)
        [ "${FAKE_NO_TOKEN:-0}" = 0 ] || exit 22
        echo '{"tokens":[{"token":"auxe2_secret"}]}' ;;
    */capacity-queue)
        node=
        if [ -e "$FAKE/running" ] && [ "${FAKE_OFFLINE:-0}" = 0 ]; then
            node=$(sed -n 's/.*AGENTUX_NODE_ID=\([^ ]*\).*/{"nodeId":"\1"}/p' "$FAKE/docker.log" | tail -1)
        fi
        echo "{\"waitingCapacityRuns\":3,\"byRequirement\":[{\"nodeKind\":null,\"waitingRuns\":3}],\"nodes\":{},\"autonomousNodes\":[$node]}" ;;
esac
MOCK
chmod +x "$work/bin/"*
(umask 077 && echo service-token >"$work/service-token")
: >"$work/policy.yaml"
export SCALER_COMMAND_URL=https://command.example.org SCALER_ORG_ID=acme \
    SCALER_SERVICE_TOKEN_FILE="$work/service-token" SCALER_DRIVER=docker \
    SCALER_NODE_IMAGE=node SCALER_POLICY_FILE="$work/policy.yaml" \
    SCALER_STATE_DIR="$work/state" SCALER_START_TIMEOUT_SECONDS=1 SCALER_COOLDOWN_SECONDS=0

scale() {
    rm -f "$work/running" "$work/token"
    : >"$work/docker.log"
    : >"$work/curl.log"
    env "$@" bash "$root/deploy/nodes/scaler/agentux-scaler.sh" --once >"$work/out" 2>&1
}

scale || fail "the scaler failed"
[ "$(grep -c 'started docker container' "$work/out")" = 2 ] || fail "two nodes should have started"
[ "$(cat "$work/token")" = auxe2_secret ] || fail "the node has no token"
if grep -q auxe2_ "$work/docker.log" "$work/out"; then
    fail "the token is on a command line or in the log"
fi
if grep -q '^volume rm' "$work/docker.log"; then fail "a started node was removed"; fi
[ "$(grep -c '^update --restart unless-stopped ' "$work/docker.log")" = 2 ] || fail "a node would not come back after a reboot"
grep -q 'exec .* rm -f /var/lib/agentux-node/enrollment-token' "$work/docker.log" || fail "the spent token stays"
run=$(grep '^run -d' "$work/docker.log" | tail -1)
for want in '--device /dev/net/tun' 'systempaths=unconfined' 'seccomp=[^ ]*seccomp.json' \
    'no-new-privileges' '--cap-drop ALL' '--read-only' '--user 10002:10002' \
    '-v agentux-node-[^ ]*:/var/lib/agentux-node ' 'AGENTUX_NODE_MAX_ACTIVE_RUNS=2'; do
    printf '%s\n' "$run" | grep -qE -- "$want" || fail "missing $want in: $run"
done

for broken in FAKE_OFFLINE "FAKE_OFFLINE=1 FAKE_STOPPED" FAKE_NO_SANDBOX FAKE_RUN_FAIL FAKE_NO_TOKEN; do
    # shellcheck disable=SC2086
    if scale $broken=1; then fail "$broken: the scaler reported success"; fi
    if grep -q 'started docker container' "$work/out"; then fail "$broken: logged as started"; fi
    [ "$(grep -c '^volume rm agentux-node-' "$work/docker.log")" = 1 ] || fail "$broken: volume left, or a second try"
    grep -q '^rm -f agentux-node-' "$work/docker.log" || fail "$broken: container left"
    grep -q '/revoke$' "$work/curl.log" || fail "$broken: the node may stay enrolled"
done

# The profile is Docker's own and one more rule.
jq -e '.defaultAction == "SCMP_ACT_ERRNO" and (.syscalls[-1].names
    == ["clone", "mount", "pivot_root", "setns", "umount2", "unshare"])' \
    "$root/deploy/nodes/seccomp.json" >/dev/null || fail "unexpected seccomp profile"
echo "nodes-scaler: ok"
