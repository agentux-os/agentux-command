#!/bin/sh
# deploy/nodes/quadlet through Podman's own generator: the `podman run` line
# names only files the setup creates, and has what the agent sandbox needs.
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
quadlet=
for candidate in /usr/libexec/podman/quadlet /usr/lib/podman/quadlet; do
    [ ! -x "$candidate" ] || quadlet=$candidate
done
[ -n "$quadlet" ] || { echo "nodes-quadlet: podman's quadlet is required" >&2; exit 2; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() {
    echo "nodes-quadlet: $*" >&2
    exit 1
}

mkdir "$work/units"
cp "$root/deploy/nodes/quadlet/agentux-nodes.network" \
    "$root/deploy/nodes/quadlet/agentux-node@.container" "$work/units/"
QUADLET_UNIT_DIRS="$work/units" "$quadlet" -dryrun -user >"$work/out" 2>"$work/err" \
    || fail "the generator refused the units: $(cat "$work/err")"
run=$(sed -n 's/^ExecStart=\(.*podman run .*\)/\1/p' "$work/out")
[ -n "$run" ] || fail "no podman run line: $(cat "$work/out" "$work/err")"

# A missing env file makes `podman run` exit with 125.
files=$(printf '%s\n' "$run" | grep -oE -- '--env-file[ =][^ ]+' | sed 's/^--env-file.//')
[ "$files" = /var/lib/agentux/nodes/node.env ] || fail "unexpected env files: $files"

for want in '--device[ =]/dev/net/tun' '--security-opt[ =]unmask=/proc/\*' \
    'no-new-privileges' '--cap-drop[ =]all' '--read-only' '--user[ =]10002:10002'; do
    printf '%s\n' "$run" | grep -qE -- "$want" || fail "missing $want in: $run"
done
if printf '%s\n' "$run" | grep -qE -- '--privileged|seccomp=unconfined|label=disable'; then
    fail "the container is not confined: $run"
fi
echo "nodes-quadlet: ok"
