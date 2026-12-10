#!/bin/sh
# deploy/scripts/keys.sh against a fake podman that keeps secrets in a
# directory and runs the real agentux-command-keys (KEYS_BIN, by default
# target/debug/agentux-command-keys).
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export FAKE_SECRETS="$work/secrets"
export KEYS_BIN="${KEYS_BIN:-$root/target/debug/agentux-command-keys}"
export PATH="$work/bin:$PATH"
export IMAGE=ghcr.io/agentux-os/agentux-command:test
[ -x "$KEYS_BIN" ] || { echo "build agentux-command-keys first" >&2; exit 1; }
mkdir -p "$work/bin" "$FAKE_SECRETS"

cat >"$work/bin/podman" <<'FAKE_PODMAN'
#!/bin/sh
set -eu
case "$1 $2" in
    "secret exists") [ -f "$FAKE_SECRETS/$3" ] ;;
    "secret create") [ ! -f "$FAKE_SECRETS/$3" ] || exit 1; cat >"$FAKE_SECRETS/$3" ;;
    "secret inspect") eval "last=\${$#}"; cat "$FAKE_SECRETS/$last" ;;
    run*)
        shift
        network=
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --network) network=$2; shift 2 ;;
                --entrypoint|--env) shift 2 ;;
                --rm|-i) shift ;;
                *) break ;;
            esac
        done
        [ "$network" = none ] || { echo "the keys must be made with no network" >&2; exit 1; }
        [ "$1" = "$IMAGE" ] || { echo "unexpected image $1" >&2; exit 1; }
        shift
        exec "$KEYS_BIN" "$@"
        ;;
    *) echo "fake podman: $*" >&2; exit 1 ;;
esac
FAKE_PODMAN
chmod +x "$work/bin/podman"

keys() { sh "$root/deploy/scripts/keys.sh" "$@"; }
fail() { echo "keys workflow: $*" >&2; exit 1; }
export AGENTUX_KEYS_PASSPHRASE='correct horse battery staple'

anchor=$(keys init "$work/copy.json" 2>/dev/null)
[ "${#anchor}" -eq 64 ] || fail "init printed no anchor: $anchor"
for secret in agentux-command-node-ca-key agentux-command-node-ca-certificate agentux-command-signing-key; do
    [ -s "$FAKE_SECRETS/$secret" ] || fail "missing secret $secret"
done
[ "$(stat -c %a "$work/copy.json")" = 600 ] || fail "the sealed copy must be private"
if grep -qF "$(cat "$FAKE_SECRETS/agentux-command-signing-key")" "$work/copy.json"; then
    fail "the sealed copy holds the key in clear"
fi
[ "$(keys anchor)" = "$anchor" ] || fail "anchor differs from init's"

# Made once.
if keys init "$work/again.json" 2>/dev/null; then fail "init ran twice"; fi
[ ! -e "$work/again.json" ] || fail "a refused init left a copy"

# Tokens: this host's anchor passes, another one fails, auxe1_ fails.
secret=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
other=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
keys check "auxe2_cmd-0123456789abcdef_${anchor}_$secret" >/dev/null
if keys check "auxe2_cmd-0123456789abcdef_${other}_$secret" 2>/dev/null; then
    fail "a token with another anchor passed"
fi
if keys check "auxe1_cmd-0123456789abcdef_$secret" 2>/dev/null; then
    fail "an auxe1_ token passed"
fi

# Export, lose the secrets, restore: the same anchor.
keys export "$work/export.json" 2>/dev/null
rm -f "${FAKE_SECRETS:?}"/*
if keys anchor 2>/dev/null; then fail "an anchor without secrets"; fi
if AGENTUX_KEYS_PASSPHRASE='wrong horse battery staple' keys restore "$work/export.json" 2>/dev/null; then
    fail "restored with a wrong passphrase"
fi
[ -z "$(ls "$FAKE_SECRETS")" ] || fail "a failed restore left secrets"
[ "$(keys restore "$work/export.json" 2>/dev/null)" = "$anchor" ] || fail "restore changed the anchor"
[ "$(keys anchor)" = "$anchor" ] || fail "the anchor after restore differs"

echo "keys workflow: ok"
