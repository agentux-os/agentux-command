#!/bin/sh
# Command's own keys (agentux ADR 0031, agentux-protocol ADR 0022): the node
# CA and the command-signing key, kept as Podman secrets on this host.
#
#   deploy/scripts/keys.sh init COPY       create the keys, write a sealed copy to COPY,
#                                          print the trust anchor
#   deploy/scripts/keys.sh anchor          print the trust anchor of the keys on this host
#   deploy/scripts/keys.sh check TOKEN     whether an enrollment token carries that anchor
#   deploy/scripts/keys.sh export COPY     write a sealed copy of the keys to COPY
#   deploy/scripts/keys.sh restore COPY    create the secrets from a sealed copy
#   deploy/scripts/keys.sh rotate begin COPY
#                                          add a next signing key, given to nodes beside
#                                          the current one; write a sealed copy to COPY
#   deploy/scripts/keys.sh rotate finish COPY
#                                          sign with the next key and retire the old one;
#                                          write a sealed copy to COPY
#
# After `rotate begin` and after `rotate finish`, restart Command so it
# reads the new key. Finish only once every node has answered node.keys with
# the new anchor (audit log, node.keys.delivery): a node that missed the
# overlap can not verify the new key and has to be enrolled again.
#
# The cryptography runs in Command's image with no network
# (agentux-command-keys); keys pass through pipes, never files. The sealed
# copy is protected by a passphrase, asked for or taken from
# AGENTUX_KEYS_PASSPHRASE: keep the copy with the host's other secrets, not
# with the database backups. Losing the keys means re-enrolling every node.
#
# The trust anchor is the source of truth for enrollment tokens: compare the
# one inside a token with this host's (`check`), never with one the Office
# displays.
#
# ENGINE (podman) runs the image; IMAGE defaults to the one the bundle's
# Quadlet pins.
set -eu

engine=${ENGINE:-podman}
here=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
image=${IMAGE:-$(sed -n 's/^Image=//p' "$here/../quadlet/agentux-command.container" | head -1)}
names="CA_KEY:agentux-command-node-ca-key CA_CERTIFICATE:agentux-command-node-ca-certificate SIGNING_KEY:agentux-command-signing-key"

die() {
    echo "keys.sh: $*" >&2
    exit 1
}

keys() {
    "$engine" run --rm -i --network none --env AGENTUX_KEYS_PASSPHRASE \
        --entrypoint /usr/local/bin/agentux-command-keys "$image" "$@"
}

# The keys on this host, as NAME=base64 lines.
host_keys() {
    for pair in $names; do
        secret=${pair#*:}
        "$engine" secret exists "$secret" || die "the secret $secret does not exist; run: keys.sh init COPY"
        printf '%s=%s\n' "${pair%%:*}" "$("$engine" secret inspect --showsecret --format '{{.SecretData}}' "$secret")"
    done
}

refuse_existing() {
    for pair in $names; do
        if "$engine" secret exists "${pair#*:}"; then
            die "the secret ${pair#*:} already exists; these keys are made once"
        fi
    done
}

# Writes a sealed copy of the NAME=base64 lines in $2 to $1, then replaces
# the signing key secret with theirs.
replace_signing_key() {
    new_copy "$1"
    if ! printf '%s\n' "$2" | keys seal >"$1"; then
        rm -f "$1"
        die "cannot seal the keys"
    fi
    printf '%s\n' "$2" | sed -n 's/^SIGNING_KEY=//p' | tr -d '\n' |
        "$engine" secret create --replace agentux-command-signing-key - >/dev/null
}

# NAME=base64 lines on stdin become the Podman secrets.
create_secrets() {
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        # Not IFS='=': read would drop the base64 padding.
        name=${line%%=*}
        value=${line#*=}
        secret=
        for pair in $names; do
            [ "${pair%%:*}" = "$name" ] && secret=${pair#*:}
        done
        [ -n "$secret" ] || die "unexpected key $name"
        printf '%s' "$value" | "$engine" secret create "$secret" - >/dev/null
    done
}

ask_passphrase() {
    if [ -n "${AGENTUX_KEYS_PASSPHRASE:-}" ]; then
        export AGENTUX_KEYS_PASSPHRASE
        return
    fi
    [ -t 0 ] || die "set AGENTUX_KEYS_PASSPHRASE, or run this in a terminal"
    printf 'Passphrase for the sealed copy (at least 12 characters): ' >&2
    stty -echo
    read -r first
    printf '\nAgain: ' >&2
    read -r second
    stty echo
    printf '\n' >&2
    [ "$first" = "$second" ] || die "the passphrases differ"
    AGENTUX_KEYS_PASSPHRASE=$first
    export AGENTUX_KEYS_PASSPHRASE
}

new_copy() {
    [ ! -e "$1" ] || die "$1 exists; choose a new file"
    umask 077
    : >"$1"
}

command=${1:-}
case "$command" in
    init)
        copy=${2:?usage: keys.sh init COPY}
        refuse_existing
        ask_passphrase
        new_copy "$copy"
        if ! lines=$(keys generate); then
            rm -f "$copy"
            die "cannot create the keys"
        fi
        # The sealed copy first: no secret exists that the operator has not
        # got a copy of.
        if ! printf '%s\n' "$lines" | keys seal >"$copy"; then
            rm -f "$copy"
            die "cannot seal the keys"
        fi
        printf '%s\n' "$lines" | create_secrets
        echo "Created the node CA and the command-signing key; sealed copy: $copy" >&2
        echo "Trust anchor (compare tokens with it, never with the Office):" >&2
        printf '%s\n' "$lines" | keys anchor
        ;;
    anchor)
        host_keys | keys anchor
        ;;
    check)
        token=${2:?usage: keys.sh check TOKEN}
        host_keys | keys check-token "$token"
        ;;
    export)
        copy=${2:?usage: keys.sh export COPY}
        ask_passphrase
        new_copy "$copy"
        if ! host_keys | keys seal >"$copy"; then
            rm -f "$copy"
            die "cannot seal the keys"
        fi
        echo "Sealed copy: $copy" >&2
        ;;
    restore)
        copy=${2:?usage: keys.sh restore COPY}
        [ -r "$copy" ] || die "cannot read $copy"
        refuse_existing
        ask_passphrase
        lines=$(keys unseal <"$copy") || die "cannot open $copy"
        printf '%s\n' "$lines" | create_secrets
        echo "Restored the keys; trust anchor:" >&2
        printf '%s\n' "$lines" | keys anchor
        ;;
    rotate)
        step=${2:-}
        copy=${3:?usage: keys.sh rotate begin|finish COPY}
        case "$step" in
            begin | finish) ;;
            *) die "usage: keys.sh rotate begin|finish COPY" ;;
        esac
        ask_passphrase
        lines=$(host_keys | keys "rotate-$step") || die "cannot $step the rotation"
        replace_signing_key "$copy" "$lines"
        echo "Sealed copy: $copy" >&2
        echo "Restart Command (systemctl restart agentux-command) to use it. Trust anchor:" >&2
        printf '%s\n' "$lines" | keys anchor
        ;;
    *)
        sed -n '2,35s/^# \{0,1\}//p' "$0" >&2
        exit 2
        ;;
esac
