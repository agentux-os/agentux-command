#!/bin/sh
# Validates the optional OpenBao Agent deployment manifests (agentux ADR 0030).
set -eu

repo_root=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
unit="$repo_root/deploy/optional/openbao-agent.container"
hcl="$repo_root/deploy/optional/openbao-agent.hcl.example"
dropin="$repo_root/deploy/optional/openbao-command-dropin.conf.example"

fail() {
    echo "openbao-deploy: $*" >&2
    exit 1
}

[ -f "$unit" ] || fail "missing $unit"
[ -f "$hcl" ] || fail "missing $hcl"
[ -f "$dropin" ] || fail "missing $dropin"

# Must stay outside deploy/quadlet/ and must not use the agentux-command prefix.
if find "$repo_root/deploy/quadlet" -iname '*openbao*' | grep -q .; then
    fail "OpenBao unit must stay outside deploy/quadlet/"
fi
case "$(basename "$unit")" in
    agentux-command*) fail "OpenBao unit name must not start with agentux-command" ;;
esac

grep -qx 'User=10001:10001' "$unit" || fail "openbao-agent.container must run as User=10001:10001"
grep -qx 'ReadOnly=true' "$unit" || fail "openbao-agent.container must set ReadOnly=true"
grep -qx 'NoNewPrivileges=true' "$unit" || fail "openbao-agent.container must set NoNewPrivileges=true"
grep -qx 'DropCapability=ALL' "$unit" || fail "openbao-agent.container must drop all capabilities"

# Check every template block sets backup = false and perms = "0600" or "0640".
awk '
    /^template[[:space:]]*\{/ { in_tpl = 1; count++; backup = 0; perms = 0; next }
    in_tpl && /^\}/ {
        if (!backup) { print "template #" count " is missing backup = false" > "/dev/stderr"; bad = 1 }
        if (!perms) { print "template #" count " is missing perms = \"0600\" or \"0640\"" > "/dev/stderr"; bad = 1 }
        in_tpl = 0; next
    }
    in_tpl && /^[[:space:]]*backup[[:space:]]*=[[:space:]]*false[[:space:]]*$/ { backup = 1 }
    in_tpl && /^[[:space:]]*perms[[:space:]]*=[[:space:]]*"(0600|0640)"[[:space:]]*$/ { perms = 1 }
    END {
        if (count == 0) { print "no template blocks found" > "/dev/stderr"; exit 1 }
        if (in_tpl) { print "unterminated template block" > "/dev/stderr"; exit 1 }
        if (bad) exit 1
    }
' "$hcl"

# Exactly one pkiCert template so cert, CA chain, and key never mismatch.
pki_count=$(grep -v '^[[:space:]]*#' "$hcl" | grep -c 'pkiCert ' || true)
[ "$pki_count" -eq 1 ] || fail "expected exactly 1 pkiCert template, found $pki_count"

# Drop-in must mount directories only, never single secret/cert/key/env files.
if grep -E '^Volume=.*\.(pem|crt|key|env)(:|$)' "$dropin" | grep -q .; then
    fail "drop-in must mount directories only, never single files"
fi
if grep -E 'PASSWORD=|SECRET=' "$dropin" | grep -q .; then
    fail "drop-in must not embed secret values"
fi
grep -q '^Wants=openbao-agent.service$' "$dropin" || fail "drop-in should declare Wants=openbao-agent.service"
grep -q '^After=openbao-agent.service$' "$dropin" || fail "drop-in should declare After=openbao-agent.service"

echo "validated optional OpenBao Agent manifests and template safety rules"
