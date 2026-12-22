#!/usr/bin/bash
# Provision one or more autonomous agentux-node Quadlet instances (ADR 0032).
#
# - Reads the least-privilege `node.enroll` service token strictly from a 0400
#   file (never argv, never env).
# - Passes the Authorization header to curl over stdin (`--config -`).
# - Issues one short-lived single-use `auxe2_` token per named node (`count: 1`,
#   `tokenVersion: 2`, `requireApproval: false`).
# - Verifies the embedded `auxe2_` trust anchor in-process against
#   `--trust-anchor` (never passes secret tokens on argv to `keys.sh check`).
# - Creates Podman secrets via stdin and writes 0600 per-instance drop-ins.
# - Never prints any token or secret value.
set -euo pipefail
set +x
umask 077

usage() {
    cat <<'EOF'
Usage: provision-node.sh --org <org> --command-url <https://...> [options]

Required:
  --org <id>                  Organization ID for enrollment
  --command-url <url>         HTTPS Command URL (plain http:// only on loopback)

Node selection (pick --name, or --prefix + --count):
  --name <name>               Single node name (e.g. worker-1)
  --prefix <prefix>           Prefix for numbered nodes (default: worker)
  --count <N>                 Number of nodes to provision (default: 1)

Auth & security:
  --service-token-file <path> Path to 0400 file holding a node.enroll service token
                              (default: $AGENTUX_COMMAND_SERVICE_TOKEN_FILE)
  --trust-anchor <hex>        Expected Command trust anchor (from `keys.sh anchor`)
  --ttl-minutes <5-15>        Token lifetime in minutes (default: 10)
  --ca-bundle <path>          Combined CA bundle (public roots + org CA) for curl
                              and mounted into nodes via SSL_CERT_FILE
  --units-dir <dir>           Quadlet dir (default: /etc/containers/systemd/agentux-nodes)
  --image <ref>               Optional @sha256:-pinned agentux-node image reference
  --ephemeral                 Issue ephemeral enrollment token(s) and enable
                              AGENTUX_NODE_DRAIN_UNTIL_IDLE=1 (auto-archived on revoke)
  --dry-run                   Validate arguments and show planned actions only
  -h, --help                  Show this help
EOF
}

die() {
    printf 'provision-node: error: %s\n' "$*" >&2
    exit 1
}

org=""
command_url=""
node_name=""
prefix="worker"
count=1
service_token_file="${AGENTUX_COMMAND_SERVICE_TOKEN_FILE:-}"
trust_anchor=""
ttl_minutes=10
ca_bundle=""
units_dir="/etc/containers/systemd/agentux-nodes"
image_ref=""
ephemeral=0
dry_run=0

while (($# > 0)); do
    case "$1" in
        --org) org="${2:-}"; shift 2 ;;
        --command-url) command_url="${2:-}"; shift 2 ;;
        --name) node_name="${2:-}"; shift 2 ;;
        --prefix) prefix="${2:-}"; shift 2 ;;
        --count) count="${2:-}"; shift 2 ;;
        --service-token-file) service_token_file="${2:-}"; shift 2 ;;
        --trust-anchor) trust_anchor="${2:-}"; shift 2 ;;
        --ttl-minutes) ttl_minutes="${2:-}"; shift 2 ;;
        --ca-bundle) ca_bundle="${2:-}"; shift 2 ;;
        --units-dir) units_dir="${2:-}"; shift 2 ;;
        --image) image_ref="${2:-}"; shift 2 ;;
        --ephemeral) ephemeral=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

[[ -n "$org" ]] || die "--org is required"
[[ -n "$command_url" ]] || die "--command-url is required"
command_url="${command_url%/}"

case "$command_url" in
    https://*|http://localhost|http://localhost:*|http://127.0.0.1|http://127.0.0.1:*|"http://[::1]"|"http://[::1]:"*)
        ;;
    *)
        die "--command-url must use https:// (plain http:// is allowed only on loopback)"
        ;;
esac

if ! [[ "$count" =~ ^[1-9][0-9]*$ ]]; then
    die "--count must be a positive integer"
fi

if ! [[ "$ttl_minutes" =~ ^[0-9]+$ ]] || ((ttl_minutes < 5 || ttl_minutes > 15)); then
    die "--ttl-minutes must be between 5 and 15"
fi

if [[ -n "$node_name" && "$count" -ne 1 ]]; then
    die "--name cannot be combined with --count > 1"
fi

if [[ -n "$node_name" && ! "$node_name" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ ]]; then
    die "invalid --name: $node_name"
fi

if [[ ! "$prefix" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,48}$ ]]; then
    die "invalid --prefix: $prefix"
fi

if [[ -n "$ca_bundle" && ! -r "$ca_bundle" ]]; then
    die "--ca-bundle is not readable: $ca_bundle"
fi

if [[ -n "$image_ref" && "$image_ref" != *@sha256:* ]]; then
    printf 'provision-node: warning: --image is not pinned by @sha256: digest\n' >&2
fi

if [[ -z "$service_token_file" ]]; then
    die "--service-token-file (or AGENTUX_COMMAND_SERVICE_TOKEN_FILE) is required"
fi

if [[ ! -f "$service_token_file" || ! -r "$service_token_file" ]]; then
    die "service token file is not readable: $service_token_file"
fi

token_mode="$(stat -c '%a' "$service_token_file")"
case "$token_mode" in
    400|600) ;;
    *)
        die "service token file $service_token_file has overly permissive mode $token_mode (expected 0400 or 0600)"
        ;;
esac

names=()
if [[ -n "$node_name" ]]; then
    names+=("$node_name")
else
    for ((i = 1; i <= count; i++)); do
        names+=("${prefix}-${i}")
    done
fi

if ((dry_run == 1)); then
    printf 'DRY RUN: would provision %d node(s) for organization %s against %s\n' \
        "${#names[@]}" "$org" "$command_url"
    printf '  tokenVersion=2 (auxe2_), count=1 per node, ttlMinutes=%d, requireApproval=false, ephemeral=%s\n' \
        "$ttl_minutes" "$( ((ephemeral == 1)) && echo true || echo false )"
    printf '  unitsDir=%s\n' "$units_dir"
    if [[ -n "$trust_anchor" ]]; then
        printf '  trustAnchor verification enabled (in-process)\n'
    fi
    if [[ -n "$ca_bundle" ]]; then
        printf '  caBundle=%s (mounted read-only as SSL_CERT_FILE)\n' "$ca_bundle"
    fi
    for name in "${names[@]}"; do
        printf '  - node=%s secret=agentux-node-%s-enrollment-token dropin=%s/agentux-node@%s.container.d/10-enrollment.conf\n' \
            "$name" "$name" "$units_dir" "$name"
    done
    exit 0
fi

command -v jq >/dev/null 2>&1 || die "jq is required"
command -v curl >/dev/null 2>&1 || die "curl is required"
command -v podman >/dev/null 2>&1 || die "podman is required"

IFS= read -r service_token < "$service_token_file" || true
[[ -n "$service_token" ]] || die "service token file is empty: $service_token_file"

curl_ca_args=()
if [[ -n "$ca_bundle" ]]; then
    curl_ca_args+=("--cacert" "$ca_bundle")
fi

# Verify auxe2_ embedded trust anchor in-process (format: auxe2_<instanceId>_<anchor>_<secret>).
check_embedded_anchor() {
    local token="$1"
    local expected="$2"
    local rest embedded
    [[ "$token" == auxe2_* ]] || die "Command did not return an auxe2_ token (ensure Command keys are initialized)"
    if [[ -n "$expected" ]]; then
        rest="${token#auxe2_}"
        rest="${rest#*_}"
        embedded="${rest%%_*}"
        [[ "$embedded" == "$expected" ]] \
            || die "returned token trust anchor does not match --trust-anchor"
    fi
}

provisioned=()
for name in "${names[@]}"; do
    secret_name="agentux-node-${name}-enrollment-token"
    dropin_dir="${units_dir}/agentux-node@${name}.container.d"
    dropin_file="${dropin_dir}/10-enrollment.conf"

    ephemeral_json=false
    if ((ephemeral == 1)); then
        ephemeral_json=true
    fi
    payload="$(jq -n \
        --arg org "$org" \
        --arg name "$name" \
        --argjson ttl "$ttl_minutes" \
        --argjson ephemeral "$ephemeral_json" \
        '{organizationId: $org, nodeName: $name, count: 1, tokenVersion: 2, ttlMinutes: $ttl, requireApproval: false, ephemeral: $ephemeral}')"

    response="$(printf 'header = "Authorization: Bearer %s"\n' "$service_token" \
        | curl -fsS "${curl_ca_args[@]}" --config - \
            -H 'Content-Type: application/json' \
            -X POST "${command_url}/v1/enrollment-tokens" \
            --data "$payload")"

    token="$(printf '%s' "$response" | jq -er '(.tokens[0].token // .tokens[0] // .token) | select(type == "string" and length > 0)')"
    unset response

    check_embedded_anchor "$token" "$trust_anchor"

    if podman secret inspect "$secret_name" >/dev/null 2>&1; then
        die "Podman secret $secret_name already exists; revoke any prior node with name $name and remove the secret first"
    fi

    printf '%s' "$token" | podman secret create "$secret_name" - >/dev/null
    unset token

    install -d -m 0700 "$dropin_dir"
    {
        printf '[Container]\n'
        printf 'Environment=AGENTUX_NODE_ID=%s\n' "$name"
        printf 'Environment=AGENTUX_COMMAND_URL=%s\n' "$command_url"
        if [[ -n "$trust_anchor" ]]; then
            printf 'Environment=AGENTUX_COMMAND_TRUST_ANCHOR=%s\n' "$trust_anchor"
        fi
        if [[ -n "$image_ref" ]]; then
            printf 'Image=%s\n' "$image_ref"
        fi
        if ((ephemeral == 1)); then
            printf 'Environment=AGENTUX_NODE_DRAIN_UNTIL_IDLE=1\n'
        fi
        if [[ -n "$ca_bundle" ]]; then
            printf 'Volume=%s:/run/agentux-ca/ca-bundle.crt:ro,Z\n' "$ca_bundle"
            printf 'Environment=SSL_CERT_FILE=/run/agentux-ca/ca-bundle.crt\n'
        fi
        printf 'Secret=%s,type=mount,target=/run/secrets/agentux-node-enrollment-token,uid=10002,mode=0400\n' "$secret_name"
    } > "$dropin_file"
    chmod 0600 "$dropin_file"

    provisioned+=("$name")
    printf 'provision-node: provisioned %s (secret %s, drop-in %s)\n' "$name" "$secret_name" "$dropin_file"
done

unset service_token

printf '\nNext steps:\n'
printf '  1. systemctl daemon-reload\n'
for name in "${provisioned[@]}"; do
    printf '  2. systemctl enable --now agentux-node@%s.service\n' "$name"
done
printf '  3. After first boot enrolls successfully, remove the single-use enrollment secret(s)\n'
printf '     and their Secret= line from the drop-in(s):\n'
for name in "${provisioned[@]}"; do
    printf '     podman secret rm agentux-node-%s-enrollment-token\n' "$name"
done
printf '  Note: To re-provision an existing node name, revoke it in Command first.\n'
