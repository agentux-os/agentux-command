#!/usr/bin/bash
# External autoscaler controller for autonomous agentux-node containers
# (ADR 0022 / ADR 0027 / ADR 0032 Phase 3).
#
# Runs OUTSIDE AgentUX Command with a least-privilege org-scoped `node.enroll`
# service token loaded strictly from a 0400/0600 file. Polls:
#   GET /v1/organizations/<org>/capacity-queue
# and scales ephemeral autonomous container workers up/down via pluggable
# drivers (podman-quadlet | docker | dry-run).
set -euo pipefail
set +x
umask 077

usage() {
    cat <<'EOF'
Usage: agentux-scaler.sh [options]

Options:
  --once                        Run a single reconcile cycle and exit
  --dry-run                     Log planned scale actions without executing them
  --driver <name>               podman-quadlet | docker | dry-run (default: $SCALER_DRIVER or podman-quadlet)
  --env-file <path>             Optional environment file to source
  -h, --help                    Show this help
EOF
}

log() {
    printf '%s agentux-scaler: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*" >&2
}

die() {
    log "error: $*"
    exit 1
}

once=0
dry_run=0
cli_driver=""
env_file=""

while (($# > 0)); do
    case "$1" in
        --once) once=1; shift ;;
        --dry-run) dry_run=1; shift ;;
        --driver) cli_driver="${2:-}"; shift 2 ;;
        --env-file) env_file="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option: $1" ;;
    esac
done

if [[ -n "$env_file" ]]; then
    [[ -r "$env_file" ]] || die "env file not readable: $env_file"
    # shellcheck disable=SC1090
    source "$env_file"
fi

COMMAND_URL="${SCALER_COMMAND_URL:-}"
ORG_ID="${SCALER_ORG_ID:-}"
SERVICE_TOKEN_FILE="${SCALER_SERVICE_TOKEN_FILE:-}"
TRUST_ANCHOR="${SCALER_TRUST_ANCHOR:-}"
CA_CERT="${SCALER_CA_CERT:-}"
DRIVER="${cli_driver:-${SCALER_DRIVER:-podman-quadlet}}"
MIN_NODES="${SCALER_MIN_NODES:-0}"
MAX_NODES="${SCALER_MAX_NODES:-4}"
MAX_SCALE_UP_STEP="${SCALER_MAX_SCALE_UP_STEP:-2}"
POLL_INTERVAL="${SCALER_POLL_INTERVAL_SECONDS:-15}"
COOLDOWN_SECONDS="${SCALER_COOLDOWN_SECONDS:-60}"
SCALE_DOWN_IDLE_SECONDS="${SCALER_SCALE_DOWN_IDLE_SECONDS:-300}"
PREFIX="${SCALER_NODE_PREFIX:-auto}"
STATE_DIR="${SCALER_STATE_DIR:-/var/lib/agentux-scaler}"
UNITS_DIR="${SCALER_UNITS_DIR:-/etc/containers/systemd/agentux-nodes}"
IMAGE_REF="${SCALER_NODE_IMAGE:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROVISION_SCRIPT="${SCALER_PROVISION_SCRIPT:-${SCRIPT_DIR}/../provision-node.sh}"
DOCKER_NETWORK="${SCALER_DOCKER_NETWORK:-agentux-nodes}"
DOCKER_POLICY_FILE="${SCALER_POLICY_FILE:-/var/lib/agentux/nodes/node-policy.yaml}"
DOCKER_SECCOMP_PROFILE="${SCALER_SECCOMP_PROFILE:-${SCRIPT_DIR}/../seccomp.json}"
MAX_ACTIVE_RUNS="${SCALER_NODE_MAX_ACTIVE_RUNS:-2}"
START_TIMEOUT="${SCALER_START_TIMEOUT_SECONDS:-120}"

[[ -n "$COMMAND_URL" ]] || die "SCALER_COMMAND_URL is required"
COMMAND_URL="${COMMAND_URL%/}"
[[ -n "$ORG_ID" ]] || die "SCALER_ORG_ID is required"
[[ -n "$SERVICE_TOKEN_FILE" ]] || die "SCALER_SERVICE_TOKEN_FILE is required"
[[ -f "$SERVICE_TOKEN_FILE" && -r "$SERVICE_TOKEN_FILE" ]] \
    || die "service token file is not readable: $SERVICE_TOKEN_FILE"

token_mode="$(stat -c '%a' "$SERVICE_TOKEN_FILE")"
case "$token_mode" in
    400|600) ;;
    *) die "service token file $SERVICE_TOKEN_FILE has overly permissive mode $token_mode (expected 0400 or 0600)" ;;
esac

case "$DRIVER" in
    podman-quadlet|docker|dry-run) ;;
    *) die "unsupported driver: $DRIVER (expected podman-quadlet, docker, or dry-run)" ;;
esac
[[ "$DRIVER" == "dry-run" ]] && dry_run=1

for num in "$MIN_NODES" "$MAX_NODES" "$MAX_SCALE_UP_STEP" "$POLL_INTERVAL" "$COOLDOWN_SECONDS" "$SCALE_DOWN_IDLE_SECONDS" "$MAX_ACTIVE_RUNS" "$START_TIMEOUT"; do
    [[ "$num" =~ ^[0-9]+$ ]] || die "numeric configuration value expected, got: $num"
done
((MAX_NODES >= MIN_NODES)) || die "SCALER_MAX_NODES must be >= SCALER_MIN_NODES"
((MAX_SCALE_UP_STEP >= 1)) || die "SCALER_MAX_SCALE_UP_STEP must be >= 1"

command -v jq >/dev/null 2>&1 || die "jq is required"
command -v curl >/dev/null 2>&1 || die "curl is required"
if [[ "$DRIVER" == "docker" ]] && ((dry_run == 0)); then
    command -v docker >/dev/null 2>&1 || die "docker is required for the docker driver"
    [[ -n "$IMAGE_REF" ]] || die "SCALER_NODE_IMAGE is required for docker driver"
    # Docker would make a directory in the place of a missing file.
    [[ -f "$DOCKER_POLICY_FILE" ]] || die "node policy file not found: $DOCKER_POLICY_FILE"
    [[ -r "$DOCKER_SECCOMP_PROFILE" ]] || die "seccomp profile is not readable: $DOCKER_SECCOMP_PROFILE"
fi

install -d -m 0700 "$STATE_DIR" "$STATE_DIR/idle"

IFS= read -r service_token < "$SERVICE_TOKEN_FILE" || true
[[ -n "$service_token" ]] || die "service token file is empty: $SERVICE_TOKEN_FILE"

curl_ca_args=()
if [[ -n "$CA_CERT" ]]; then
    [[ -r "$CA_CERT" ]] || die "SCALER_CA_CERT is not readable: $CA_CERT"
    curl_ca_args+=("--cacert" "$CA_CERT")
fi

api_get() {
    local path="$1"
    printf 'header = "Authorization: Bearer %s"\n' "$service_token" \
        | curl -fsS "${curl_ca_args[@]}" --max-time 15 --config - "${COMMAND_URL}${path}"
}

api_post() {
    local path="$1"
    local body="${2:-}"
    if [[ -n "$body" ]]; then
        printf 'header = "Authorization: Bearer %s"\n' "$service_token" \
            | curl -fsS "${curl_ca_args[@]}" --max-time 15 --config - \
                -H 'Content-Type: application/json' \
                -X POST "${COMMAND_URL}${path}" --data "$body"
    else
        printf 'header = "Authorization: Bearer %s"\n' "$service_token" \
            | curl -fsS "${curl_ca_args[@]}" --max-time 15 --config - \
                -X POST "${COMMAND_URL}${path}"
    fi
}

last_scale_file="$STATE_DIR/last-scale-epoch"
cooldown_elapsed() {
    local now last
    now="$(date +%s)"
    [[ -r "$last_scale_file" ]] || return 0
    last="$(cat "$last_scale_file" 2>/dev/null || echo 0)"
    [[ "$last" =~ ^[0-9]+$ ]] || return 0
    ((now - last >= COOLDOWN_SECONDS))
}

mark_scaled() {
    date +%s > "$last_scale_file"
}

# Where the node finds its enrollment token: on its own volume.
DOCKER_TOKEN_PATH=/var/lib/agentux-node/enrollment-token

remove_docker_node() {
    local container="agentux-node-$1"
    docker rm -f "$container" >/dev/null 2>&1 || true
    docker volume rm "$container" >/dev/null 2>&1 || true
}

# Starts a node and waits until it is connected to Command and can sandbox
# its agents. One that doesn't get there is removed with its volume.
# The loop calls this where errexit is off: every step checks for itself.
start_docker_node() {
    local name="$1" container="agentux-node-$1" problem
    if problem="$(run_docker_node "$name")"; then
        docker exec "$container" rm -f "$DOCKER_TOKEN_PATH" >/dev/null 2>&1 \
            || log "warning: could not remove the spent enrollment token of $name"
        log "started docker container $container"
        return 0
    fi
    log "error: node $name did not start: $problem"
    docker logs --tail 5 "$container" 2>&1 | sed "s/^/    $container: /" >&2 || true
    remove_docker_node "$name"
    # It may have enrolled before it failed.
    api_post "/v1/nodes/${name}/revoke" >/dev/null 2>&1 || true
    return 1
}

docker_node_running() {
    [[ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" == true ]]
}

# The steps of start_docker_node; what went wrong goes to stdout.
run_docker_node() {
    local name="$1" container="agentux-node-$1" payload token
    payload="$(jq -n --arg org "$ORG_ID" --arg name "$name" \
        '{organizationId: $org, nodeName: $name, count: 1, tokenVersion: 2, ttlMinutes: 10, requireApproval: false, ephemeral: true}')"
    token="$(api_post /v1/enrollment-tokens "$payload" | jq -er '(.tokens[0].token // .tokens[0] // .token) | select(type == "string" and length > 0)')" \
        || { echo "Command issued no enrollment token"; return 1; }
    # Written by the node's own user: a mounted file would belong to whoever
    # runs the scaler, and the node couldn't read it.
    printf '%s\n' "$token" | docker run --rm -i --network none --user 10002:10002 \
        --read-only --cap-drop ALL --security-opt no-new-privileges:true \
        -v "${container}:/var/lib/agentux-node" --entrypoint /bin/sh "$IMAGE_REF" \
        -c 'umask 077 && cat > "$0"' "$DOCKER_TOKEN_PATH" >/dev/null \
        || { echo "could not write its enrollment token"; return 1; }
    unset token
    local -a dargs=(
        run -d --name "$container"
        --network "$DOCKER_NETWORK"
        --user 10002:10002
        --read-only
        --cap-drop ALL
        --security-opt no-new-privileges:true
        # The agent sandbox inside (ADR 0024): bwrap mounts a /proc of its own,
        # which the kernel refuses while parts of this one are masked, pasta
        # needs tun, and Docker's own seccomp profile forbids user namespaces.
        --device /dev/net/tun
        --security-opt systempaths=unconfined
        --security-opt "seccomp=${DOCKER_SECCOMP_PROFILE}"
        --tmpfs "/tmp:rw,nosuid,nodev"
        --tmpfs "/var/tmp:rw,nosuid,nodev"
        --tmpfs "/run:rw,nosuid,nodev"
        -e "AGENTUX_NODE_ID=${name}"
        -e "AGENTUX_NODE_KIND=autonomous_container"
        -e "AGENTUX_NODE_MAX_ACTIVE_RUNS=${MAX_ACTIVE_RUNS}"
        -e "AGENTUX_COMMAND_URL=${COMMAND_URL}"
        -e "AGENTUX_NODE_DRAIN_UNTIL_IDLE=1"
        -e "AGENTUX_NODE_TOKEN_FILE=${DOCKER_TOKEN_PATH}"
        -v "${container}:/var/lib/agentux-node"
        -v "${DOCKER_POLICY_FILE}:/etc/agentux/node-policy.yaml:ro,z"
    )
    [[ -n "$TRUST_ANCHOR" ]] && dargs+=(-e "AGENTUX_COMMAND_TRUST_ANCHOR=${TRUST_ANCHOR}")
    if [[ -n "$CA_CERT" ]]; then
        dargs+=(-v "${CA_CERT}:/run/agentux-ca/ca-bundle.crt:ro" -e "SSL_CERT_FILE=/run/agentux-ca/ca-bundle.crt")
    fi
    docker "${dargs[@]}" "$IMAGE_REF" >/dev/null || { echo "docker could not run it"; return 1; }
    # Before it connects, or it could be given a run it can't do.
    # shellcheck disable=SC2016
    if ! docker exec "$container" /bin/sh -c 'test -c /dev/net/tun && exec bwrap --unshare-user \
        --unshare-pid --ro-bind / / --proc /proc --dev /dev true' >/dev/null; then
        docker_node_running "$container" || { echo "it stopped"; return 1; }
        echo "agents can't be sandboxed in it (see Docker in the scaler README)"
        return 1
    fi
    local deadline=$((SECONDS + START_TIMEOUT))
    until api_get "/v1/organizations/${ORG_ID}/capacity-queue" 2>/dev/null \
        | jq -e --arg id "$name" 'any(.autonomousNodes[]?; .nodeId == $id)' >/dev/null 2>&1; do
        docker_node_running "$container" || { echo "it stopped"; return 1; }
        ((SECONDS < deadline)) || { echo "not connected to Command after ${START_TIMEOUT}s"; return 1; }
        sleep 2
    done
    # Not before: a restart would hide why the first start failed.
    docker update --restart unless-stopped "$container" >/dev/null \
        || { echo "docker could not set its restart policy"; return 1; }
}

scale_up_one() {
    local name="$1"
    if ((dry_run == 1)); then
        log "DRY RUN: scale up $name (driver=$DRIVER, org=$ORG_ID, ephemeral=true)"
        return 0
    fi
    case "$DRIVER" in
        podman-quadlet)
            local -a args=(
                --org "$ORG_ID"
                --command-url "$COMMAND_URL"
                --name "$name"
                --service-token-file "$SERVICE_TOKEN_FILE"
                --units-dir "$UNITS_DIR"
                --ephemeral
            )
            [[ -n "$TRUST_ANCHOR" ]] && args+=(--trust-anchor "$TRUST_ANCHOR")
            [[ -n "$CA_CERT" ]] && args+=(--ca-bundle "$CA_CERT")
            [[ -n "$IMAGE_REF" ]] && args+=(--image "$IMAGE_REF")
            "$PROVISION_SCRIPT" "${args[@]}" || return 1
            systemctl daemon-reload || return 1
            systemctl start "agentux-node@${name}.service" || return 1
            log "started agentux-node@${name}.service"
            ;;
        docker)
            start_docker_node "$name"
            ;;
    esac
}

scale_down_one() {
    local name="$1"
    if ((dry_run == 1)); then
        log "DRY RUN: scale down $name (driver=$DRIVER, drain + revoke)"
        return 0
    fi
    case "$DRIVER" in
        podman-quadlet)
            systemctl stop "agentux-node@${name}.service" || true
            ;;
        docker)
            docker stop -t 120 "agentux-node-${name}" >/dev/null 2>&1 || true
            remove_docker_node "$name"
            ;;
    esac
    api_post "/v1/nodes/${name}/revoke" >/dev/null || log "warning: revoke failed for $name"
    if [[ "$DRIVER" == "podman-quadlet" ]]; then
        podman secret rm "agentux-node-${name}-enrollment-token" >/dev/null 2>&1 || true
        rm -rf "${UNITS_DIR}/agentux-node@${name}.container.d"
    fi
    rm -f "$STATE_DIR/idle/${name}"
    log "stopped and revoked ephemeral node $name"
}

reconcile() {
    local queue waiting online auto_waiting now
    queue="$(api_get "/v1/organizations/${ORG_ID}/capacity-queue")"
    waiting="$(printf '%s' "$queue" | jq -r '.waitingCapacityRuns // 0')"
    auto_waiting="$(printf '%s' "$queue" | jq -r '[.byRequirement[] | select((.nodeKind == null) or (.nodeKind == "autonomous_container")) | .waitingRuns] | add // 0')"
    online="$(printf '%s' "$queue" | jq -r '.nodes.autonomousContainer.online // 0')"
    now="$(date +%s)"

    log "org=$ORG_ID waitingCapacityRuns=$waiting autonomousWaiting=$auto_waiting onlineAutonomous=$online (min=$MIN_NODES max=$MAX_NODES)"

    if ((auto_waiting > 0 && online < MAX_NODES)); then
        if ! cooldown_elapsed; then
            log "cooldown active; skipping scale-up"
            return 0
        fi
        local need=$((auto_waiting))
        local room=$((MAX_NODES - online))
        local step=$need
        ((step > room)) && step=$room
        ((step > MAX_SCALE_UP_STEP)) && step=$MAX_SCALE_UP_STEP
        local i name failed=0
        for ((i = 1; i <= step; i++)); do
            name="${PREFIX}-$(date +%s)-${i}"
            # What stops one node would stop the next: wait for the cooldown.
            if ! scale_up_one "$name"; then
                failed=1
                break
            fi
        done
        if ((dry_run == 0)); then
            mark_scaled
        fi
        return "$failed"
    fi

    # Scale down idle ephemeral nodes when no autonomous work is waiting.
    if ((auto_waiting == 0 && online > MIN_NODES)); then
        local removable=$((online - MIN_NODES))
        local removed=0
        local id active
        while IFS=$'\t' read -r id active; do
            [[ -n "$id" ]] || continue
            local idle_file="$STATE_DIR/idle/${id}"
            if ((active == 0)); then
                if [[ ! -r "$idle_file" ]]; then
                    printf '%s\n' "$now" > "$idle_file"
                    continue
                fi
                local since
                since="$(cat "$idle_file" 2>/dev/null || echo "$now")"
                if ((now - since >= SCALE_DOWN_IDLE_SECONDS && removed < removable)); then
                    scale_down_one "$id"
                    removed=$((removed + 1))
                fi
            else
                rm -f "$idle_file"
            fi
        done < <(printf '%s' "$queue" | jq -r --arg prefix "${PREFIX}-" \
            '.autonomousNodes[]? | select(.ephemeral == true and (.nodeId | startswith($prefix))) | [.nodeId, (.activeRuns // 0)] | @tsv')
        if ((removed > 0 && dry_run == 0)); then
            mark_scaled
        fi
    fi
}

if ((once == 1)); then
    reconcile
    exit 0
fi

log "starting loop (driver=$DRIVER, org=$ORG_ID, poll=${POLL_INTERVAL}s)"
while true; do
    if ! reconcile; then
        log "reconcile failed; retrying after ${POLL_INTERVAL}s"
    fi
    sleep "$POLL_INTERVAL"
done
