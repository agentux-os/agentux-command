# Shared by staging.sh and benchmark.sh: the Command deployment from this
# repository's bundle, and its API. The caller sets repo, work (a private
# directory) and url before sourcing it.
# shellcheck shell=bash disable=SC2154

quadlet_bin=$(command -v quadlet || true)
for candidate in /usr/libexec/podman/quadlet /usr/lib/podman/quadlet; do
    [ -n "$quadlet_bin" ] || [ ! -x "$candidate" ] || quadlet_bin=$candidate
done
[ -x "$quadlet_bin" ] || { echo "podman's quadlet is required" >&2; exit 2; }

# The bundle's names must be free: this never touches a real deployment.
# Extra containers and volumes are given as "container:NAME volume:NAME".
refuse_existing() {
    local item
    for item in container:agentux-command container:agentux-command-postgres volume:agentux-command-postgres "$@"; do
        if podman "${item%%:*}" exists "${item#*:}"; then echo "${item%%:*} ${item#*:} exists: refusing to touch it" >&2; exit 2; fi
    done
    if podman network exists agentux-command; then echo "network agentux-command exists: refusing" >&2; exit 2; fi
    local secret
    for secret in agentux-command-postgres-password agentux-command-node-ca-key agentux-command-node-ca-certificate agentux-command-signing-key; do
        if podman secret exists "$secret"; then echo "secret $secret exists: refusing" >&2; exit 2; fi
    done
}

log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }

# --- the deployment, from the bundle -------------------------------------

# The bundle's Quadlets, translated by Podman's own quadlet generator, with
# the image under test and this run's env file. systemd is not needed: the
# generated `podman run` lines are started directly.
render() {
    rm -rf "$work/quadlet"
    mkdir -p "$work/quadlet"
    cp "$repo"/deploy/quadlet/agentux-command.container \
        "$repo"/deploy/quadlet/agentux-command-postgres.container \
        "$repo"/deploy/quadlet/agentux-command-postgres.volume \
        "$repo"/deploy/quadlet/agentux-command.network "$work/quadlet/"
    sed -i -e "s|^Image=ghcr.io/agentux-os/agentux-command:.*|Image=$1|" \
        -e "s|^EnvironmentFile=.*|EnvironmentFile=$work/command.env|" "$work/quadlet/"*.container
    grep -qxF "Image=$1" "$work/quadlet/agentux-command.container"
    QUADLET_UNIT_DIRS="$work/quadlet" "$quadlet_bin" -dryrun -user >"$work/units.txt"
}

start_unit() {
    local line
    line=$(awk -v unit="---$1.service---" '$0 == unit { on = 1; next } /^---/ { on = 0 } on && /^ExecStart=/ { sub(/^ExecStart=/, ""); print }' "$work/units.txt")
    [ -n "$line" ] || { echo "no ExecStart for $1" >&2; return 1; }
    # Options only systemd can serve (its cgroup, notify socket and %t/%N
    # specifiers), as different Podman versions write them.
    line=$(sed -E 's/ --(cidfile|sdnotify|cgroups)(=| )[^ ]+//g' <<<"$line")
    if [[ $line == *%* ]]; then echo "a systemd specifier is left in: $line" >&2; return 1; fi
    # Kept after it exits, for its logs (journald keeps them under systemd);
    # stop_container removes it.
    line=${line// --rm / }
    line=${line//\\x20/ }
    eval "$line" >/dev/null
}

# Keep a container's logs before it is removed.
save_logs() {
    if podman container exists "$1"; then podman logs "$1" >>"$work/$1.log" 2>&1 || true; fi
}
stop_container() {
    save_logs "$1"
    podman stop --time 20 "$1" >/dev/null 2>&1 || true
    podman rm --force --ignore "$1" >/dev/null 2>&1 || true
}

http_status() { curl -s -o /dev/null -w '%{http_code}' "$url$1"; }
ready() { [ "$(http_status /readyz)" = 200 ]; }
unready() { [ "$(http_status /readyz)" = 503 ]; }

wait_for() {
    local what=$1 seconds=$2
    shift 2
    local deadline=$((SECONDS + seconds))
    until "$@"; do
        if [ $SECONDS -ge $deadline ]; then
            echo "timed out after ${seconds}s waiting for $what" >&2
            return 1
        fi
        sleep 1
    done
}

# As systemd does with the Quadlet's Restart=on-failure (RestartSec=10s):
# a Command that exits, say before PostgreSQL accepts connections, is
# started again.
command_up() {
    ready && return 0
    if [ "$(podman inspect --format '{{.State.Running}}' agentux-command 2>/dev/null)" != true ]; then
        save_logs agentux-command
        log "Command is not running: restarting it, as systemd would"
        sleep 10
        start_unit agentux-command
    fi
    return 1
}
# Over TCP: while the image initializes a new database, a temporary server
# answers on the socket only.
postgres_up() { podman exec agentux-command-postgres pg_isready -q -h 127.0.0.1 -U agentux -d agentux; }

start_command() {
    start_unit agentux-command
    wait_for "Command ready" 180 command_up
}


# --- the API ---------------------------------------------------------------

admin="" code="" body=""
api() {
    local method=$1 path=$2 data=${3:-}
    local args=(-sS -o "$work/body" -w '%{http_code}' -X "$method" -H "authorization: Bearer $admin")
    [ -n "$data" ] && args+=(-H 'content-type: application/json' --data "$data")
    code=$(curl "${args[@]}" "$url$path") || code=000
    body=$(cat "$work/body" 2>/dev/null || true)
}
expect() {
    if [[ " $1 " != *" $code "* ]]; then
        echo "$2: HTTP $code (wanted $1): $(head -c 600 <<<"$body")" >&2
        return 1
    fi
}


# The bundle up with IMAGE, and an operator token for ORG in $admin (and
# $work/admin-token).
deploy_bundle() {
    local image_used=$1 organization=$2 enrollment_limit=${3:-} password
    password=$(head -c 48 /dev/urandom | base64 | tr -d '/+=' | head -c 32)
    printf '%s' "$password" >"$work/postgres-password"
    printf '%s' "$password" | podman secret create agentux-command-postgres-password - >/dev/null
    # Command's keys, as an operator makes them (deploy/README.md), with the
    # image under test: an older one has no agentux-command-keys.
    AGENTUX_KEYS_PASSPHRASE=$(head -c 24 /dev/urandom | base64) IMAGE=$image \
        sh "$repo/deploy/scripts/keys.sh" init "$work/keys.sealed.json" >"$work/trust-anchor" 2>/dev/null
    sed -e "s|^AGENTUX_COMMAND_PUBLIC_URL=.*|AGENTUX_COMMAND_PUBLIC_URL=$url|" \
        "$repo/deploy/config/command.env.example" >"$work/command.env"
    if [ -n "$enrollment_limit" ]; then
        [[ $enrollment_limit =~ ^[0-9]+$ ]] && (( enrollment_limit >= 1 && enrollment_limit <= 600 )) \
            || { echo "enrollment limit must be an integer from 1 to 600" >&2; return 2; }
        printf 'AGENTUX_COMMAND_ENROLL_RATE_LIMIT_PER_MINUTE=%s\n' "$enrollment_limit" >>"$work/command.env"
    fi
    render "$image_used"
    start_unit agentux-command-network
    start_unit agentux-command-postgres-volume
    start_unit agentux-command-postgres
    wait_for "PostgreSQL" 90 postgres_up
    start_command
    [ "$(http_status /livez)" = 200 ]
    podman exec agentux-command agentux-command token issue --organization "$organization" --name qualification \
        --capabilities auth.admin,organization.read,organization.edit,organization.publish,node.enroll,node.command,approval.decide,audit.read \
        2>/dev/null >"$work/admin-token"
    admin=$(cat "$work/admin-token")
    [[ $admin == auxs1_* ]] || { echo "no service token was issued" >&2; return 1; }
}

# Drafts and publishes qualification/organization.json as ORG.
publish_organization() {
    local definition
    definition=$(jq -c --arg o "$1" '.organization.id = $o' "$repo/qualification/organization.json")
    api POST "/v1/organizations/$1/definitions" "$definition"
    expect 201 "drafting the organization"
    api POST "/v1/organizations/$1/definitions/1/publish"
    expect 200 "publishing the organization"
}

# Removes what the bundle created.
remove_bundle() {
    for c in agentux-command agentux-command-postgres; do stop_container "$c"; done
    podman volume rm --force agentux-command-postgres >/dev/null 2>&1 || true
    podman network rm --force agentux-command >/dev/null 2>&1 || true
    local secret
    for secret in agentux-command-postgres-password agentux-command-node-ca-key agentux-command-node-ca-certificate agentux-command-signing-key; do
        podman secret rm "$secret" >/dev/null 2>&1 || true
    done
}
