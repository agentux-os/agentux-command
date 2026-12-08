#!/usr/bin/env bash
# Staging qualification of an AgentUX Command release (command#54).
#
#   qualification/staging.sh --image IMAGE [--previous-image IMAGE]
#                            [--core-version X.Y.Z] [--out DIR]
#
# Deploys the published Command image and PostgreSQL from the documented
# bundle (deploy/quadlet, deploy/config/command.env.example, Podman secrets),
# enrolls a real AgentUX node (qualification/node: the released agentux-core
# RPM with scripted agents, no model credentials), runs missions through
# completion and injects faults. Each scenario is recorded in
# DIR/results/qualification.json with the inputs and the host; the run exits
# nonzero when any scenario fails. Logs are kept in DIR/results/logs with
# every credential redacted, and the run fails if one is left.
#
# It needs podman (with quadlet), curl, jq and python3, and uses the bundle's
# own names (agentux-command, agentux-command-postgres, port 8080): run it on
# a dedicated machine or CI runner, never next to a real deployment. It
# refuses to start when any of those names exist.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
image="" previous="" core_version="" out="$PWD/qualification-out"
while [ $# -gt 0 ]; do
    case $1 in
        --image) image=$2; shift 2 ;;
        --previous-image) previous=$2; shift 2 ;;
        --core-version) core_version=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -n "$image" ] || { echo "usage: staging.sh --image IMAGE [--previous-image IMAGE] [--core-version X.Y.Z] [--out DIR]" >&2; exit 2; }
if [ -z "$core_version" ]; then
    core_version=$(curl -fsS https://api.github.com/repos/agentux-os/agentux-core/releases/latest | jq -r .tag_name)
    core_version=${core_version#v}
fi

work="$out/work" results="$out/results"
mkdir -p "$work" "$results/logs"
chmod 700 "$work"
url=http://127.0.0.1:8080
org=acme
node=staging-node
node_container=agentux-staging-node
node_volume=agentux-staging-node
node_image=localhost/agentux-staging-node:$core_version
repository=https://example.invalid/acme/app.git
quadlet_bin=$(command -v quadlet || true)
for candidate in /usr/libexec/podman/quadlet /usr/lib/podman/quadlet; do
    [ -n "$quadlet_bin" ] || [ ! -x "$candidate" ] || quadlet_bin=$candidate
done
[ -x "$quadlet_bin" ] || { echo "podman's quadlet is required" >&2; exit 2; }

for name in agentux-command agentux-command-postgres "$node_container"; do
    if podman container exists "$name"; then echo "container $name exists: refusing to touch it" >&2; exit 2; fi
done
for name in agentux-command-postgres "$node_volume"; do
    if podman volume exists "$name"; then echo "volume $name exists: refusing to touch it" >&2; exit 2; fi
done
if podman network exists agentux-command; then echo "network agentux-command exists: refusing" >&2; exit 2; fi
if podman secret exists agentux-command-postgres-password; then echo "secret agentux-command-postgres-password exists: refusing" >&2; exit 2; fi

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

admin="" code="" body="" request="" run_id=""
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

node_state() {
    api GET /v1/nodes
    jq -e --arg n "$node" --argjson want "$1" '.[] | select(.nodeId == $n) | .connected == $want' <<<"$body" >/dev/null 2>&1
}
node_connected() { node_state true; }
node_disconnected() { node_state false; }

run_of() {
    api GET "/v1/organizations/$org/runs/$1"
    expect 200 "run $1"
}

# A pending approval the node asked for (its plan).
node_request() {
    api GET "/v1/office/projection?organizationId=$org"
    request=$(jq -r --arg n "$node" '[.approvals[]? | select(.status == "pending" and .nodeId == $n)][0].id // empty' <<<"$body")
    [ -n "$request" ]
}

decide() {
    api POST "/v1/approvals/$1/resolve" "{\"organizationId\":\"$org\",\"decision\":\"approved\",\"idempotencyKey\":\"staging-$1\"}"
    expect 200 "deciding $1"
}

start_mission() {
    api POST "/v1/organizations/$org/runs" "{\"missionId\":\"ship\",\"repository\":\"$repository\",\"prompt\":\"Ship the release\",\"nodeId\":\"$node\"}"
    expect 201 "starting a mission"
    run_id=$(jq -r .runId <<<"$body")
    log "mission run $run_id"
}

# Drives a mission run to completion: approves what its node asks, then
# passes its gate.
finish_mission() {
    local id=$1 deadline=$((SECONDS + 300)) status step
    while [ $SECONDS -lt $deadline ]; do
        run_of "$id"
        status=$(jq -r .status <<<"$body")
        step=$(jq -r .step <<<"$body")
        case $status in
            completed) return 0 ;;
            failed | cancelled) echo "mission run $id $status: $(head -c 800 <<<"$body")" >&2; return 1 ;;
        esac
        if [ "$step" = review ] && [ "$status" = waiting ]; then
            decide "$(jq -r .steps.review.approvalId <<<"$body")"
        elif node_request; then
            decide "$request"
            jq -e '.delivery.delivered == true' <<<"$body" >/dev/null || { echo "decision not delivered to the node: $body" >&2; return 1; }
        fi
        sleep 1
    done
    echo "mission run $id did not complete: $(head -c 800 <<<"$body")" >&2
    return 1
}

events() {
    api GET "/v1/organizations/$org/events?limit=10000"
    expect 200 "the event log"
}

# Every event once: retried and replayed deliveries leave no duplicate.
no_duplicates() {
    events
    local dupes
    dupes=$(jq -r '[.events[] | .event.eventId] | group_by(.) | map(select(length > 1) | .[0]) | join(" ")' <<<"$body")
    [ -z "$dupes" ] || { echo "duplicate events: $dupes" >&2; return 1; }
}

completed_runs() {
    api GET "/v1/office/projection?organizationId=$org"
    jq '[.runs[]? | select(.kind == "mission" and .status == "completed")] | length' <<<"$body"
}

# --- the node ------------------------------------------------------------

start_node() {
    api POST /v1/enrollment-tokens "{\"organizationId\":\"$org\",\"nodeName\":\"$node\"}"
    expect "200 201" "an enrollment token"
    podman secret rm agentux-staging-enroll >/dev/null 2>&1 || true
    jq -r '.tokens[0].token' <<<"$body" | podman secret create agentux-staging-enroll - >/dev/null
    podman run -d --name "$node_container" --network host \
        -v "$node_volume:/home/dev" \
        --secret agentux-staging-enroll,type=env,target=AGENTUX_NODE_TOKEN \
        -e AGENTUX_COMMAND_URL="$url" -e AGENTUX_NODE_NAME="$node" \
        -e AGENTUX_STAGING_REPOSITORY="$repository" \
        "$node_image" >/dev/null
    wait_for "the node connected" 120 node_connected
}

# --- scenarios -------------------------------------------------------------

s_deploy() {
    local password definition
    password=$(head -c 48 /dev/urandom | base64 | tr -d '/+=' | head -c 32)
    printf '%s' "$password" >"$work/postgres-password"
    printf '%s' "$password" | podman secret create agentux-command-postgres-password - >/dev/null
    sed -e "s|^AGENTUX_COMMAND_PUBLIC_URL=.*|AGENTUX_COMMAND_PUBLIC_URL=$url|" \
        "$repo/deploy/config/command.env.example" >"$work/command.env"
    render "$1"
    start_unit agentux-command-network
    start_unit agentux-command-postgres-volume
    start_unit agentux-command-postgres
    wait_for "PostgreSQL" 90 postgres_up
    start_command
    [ "$(http_status /livez)" = 200 ]
    podman exec agentux-command agentux-command token issue --organization "$org" --name staging \
        --capabilities auth.admin,organization.read,organization.edit,organization.publish,node.enroll,node.command,approval.decide,audit.read \
        2>/dev/null >"$work/admin-token"
    admin=$(cat "$work/admin-token")
    [[ $admin == auxs1_* ]] || { echo "no service token was issued" >&2; return 1; }
    definition=$(jq -c . "$repo/qualification/organization.json")
    api POST "/v1/organizations/$org/definitions" "$definition"
    expect 201 "drafting the organization"
    api POST "/v1/organizations/$org/definitions/1/publish"
    expect 200 "publishing the organization"
}

s_enroll() {
    start_node
    api GET /v1/nodes
    jq -e --arg n "$node" '.[] | select(.nodeId == $n) | .capabilities | length > 0' <<<"$body" >/dev/null \
        || { echo "the node advertises no capabilities: $body" >&2; return 1; }
}

s_mission() {
    start_mission
    finish_mission "$run_id"
    no_duplicates
}

# The candidate replaces the previous release on the same database: the
# migrations run, the history stays, the node comes back by itself.
s_upgrade() {
    local before after
    before=$(completed_runs)
    stop_container agentux-command
    render "$image"
    start_command
    podman exec agentux-command agentux-command check >&2
    after=$(completed_runs)
    [ "$before" = "$after" ] || { echo "completed mission runs: $before before the upgrade, $after after" >&2; return 1; }
    wait_for "the node back after the upgrade" 120 node_connected
    s_mission
}

# The node killed (no graceful shutdown) while its run waits for Command,
# then started again: it reconnects with the same identity, replays what it
# had not delivered, and the decision made afterwards reaches it.
s_node_restart() {
    start_mission
    wait_for "the node to ask" 120 node_request
    podman kill "$node_container" >/dev/null
    wait_for "Command to see the node gone" 60 node_disconnected
    podman start "$node_container" >/dev/null
    wait_for "the node back" 120 node_connected
    finish_mission "$run_id"
    no_duplicates
}

# Command restarted while a run waits: the run, the pending approval and
# the node's connection come back; a repeated decision changes nothing.
s_command_restart() {
    local gate
    start_mission
    wait_for "the node to ask" 120 node_request
    stop_container agentux-command
    start_command
    wait_for "the node back after the restart" 120 node_connected
    finish_mission "$run_id"
    run_of "$run_id"
    gate=$(jq -r .steps.review.approvalId <<<"$body")
    decide "$gate"
    events
    local resolved
    resolved=$(jq --arg a "$gate" '[.events[] | select(.event.eventType == "approval.resolved" and .event.data.approvalId == $a)] | length' <<<"$body")
    [ "$resolved" = 1 ] || { echo "approval $gate resolved $resolved times" >&2; return 1; }
    no_duplicates
}

# PostgreSQL stopped while the node works: Command stays alive but unready,
# the node's events wait in its outbox and arrive once the database is back
# (delayed delivery).
s_database_outage() {
    start_mission
    wait_for "the node to ask" 120 node_request
    decide "$request"
    stop_container agentux-command-postgres
    wait_for "Command unready" 60 unready
    [ "$(http_status /livez)" = 200 ] || { echo "Command died with the database" >&2; return 1; }
    sleep 20
    start_unit agentux-command-postgres
    wait_for "PostgreSQL" 90 postgres_up
    wait_for "Command ready again" 120 ready
    finish_mission "$run_id"
    no_duplicates
}

# A backup of the running deployment restored over it: Command checks it,
# the history is the same, and work goes on.
s_backup_restore() {
    local before after dump
    events
    before=$(jq '.events | length' <<<"$body")
    dump=$(ENGINE=podman sh "$repo/deploy/scripts/backup.sh" "$work/backups")
    stop_container agentux-command
    ENGINE=podman sh "$repo/deploy/scripts/restore.sh" --yes "$dump" >&2
    start_command
    podman exec agentux-command agentux-command check >&2
    events
    after=$(jq '.events | length' <<<"$body")
    [ "$before" = "$after" ] || { echo "events: $before before, $after after the restore" >&2; return 1; }
    wait_for "the node back after the restore" 120 node_connected
    s_mission
}

# --- run -------------------------------------------------------------------

cleanup() {
    save_logs "$node_container"
    podman exec "$node_container" cat /home/dev/agentuxd.log >"$work/agentuxd.log" 2>/dev/null || true
    for c in "$node_container" agentux-command agentux-command-postgres; do stop_container "$c"; done
    podman volume rm --force agentux-command-postgres "$node_volume" >/dev/null 2>&1 || true
    podman network rm --force agentux-command >/dev/null 2>&1 || true
    podman secret rm agentux-command-postgres-password >/dev/null 2>&1 || true
    podman secret rm agentux-staging-enroll >/dev/null 2>&1 || true
}
trap cleanup EXIT

scenarios=() failed=""
# Scenarios run in this shell, so the state one sets (the token, a run id)
# carries over to the next; their stderr is the scenario's detail. After a
# failure the rest are recorded as not run.
scenario() {
    local name=$1 started=$SECONDS status=passed
    shift
    if [ -n "$failed" ]; then
        scenarios+=("$(jq -cn --arg n "$name" '{name: $n, status: "not_run", detail: "an earlier scenario failed"}')")
        return 0
    fi
    log "scenario $name"
    exec 3>&2 2>"$work/detail"
    set +e
    (set -e; "$@") >/dev/null
    [ $? = 0 ] || status=failed
    set -e
    exec 2>&3 3>&-
    [ "$status" = passed ] || failed=$name
    admin=$(cat "$work/admin-token" 2>/dev/null || true)
    scenarios+=("$(jq -cn --arg n "$name" --arg s "$status" --rawfile d "$work/detail" --argjson t $((SECONDS - started)) '{name: $n, status: $s, seconds: $t, detail: ($d | .[-2000:])}')")
    log "scenario $name: $status"
    [ "$status" = passed ] || tail -20 "$work/detail" >&2
}

started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
log "node image: agentux-core $core_version"
podman build -q --build-arg CORE_VERSION="$core_version" -t "$node_image" "$repo/qualification/node" >/dev/null
podman pull -q "$image" >/dev/null
[ -z "$previous" ] || podman pull -q "$previous" >/dev/null

if [ -n "$previous" ]; then
    scenario deploy-previous s_deploy "$previous"
    scenario enroll s_enroll
    scenario mission-on-previous s_mission
    scenario upgrade s_upgrade
else
    scenario deploy s_deploy "$image"
    scenario enroll s_enroll
    scenario mission s_mission
fi
scenario node-restart s_node_restart
scenario command-restart s_command_restart
scenario database-outage s_database_outage
scenario backup-restore s_backup_restore

finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
digest=$(podman image inspect --format '{{.Digest}}' "$image" 2>/dev/null || true)
cpu=$(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo 2>/dev/null || true)
status=passed
[ -z "$failed" ] || status=failed
printf '%s\n' "${scenarios[@]}" | jq -s \
    --arg image "$image" --arg digest "$digest" --arg previous "$previous" --arg core "$core_version" \
    --arg started "$started_at" --arg finished "$finished_at" --arg status "$status" \
    --arg commit "$(git -C "$repo" rev-parse HEAD 2>/dev/null || true)" \
    --arg kernel "$(uname -sr)" --arg arch "$(uname -m)" --arg cpu "$cpu" --argjson cores "$(nproc)" \
    --arg memory "$(awk '/^MemTotal/ { print $2 " kB"; exit }' /proc/meminfo)" \
    --arg podman "$(podman --version)" \
    '{schemaVersion: "agentux-command-qualification.v1", status: $status,
      command: {image: $image, digest: $digest, previousImage: (if $previous == "" then null else $previous end)},
      node: {kind: "container", agentuxCore: $core, os: "Fedora 44", agents: "scripted (--fake-agents)"},
      qualificationCommit: $commit, startedAt: $started, finishedAt: $finished,
      host: {kernel: $kernel, arch: $arch, cpu: $cpu, cores: $cores, memory: $memory, podman: $podman},
      scenarios: .}' >"$results/qualification.json"

# Logs, without credentials: token shapes are redacted, and then no known
# secret may be left anywhere in the results.
cleanup
trap - EXIT
for f in "$work"/*.log; do
    [ -f "$f" ] || continue
    sed -E 's/(auxs1_|auxn1_|auxe1_|auxo1_|axl_)[A-Za-z0-9_-]+/\1[redacted]/g' "$f" >"$results/logs/$(basename "$f")"
done
leaked=""
for secret in "$work/admin-token" "$work/postgres-password"; do
    if [ -s "$secret" ] && grep -rqF -f "$secret" "$results"; then leaked="$leaked $(basename "$secret")"; fi
done
if grep -rqE '(auxs1_|auxn1_|auxe1_|auxo1_|axl_)[A-Za-z0-9-]{8,}' "$results"; then leaked="$leaked token"; fi
rm -rf "$work"
if [ -n "$leaked" ]; then
    rm -rf "$results/logs"
    echo "a credential reached the results ($leaked): logs removed, qualification failed" >&2
    exit 1
fi
jq -r '.scenarios[] | "\(.status)\t\(.name)\t\(.seconds // "-")s"' "$results/qualification.json"
[ "$status" = passed ]
