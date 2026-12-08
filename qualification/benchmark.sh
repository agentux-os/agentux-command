#!/usr/bin/env bash
# Capacity benchmark of an AgentUX Command release (command#52).
#
#   qualification/benchmark.sh --image IMAGE [--profile ci|full]
#                              [--baseline BENCHMARK.json] [--out DIR]
#
# Deploys the image from the bundle as staging.sh does, then drives
# benchmarks/command_bench.py at a ladder of concurrency levels against it:
# event ingestion, heartbeats, Office replay, projection and live-stream
# reads, and concurrent mission transitions. Each level enrolls its own nodes
# and creates its own mission runs. At each level it records throughput,
# p50/p95/p99, errors, Command's CPU and memory (read from /proc on the host)
# and the database's growth. An overload step then offers far more
# concurrency than the ladder and checks that Command stays up, its memory
# stays bounded, and that it is ready again shortly after.
#
# Writes DIR/results/benchmark.json (agentux-command-benchmark.v1): the
# inputs, the host, every level, the overload, the highest level that met the
# criteria below, and, with --baseline, the comparison (benchmarks/compare.py).
# Exits nonzero when the overload check fails, or when a level the baseline
# met regressed on the same hardware.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
image="" profile=ci baseline="" out="$PWD/benchmark-out"
while [ $# -gt 0 ]; do
    case $1 in
        --image) image=$2; shift 2 ;;
        --profile) profile=$2; shift 2 ;;
        --baseline) baseline=$2; shift 2 ;;
        --out) out=$2; shift 2 ;;
        *) echo "unknown argument $1" >&2; exit 2 ;;
    esac
done
[ -n "$image" ] || { echo "usage: benchmark.sh --image IMAGE [--profile ci|full] [--baseline FILE] [--out DIR]" >&2; exit 2; }
case $profile in
    # Levels of concurrency, requests per scenario at each, and the overload.
    ci) ladder="1 4 16 64" requests=400 overload=256 overload_requests=2048 ;;
    full) ladder="1 2 4 8 16 32 64 128" requests=2000 overload=512 overload_requests=10000 ;;
    *) echo "profile must be ci or full" >&2; exit 2 ;;
esac

# The criteria a level must meet, fixed before measuring: no failed request,
# and p99 within these bounds (ms) for every scenario.
p99_api_ms=1000
p99_ingest_ms=2000
# The overload must leave Command running, ready again within this many
# seconds, and below this resident memory (bytes) throughout.
overload_ready_seconds=60
overload_rss_bound=$((1024 * 1024 * 1024))

work="$out/work" results="$out/results"
mkdir -p "$work" "$results/raw"
chmod 700 "$work"
url=http://127.0.0.1:8080
org=bench-org
sampler=""
# shellcheck source=qualification/lib.sh
. "$repo/qualification/lib.sh"
refuse_existing

cleanup() {
    [ -z "$sampler" ] || kill "$sampler" 2>/dev/null || true
    remove_bundle
}
trap cleanup EXIT

db_bytes() {
    podman exec agentux-command-postgres psql -XAtq -U agentux -d agentux -c "SELECT pg_database_size(current_database())"
}

# Command is the container's PID 1; its host PID's /proc gives CPU ticks
# and resident memory without any agent in the container.
command_pid() { podman inspect --format '{{.State.Pid}}' agentux-command; }
sample_process() {
    local pid=$1 file=$2 ticks rss
    : >"$file"
    while [ -r "/proc/$pid/stat" ]; do
        ticks=$(awk '{ print $14 + $15 }' "/proc/$pid/stat" 2>/dev/null) || break
        rss=$(awk '/^VmRSS/ { print $2 * 1024 }' "/proc/$pid/status" 2>/dev/null) || break
        printf '%s %s %s %s\n' "$(date +%s.%N)" "$ticks" "$rss" "$(http_status /readyz)" >>"$file"
        sleep 0.5
    done
}
# CPU % (of one core) on average and at most, and RSS at most, from samples.
process_summary() {
    awk -v hz="$(getconf CLK_TCK)" '
        NR > 1 { dt = $1 - t; if (dt > 0) { c = ($2 - k) / hz / dt * 100; sum += c * dt; total += dt; if (c > cmax) cmax = c } }
        { t = $1; k = $2; if ($3 > rss) rss = $3; if ($4 != 200) unready++ }
        END { printf "{\"cpuPercentAverage\": %.1f, \"cpuPercentMax\": %.1f, \"rssBytesMax\": %d, \"samples\": %d, \"unreadySamples\": %d}\n",
              (total ? sum / total : 0), cmax, rss, NR, unready }' "$1"
}

# COUNT nodes for this level, one enrollment each; credentials in FILE.
enroll_nodes() {
    local count=$1 prefix=$2 file=$3 i token tokens
    : >"$file"
    api POST /v1/enrollment-tokens "{\"organizationId\":\"$org\",\"count\":$count}"
    expect "200 201" "enrollment tokens"
    tokens=$body
    for i in $(seq 1 "$count"); do
        token=$(jq -r ".tokens[$((i - 1))].token" <<<"$tokens")
        api POST /v1/enroll "{\"token\":\"$token\",\"nodeName\":\"$prefix-$i\"}"
        expect "200 201" "enrolling $prefix-$i"
        [ "$(jq -r .nodeId <<<"$body")" = "$prefix-$i" ] || { echo "enrolled as $(jq -r .nodeId <<<"$body"), not $prefix-$i" >&2; return 1; }
        jq -r .nodeSecret <<<"$body" >>"$file"
    done
}

# COUNT queued mission runs (no node is connected); their ids in FILE.
create_runs() {
    local count=$1 file=$2
    : >"$file"
    for _ in $(seq 1 "$count"); do
        # 409 "the run changed meanwhile; try again": Command asks to retry.
        for attempt in 1 2 3 4 5; do
            api POST "/v1/organizations/$org/runs" '{"missionId":"ship","repository":"https://example.invalid/acme/app.git","prompt":"benchmark"}'
            [ "$code" = 409 ] || break
            echo conflict >>"$work/run-conflicts"
            sleep "0.$attempt"
        done
        expect 201 "creating a mission run"
        jq -r .runId <<<"$body" >>"$file"
    done
}

# Runs the harness on CONFIG with the node credentials of FILE, sampling
# Command meanwhile; writes REPORT and SAMPLES.
harness() {
    local config=$1 nodes=$2 report=$3 samples=$4 pid
    pid=$(command_pid)
    sample_process "$pid" "$samples" &
    sampler=$!
    (
        i=0
        while read -r secret; do
            i=$((i + 1))
            export "BENCH_NODE_TOKEN_$i=$secret"
        done <"$nodes"
        export BENCH_OPERATOR_TOKEN="$admin"
        python3 "$repo/benchmarks/command_bench.py" --config "$config" --output "$report"
    ) || true
    kill "$sampler" 2>/dev/null || true
    wait "$sampler" 2>/dev/null || true
    sampler=""
}

# The workload of one level: node traffic, then reads, in the order the
# harness's README gives.
level_config() {
    local c=$1 n=$2 prefix=$3 timeout=${4:-10}
    jq -n --arg prefix "$prefix" --arg org "$org" --arg digest "$digest" \
        --argjson c "$c" --argjson n "$n" --argjson timeout "$timeout" '{
      base_url: "http://127.0.0.1:8080", command_image_digest: $digest,
      topology: "one host, one Command process, one PostgreSQL instance (the bundle)",
      requests: $n, concurrency: $c, timeout_seconds: $timeout, max_duration_seconds: 1800,
      scenarios: [
        {name: "event_ingestion", method: "POST", path: "/v1/protocol/messages", token_env: "BENCH_NODE_TOKEN_{lane}",
         json: {jsonrpc: "2.0", method: "run.started", params: {protocolVersion: "v1", organizationId: $org,
           nodeId: ($prefix + "-{lane}"), messageId: ($prefix + "-event-{index}"), eventId: ($prefix + "-event-{index}"),
           sequence: "{lane_sequence}", occurredAt: "2026-12-08T12:00:00Z", runId: ($prefix + "-run-{index}")}}},
        {name: "heartbeats", method: "POST", path: "/v1/protocol/messages", token_env: "BENCH_NODE_TOKEN_{lane}",
         json: {jsonrpc: "2.0", method: "node.heartbeat", params: {protocolVersion: "v1", organizationId: $org,
           nodeId: ($prefix + "-{lane}"), messageId: ($prefix + "-heartbeat-{index}"), occurredAt: "2026-12-08T12:00:00Z",
           status: "ready", capacity: {benchmark: true}}}},
        {name: "office_replay", path: ("/v1/organizations/" + $org + "/events?limit=1000"), token_env: "BENCH_OPERATOR_TOKEN"},
        {name: "office_projection", path: ("/v1/office/projection?organizationId=" + $org), token_env: "BENCH_OPERATOR_TOKEN"},
        {name: "office_live_stream_first_byte", path: ("/v1/organizations/" + $org + "/events/stream?after=0"),
         token_env: "BENCH_OPERATOR_TOKEN", read_first_byte: true}
      ]}'
}

transition_config() {
    local c=$1 n=$2 runs=$3
    jq -n --arg org "$org" --arg digest "$digest" --argjson c "$c" --argjson n "$n" --rawfile runs "$runs" '{
      base_url: "http://127.0.0.1:8080", command_image_digest: $digest, requests: $n, concurrency: $c,
      timeout_seconds: 10, max_duration_seconds: 1800,
      scenarios: [{name: "mission_transition_pause", method: "POST",
        path: ("/v1/organizations/" + $org + "/runs/{value:run}/pause"), token_env: "BENCH_OPERATOR_TOKEN",
        values: {run: ($runs | split("\n") | map(select(length > 0)))}}]}'
}

# Harness reports' scenarios, as compare.py reads them.
scenario_rows() {
    jq -s '[.[].scenarios[] | {name, requests, successes, errors, throughput: .throughput_requests_per_second,
        p50: .latency_percentiles_ms.p50, p95: .latency_percentiles_ms.p95, p99: .latency_percentiles_ms.p99,
        statusCounts: .http_status_counts, errorSamples: .error_samples[:5],
        incomplete: .stopped_due_to_duration}]' "$@"
}

log "deploying $image"
podman pull -q "$image" >/dev/null
digest=$(podman image inspect --format '{{.Digest}}' "$image")
deploy_bundle "$image" "$org"
publish_organization "$org"
started_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)

levels=()
for c in $ladder; do
    log "level: concurrency $c, $requests requests per scenario"
    before=$(db_bytes)
    enroll_nodes "$c" "b$c" "$work/nodes-$c"
    level_config "$c" "$requests" "b$c" >"$work/level-$c.json"
    harness "$work/level-$c.json" "$work/nodes-$c" "$results/raw/level-$c.json" "$work/samples-$c"
    process=$(process_summary "$work/samples-$c")
    create_runs "$requests" "$work/runs-$c"
    transition_config "$c" "$requests" "$work/runs-$c" >"$work/transitions-$c.json"
    harness "$work/transitions-$c.json" "$work/nodes-$c" "$results/raw/transitions-$c.json" "$work/samples-t$c"
    after=$(db_bytes)
    for report in "$results/raw/level-$c.json" "$results/raw/transitions-$c.json"; do
        [ -s "$report" ] || { echo "the harness wrote no report $report" >&2; exit 1; }
    done
    rows=$(scenario_rows "$results/raw/level-$c.json" "$results/raw/transitions-$c.json")
    levels+=("$(jq -n --argjson c "$c" --argjson n "$requests" --argjson before "$before" --argjson after "$after" \
        --argjson process "$process" --argjson rows "$rows" \
        '{concurrency: $c, requestsPerScenario: $n, scenarios: $rows, command: $process,
          database: {bytesBefore: $before, bytesAfter: $after, growthBytes: ($after - $before)}}')")
    log "level $c: $(jq -r '[.[] | "\(.name) \(.throughput)/s p95 \(.p95)ms errors \(.errors)"] | join("; ")' <<<"$rows")"
done

log "overload: concurrency $overload, $overload_requests requests"
enroll_nodes "$overload" ov "$work/nodes-ov"
level_config "$overload" "$overload_requests" ov 5 \
    | jq '.scenarios |= map(select(.name == "event_ingestion" or .name == "office_projection"))' >"$work/overload.json"
started_before=$(podman inspect --format '{{.State.StartedAt}}' agentux-command)
harness "$work/overload.json" "$work/nodes-ov" "$results/raw/overload.json" "$work/samples-ov"
during=$(process_summary "$work/samples-ov")
recovered=-1
for second in $(seq 0 "$overload_ready_seconds"); do
    if ready; then recovered=$second; break; fi
    sleep 1
done
running=$(podman inspect --format '{{.State.Running}}' agentux-command 2>/dev/null || echo false)
restarted=false
[ "$(podman inspect --format '{{.State.StartedAt}}' agentux-command 2>/dev/null)" = "$started_before" ] || restarted=true
overload_ok=true
reasons=()
if [ "$running" != true ] || [ "$restarted" = true ]; then overload_ok=false; reasons+=("Command exited or restarted"); fi
if [ "$recovered" -lt 0 ]; then overload_ok=false; reasons+=("not ready within ${overload_ready_seconds}s"); fi
if [ "$(jq .rssBytesMax <<<"$during")" -gt "$overload_rss_bound" ]; then overload_ok=false; reasons+=("resident memory above the bound"); fi
[ -s "$results/raw/overload.json" ] || { echo "the harness wrote no overload report" >&2; exit 1; }
overload_json=$(jq -n --argjson c "$overload" --argjson n "$overload_requests" --argjson during "$during" \
    --argjson recovered "$recovered" --argjson ok "$overload_ok" --argjson bound "$overload_rss_bound" \
    --arg running "$running" --arg restarted "$restarted" --argjson rows "$(scenario_rows "$results/raw/overload.json")" \
    '{concurrency: $c, requestsPerScenario: $n, scenarios: $rows, command: $during,
      readyAgainAfterSeconds: (if $recovered < 0 then null else $recovered end),
      stayedRunning: ($running == "true" and $restarted == "false"), rssBoundBytes: $bound,
      passed: $ok, failures: $ARGS.positional}' --args "${reasons[@]}")

finished_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cpu=$(awk -F': ' '/^model name/ { print $2; exit }' /proc/cpuinfo 2>/dev/null || true)
printf '%s\n' "${levels[@]}" | jq -s \
    --arg image "$image" --arg digest "$digest" --arg profile "$profile" \
    --arg started "$started_at" --arg finished "$finished_at" \
    --arg commit "$(git -C "$repo" rev-parse HEAD 2>/dev/null || true)" \
    --arg kernel "$(uname -sr)" --arg arch "$(uname -m)" --arg cpu "$cpu" --argjson cores "$(nproc)" \
    --arg memory "$(awk '/^MemTotal/ { printf "%.1f GiB", $2 / 1048576; exit }' /proc/meminfo)" \
    --arg podman "$(podman --version)" \
    --arg postgres "$(podman exec agentux-command-postgres psql -XAtq -U agentux -d agentux -c 'SHOW server_version')" \
    --arg shared "$(podman exec agentux-command-postgres psql -XAtq -U agentux -d agentux -c 'SHOW shared_buffers')" \
    --argjson conflicts "$(cat "$work/run-conflicts" 2>/dev/null | wc -l)" \
    --argjson overload "$overload_json" --argjson api "$p99_api_ms" --argjson ingest "$p99_ingest_ms" '
    def met: all(.scenarios[]; .errors == 0 and (.incomplete | not)
        and (.p99 != null) and .p99 <= (if .name == "event_ingestion" or .name == "heartbeats" then $ingest else $api end));
    {schemaVersion: "agentux-command-benchmark.v1", profile: $profile,
     command: {image: $image, digest: $digest},
     topology: "one host, one Command process, one PostgreSQL instance (the bundle)",
     benchmarkCommit: $commit, startedAt: $started, finishedAt: $finished,
     host: {kernel: $kernel, arch: $arch, cpu: $cpu, cores: $cores, memory: $memory, podman: $podman,
            postgres: $postgres, sharedBuffers: $shared},
     criteria: {errors: 0, p99IngestMs: $ingest, p99ApiMs: $api},
     runCreateConflicts: $conflicts,
     steps: .,
     qualified: ([.[] | select(met)] | last | if . == null then null else
        {concurrency, throughput: (.scenarios | map({key: .name, value: .throughput}) | from_entries)} end),
     overload: $overload}' >"$results/benchmark.json"

status=0
if [ -n "$baseline" ]; then
    python3 "$repo/benchmarks/compare.py" "$baseline" "$results/benchmark.json" --json "$results/comparison.json" \
        --fail-on-regression >"$results/comparison.md" || status=1
    cat "$results/comparison.md"
fi
[ "$overload_ok" = true ] || { echo "overload: ${reasons[*]}" >&2; status=1; }
jq -r '"qualified on this host: concurrency \(.qualified.concurrency // "none")",
       (.steps[] | "level \(.concurrency): " + ([.scenarios[] | "\(.name) \(.throughput)/s p99 \(.p99)ms"] | join(", "))),
       "overload: \(if .overload.passed then "passed" else "FAILED" end), ready again after \(.overload.readyAgainAfterSeconds)s, rss max \(.overload.command.rssBytesMax / 1048576 | floor) MiB"' \
    "$results/benchmark.json"
cleanup
trap - EXIT
rm -rf "$work"
exit $status
