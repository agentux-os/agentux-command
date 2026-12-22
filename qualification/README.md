# Staging qualification

`staging.sh` qualifies a Command release the way it is deployed. It runs the
published image and PostgreSQL from this repository's bundle, with a real
AgentUX node, through missions and injected faults (command#54). It runs on
every published image in CI (`.github/workflows/qualify.yml`).

**A release is qualified for production only when its GitHub release
carries `qualification.json` with `"status": "passed"`.** A failed or
missing qualification blocks it.

## What is deployed

**Command.** The bundle's own Quadlet files, translated by Podman's
`quadlet` generator:
- `agentux-command.container`, `agentux-command-postgres.container`, the
  volume and the network;
- the env file from `deploy/config/command.env.example`;
- the PostgreSQL password as a Podman secret.

Only the image line is changed, to the image under test, and the env file's
path. systemd is not used: the generated `podman run` lines are started
directly, so restarts and outages are injected by stopping and starting
containers. The first operator token is issued with `agentux-command token
issue`, as `deploy/README.md` says. NATS is not started: Command does not
use it yet.

**The node is a container, not a VM.** It is Fedora 44 with the released
agentux-core RPM (`agentuxd`, `aux`, the gateway), installed after checking
the RPM's signature with the release's key (`node/Containerfile`).
- **Why not a VM:** this is the software an AgentUX OS machine runs. A VM
  booted from the OS image would add the image build and minutes per run,
  and nothing Command can observe. The OS image has its own tests.
- **Agents:** Core's scripted agents (`--fake-agents`). No model
  credentials are used, and nothing is billed.

**How the node enrolls and works.**
- It enrolls with a single-use token from `POST /v1/enrollment-tokens`,
  passed as a Podman secret, and keeps its identity and outbox in a volume
  across restarts.
- Its policy lets Command start runs. Its project is a local repository
  whose origin is the URL missions name.
- It uses the host network, so it reaches Command at `http://127.0.0.1:8080`.
  The gateway accepts plain HTTP only to the same machine.

**The organization** (`organization.json`) has one mission: an agent step
on the node, an approval gate, and an action. The gate's policy is not
`human-required`, because there is no OIDC provider here, so the staging
operator's service token can pass it. `tests/end_to_end.rs` covers human
gates.

## Scenarios

| Scenario | What is checked |
|---|---|
| `deploy` (or `deploy-previous`) | The bundle comes up: `/readyz` and `/livez`, token issue, the organization published |
| `enroll` | The node enrolls, connects and advertises its capabilities |
| `mission` (or `mission-on-previous`) | A mission runs to completion: `run.start` reaches the node, its plan approval is decided from Command and delivered (`request.resolve`), the gate is passed |
| `upgrade` (with `--previous-image`) | The candidate replaces the previous release on the same database: `agentux-command check` passes, completed runs are kept, the node reconnects by itself, a new mission completes |
| `node-restart` | The node is killed (SIGKILL) while its run waits, then started: it reconnects with the same identity, the decision reaches it, the mission completes |
| `command-restart` | Command is stopped and started while a run waits. The run, its approval and the node's connection come back. Deciding the gate again with the same idempotency key records a single `approval.resolved` |
| `database-outage` | PostgreSQL stops while the node works. Command stays live (`/livez` 200) but unready (`/readyz` 503). After recovery, the node's delayed events arrive and the mission completes |
| `backup-restore` | `deploy/scripts/backup.sh`, then `restore.sh` over the running deployment. `agentux-command check` passes, the event log is the same, the node reconnects and a mission completes |

After every mission, the event log must hold each `eventId` once, despite
retries and replays. Scenarios run in order. After a failure, the rest are
recorded as `not_run`.

## Results

`DIR/results/qualification.json` (`agentux-command-qualification.v1`)
records:
- the image and its digest, the previous image, the Core version;
- the commit of this script;
- the host: kernel, CPU, cores, memory, Podman;
- each scenario's status, duration and, on failure, the error.

`DIR/results/logs` keeps the Command, PostgreSQL, gateway and `agentuxd`
logs.

**Secrets.**
- Token-shaped strings are redacted.
- The run fails, and drops the logs, if the operator token, the database
  password or any token is still found in the results.
- The working directory, with the dump and the secrets, is deleted.
- The organization is synthetic: no tenant data exists here.

In CI:
- every run keeps its results as an artifact for 90 days;
- a release tag's run attaches `qualification.json` and the logs to the
  GitHub release, where they stay.

## Running it

It needs Podman with `quadlet`, curl, jq and python3.

**Use a dedicated machine or runner.** The script uses the bundle's own
names (`agentux-command`, `agentux-command-postgres`, port 8080). It refuses
to start if any of them exists, and removes what it created when it ends.

```sh
qualification/staging.sh --image ghcr.io/agentux-os/agentux-command:0.4.1 \
  --previous-image ghcr.io/agentux-os/agentux-command:0.4.0 \
  --core-version 0.5.6 --out /tmp/qualification
```

Without `--core-version`, it uses agentux-core's latest release.

# Capacity benchmark

`benchmark.sh` deploys an image from the bundle, as `staging.sh` does, and
measures it with `benchmarks/command_bench.py` (command#52).
- **Workload:** event ingestion, heartbeats, Office replay, projection and
  live-stream reads, and mission transitions.
- **Levels:** run at a ladder of concurrency levels. Each level enrolls its
  own nodes (`POST /v1/enroll`) and creates its own mission runs.
- **Measured:** throughput, p50/p95/p99, errors, Command's CPU and memory
  (read from `/proc` for its host PID), and database growth.

**Criteria, fixed in the script before measuring:**
- **Levels:** no failed request, and p99 at most 2 s for node traffic and
  1 s otherwise. The highest level that meets them is recorded as
  `qualified`.
- **Overload:** far more concurrency than the ladder. Command must stay
  running, stay under 1 GiB resident and be ready again within 60 s.

**Profiles:**
- `ci` runs levels 1, 4, 16 and 64, 400 requests each, and an overload of
  256. It takes about 5 minutes.
- `full` runs 1 to 128 with 2,000 requests each, and an overload of 512,
  for dedicated target hardware.
- The benchmark's temporary deployment sets the enrollment limit to 600 per
  minute because all synthetic nodes enroll from the same host address. The
  override applies only to this benchmark process; staging and production
  keep the server default.

**Results.** `DIR/results/benchmark.json` (`agentux-command-benchmark.v1`)
records:
- the image and its digest;
- the host, including the PostgreSQL version and `shared_buffers`;
- every level, the overload and the qualified level;
- the harness's raw reports, in `raw/`.

**Comparison with `--baseline`.** `benchmarks/compare.py` compares the
results with an earlier run, level by level. It fails on a regression
measured on the same hardware, and only reports one measured on other
hardware.

**In CI.** The `benchmark` job of `.github/workflows/qualify.yml` runs the
`ci` profile after the staging qualification:
- it compares with the previous release's `benchmark.json`;
- it writes the table to the job summary;
- on a release tag, it attaches the results to the GitHub release.

[docs/capacity.md](../docs/capacity.md) has the reference measurement and
what it found.

```sh
qualification/benchmark.sh --image ghcr.io/agentux-os/agentux-command:0.4.1 \
  --profile full --baseline previous/benchmark.json --out /tmp/benchmark
```
