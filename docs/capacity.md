# Measured capacity

These are the limits Command has been measured to meet. Anything not in the
table was not measured and is **UNQUALIFIED**. Each release's own figures are
on its GitHub release (`benchmark.json`). This page holds the reference
measurement that `docs/production-readiness.md` links to (command#52).

## How it was measured

`qualification/benchmark.sh --profile ci` runs in CI after every published
image (`.github/workflows/qualify.yml`, job `benchmark`).
- **Deployment:** the image is deployed from the bundle: one host, one
  Command process and one PostgreSQL.
- **Workload:** `benchmarks/command_bench.py` drives it at concurrency 1, 4,
  16 and 64, with 400 requests per scenario at each level. Each level enrolls
  its own nodes and creates its own mission runs.
- **What is recorded:** throughput, p50/p95/p99, errors, Command's CPU and
  resident memory (read from `/proc`), and the database's growth.

**Criteria, fixed before measuring:**
- no failed request;
- p99 at most 2000 ms for node traffic (event ingestion, heartbeats) and
  1000 ms for everything else.

A level is qualified only when every scenario meets them.

**Reference measurement.** 2026-12-08, image
`ghcr.io/agentux-os/agentux-command:main` at
`sha256:7af708974b85973edaeafd29f5632abc28762e7728a21c19f8b84f4fda70850d`,
on a GitHub-hosted `ubuntu-24.04` runner:
- AMD EPYC 7763, 4 vCPUs, 15.6 GiB;
- Podman 4.9.3;
- PostgreSQL 16.16 with `shared_buffers` 128MB, the image default and
  untuned.

[CI run](https://github.com/agentux-os/agentux-command/actions/runs/47978072930).

## Qualified on that hardware: 16 concurrent clients per scenario

| Scenario | Throughput (req/s) | p99 (ms) |
|---|---|---|
| Event ingestion (`run.started` from 16 nodes) | 49 | 436 |
| Heartbeats (16 nodes) | 1294 | 25 |
| Office replay (`events?limit=1000`) | 163 | 138 |
| Office projection | 185 | 132 |
| Live stream, time to first byte | 386 | 66 |
| Mission transitions (pause) | 41 | 496 |

## Every level

| Concurrency | Ingestion | Heartbeats | Replay | Projection | Stream | Pause | Command CPU avg / max | RSS max |
|---|---|---|---|---|---|---|---|---|
| 1 | 90/s, p99 16 ms | 394/s, 4 ms | 196/s, 6 ms | 250/s, 6 ms | 231/s, 6 ms | 72/s, 17 ms | 57% / 88% | 27 MiB |
| 4 | 74/s, 65 ms | 1152/s, 6 ms | 159/s, 37 ms | 244/s, 28 ms | 360/s, 17 ms | 56/s, 89 ms | 128% / 228% | 47 MiB |
| 16 | 49/s, 436 ms | 1294/s, 25 ms | 163/s, 138 ms | 185/s, 132 ms | 386/s, 66 ms | 41/s, 496 ms | 125% / 274% | 128 MiB |
| 64 | 37/s, 1955 ms | 1264/s, 50 ms | 162/s, 468 ms | 119/s, 640 ms | 396/s, 190 ms | 32/s, 2203 ms | 120% / 279% | 328 MiB |

CPU is a percentage of one core. Level 64 is not qualified, because the p99
of mission transitions is 2.2 s. No level had a failed request.

## Findings

**Event ingestion is serialized.** Its throughput falls as clients are
added: 90/s with one client, 37/s with 64. Each event is written in a
transaction that also updates the projection, the aggregates and the
notification inbox. Plan for a sustained rate below about **50 events/s per
deployment**. Bursts queue as latency, not errors.

**Mission transitions** behave the same way, at about 40/s.

**Reads and heartbeats scale up to about 4 clients, then flatten.**
- Heartbeats: about 1.3k/s.
- Projection reads: about 250/s, down to 120/s at 64 clients.
- Replay: about 160/s.

**Overload: Command does not shed load.** At 256 clients:
- 1054 of 2048 ingestion requests timed out on the client (5 s);
- projection reads all succeeded, but with p99 3.6 s;
- Command answered no 429 and no 503, and `/readyz` stayed 200 throughout;
- it stayed running, its memory peaked at 306 MiB, and it was ready at once
  afterwards.

**The only overload signal today is latency.** Operators should alert on
request latency, not on readiness or error codes. Metrics and alerting are
tracked in [#50](https://github.com/agentux-os/agentux-command/issues/50),
rate limits in the threat model.

**Database growth:** 32–47 MiB per level, against about 10 MiB empty. Each
level wrote:
- 400 node events;
- 400 heartbeats;
- 400 mission runs created and paused, each with its events and projection
  updates.

The figures are a coarse database-wide delta, not per-table.

**Creating mission runs sometimes answered 409** ("try again"), 11 times in
1,600 runs, for runs that had been created, so a retry duplicated them.
Fixed in [#96](https://github.com/agentux-os/agentux-command/issues/96): the
start now answers with the created run, and the benchmark fails on any 409.

## Not measured (UNQUALIFIED)

- **Load:**
  - more than 64 concurrent clients, except the overload check;
  - more than one organization;
  - sustained load beyond a few minutes.
- **Data size:** event logs beyond about 3,000 events.
- **Connections:** nodes holding WebSocket command connections. The
  benchmark's nodes only post messages; staging qualification covers one
  connected node.
- **Other hardware or tuning:** tuned PostgreSQL, any other hardware, and
  aarch64.
- **Retention:** pruning and archive growth.

Run `qualification/benchmark.sh --profile full` on the target hardware to
measure more levels, or a longer run, before relying on figures beyond
these.
