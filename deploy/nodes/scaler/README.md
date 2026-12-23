# External `agentux-scaler` controller

Elastic autoscaling controller for ephemeral autonomous `agentux-node` workers, kept **outside** `agentux-command` so the control plane never holds container-runtime socket privileges ([ADR 0022](https://github.com/agentux-os/agentux/blob/main/docs/adr/0022-core-command-responsibility-boundary.md), [ADR 0027](https://github.com/agentux-os/agentux/blob/main/docs/adr/0027-command-single-host-production.md), [ADR 0032](https://github.com/agentux-os/agentux/blob/main/docs/adr/0032-workstation-iso-and-containerized-autonomous-nodes.md)).

## How it works

1. Reads one least-privilege org-scoped `node.enroll` service token from a `0400`/`0600` file (`SCALER_SERVICE_TOKEN_FILE`, passed to `curl --config -` over stdin).
2. Polls `GET /v1/organizations/<org>/capacity-queue` (using `node.enroll` alone — no `organization.read` required) for runs waiting specifically due to node saturation (`waitingReason == "capacity"`) and low-sensitivity `autonomousNodes` scheduling metadata (`nodeId`, `status`, `activeRuns`, `maxActiveRuns`, `ephemeral`).
3. On scale-up, calls `provision-node.sh --ephemeral` (or the `docker` driver) to mint single-use `auxe2_` ephemeral tokens and start workers with `AGENTUX_NODE_DRAIN_UNTIL_IDLE=1`.
4. On scale-down, stops idle workers cleanly (`SIGTERM` + drain-until-idle), revokes them synchronously via `POST /v1/nodes/<id>/revoke` (which auto-archives ephemeral nodes out of default `GET /v1/nodes` and `GET /v1/enrollments`), and removes spent enrollment secrets.

## Drivers

- `podman-quadlet` (default): provisions and manages `agentux-node@<name>.service` units.
- `docker`: launches read-only, cap-dropped `uid 10002` containers on `SCALER_DOCKER_NETWORK`; see [Docker](#docker).
- `dry-run`: logs planned scale-up/scale-down actions without touching containers or tokens.

## Docker

A node counts as started once it is connected to Command and can sandbox its agents. One that isn't within `SCALER_START_TIMEOUT_SECONDS` (120) is removed and revoked, its last log lines go to the scaler's log, and the next try waits for the cooldown.

**Each node has a volume of its own, removed with the node.** Work that was not pushed goes with it.

The agent sandbox (ADR 0024) needs three things Docker doesn't give by default:

- `/dev/net/tun`, for the sandbox's network.
- `systempaths=unconfined`: `/proc` and `/sys/firmware` without Docker's masks. The node still runs as `uid 10002` with no capabilities, so file permissions apply, but it can read more about the host than other containers.
- [`seccomp.json`](../seccomp.json): Docker's profile ([moby/profiles](https://github.com/moby/profiles) `9ee3204`, Apache-2.0) and one more rule, which allows the system calls that make user namespaces. Copy it next to the scaler and set `SCALER_SECCOMP_PROFILE`, unless you run the scaler from this directory. Never use `seccomp=unconfined`.

Where AppArmor is on (Ubuntu, Debian), Docker's `docker-default` profile also denies mounts, which the sandbox makes. The scaler then removes the node and says agents can't be sandboxed. Prefer Podman there; no AppArmor profile is provided.

`SCALER_POLICY_FILE` and `SCALER_CA_CERT` must be readable by `uid 10002`.

For Kubernetes/KEDA clusters, scrape `command_mission_runs_waiting{reason="capacity"}` (with a dedicated 32+ byte `AGENTUX_COMMAND_METRICS_TOKEN` over TLS) or poll `GET /v1/organizations/<org>/capacity-queue` from an external KEDA scaler.
