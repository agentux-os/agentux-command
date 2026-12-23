# External `agentux-scaler` controller

Elastic autoscaling controller for ephemeral autonomous `agentux-node` workers, kept **outside** `agentux-command` so the control plane never holds container-runtime socket privileges ([ADR 0022](https://github.com/agentux-os/agentux/blob/main/docs/adr/0022-core-command-responsibility-boundary.md), [ADR 0027](https://github.com/agentux-os/agentux/blob/main/docs/adr/0027-command-single-host-production.md), [ADR 0032](https://github.com/agentux-os/agentux/blob/main/docs/adr/0032-workstation-iso-and-containerized-autonomous-nodes.md)).

## How it works

1. Reads one least-privilege org-scoped `node.enroll` service token from a `0400`/`0600` file (`SCALER_SERVICE_TOKEN_FILE`, passed to `curl --config -` over stdin).
2. Polls `GET /v1/organizations/<org>/capacity-queue` (using `node.enroll` alone — no `organization.read` required) for runs waiting specifically due to node saturation (`waitingReason == "capacity"`) and low-sensitivity `autonomousNodes` scheduling metadata (`nodeId`, `status`, `activeRuns`, `maxActiveRuns`, `ephemeral`).
3. On scale-up, calls `provision-node.sh --ephemeral` (or the `docker` driver) to mint single-use `auxe2_` ephemeral tokens and start workers with `AGENTUX_NODE_DRAIN_UNTIL_IDLE=1`.
4. On scale-down, stops idle workers cleanly (`SIGTERM` + drain-until-idle), revokes them synchronously via `POST /v1/nodes/<id>/revoke` (which auto-archives ephemeral nodes out of default `GET /v1/nodes` and `GET /v1/enrollments`), and removes spent enrollment secrets.

## Drivers

- `podman-quadlet` (default): provisions and manages `agentux-node@<name>.service` units.
- `docker`: launches read-only, cap-dropped `uid 10002` containers on `SCALER_DOCKER_NETWORK` with a per-node volume (`agentux-node-<name>:/var/lib/agentux-node`), `/dev/net/tun`, and sandbox procfs access (`unmask=/proc/*` + `docker secret` `0400` owned by `10002` on Podman-backed shims; `systempaths=unconfined` + `chown 10002:10002` `0400` token file on Docker Engine, with optional `SCALER_DOCKER_SECCOMP_PROFILE`). Waits up to `SCALER_START_TIMEOUT_SECONDS` (default `30`) for the node to report `status == "online"` in `capacity-queue` before deleting the spent enrollment token and counting the start as succeeded; cleans up failed containers, volumes, and secrets on error or scale-down.
- `dry-run`: logs planned scale-up/scale-down actions without touching containers or tokens.

For Kubernetes/KEDA clusters, scrape `command_mission_runs_waiting{reason="capacity"}` (with a dedicated 32+ byte `AGENTUX_COMMAND_METRICS_TOKEN` over TLS) or poll `GET /v1/organizations/<org>/capacity-queue` from an external KEDA scaler.
