# Autonomous container nodes (`deploy/nodes/`)

Opt-in deployment bundles for running lightweight headless `agentux-node` containers alongside AgentUX Command (see [ADR 0032](https://github.com/agentux-os/agentux/blob/main/docs/adr/0032-workstation-iso-and-containerized-autonomous-nodes.md)).

These files stay **outside `deploy/quadlet/`** so `agentux-os`'s `profile-command` and workstation-only Command deployments remain unchanged.

> **Phase 1 evaluation scope (ADR 0024):** Until host-enforced egress allowlist filtering blocks `10.89.42.0/24`, RFC1918/ULA, link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`), and inter-node traffic, autonomous container nodes are for **trusted repositories / non-production evaluation**.

## Fleet modes

| Mode | How it runs |
|---|---|
| **`workstations`** (default) | Human-operated AgentUX OS / Linux workstations enroll via `aux node enroll`. Use `deploy/quadlet/` (or `compose.yaml` without a profile). |
| **`autonomous-containers`** | Headless `agentux-node` containers enroll via single-use `auxe2_` tokens provisioned with `provision-node.sh` (Quadlet) or explicit per-instance services in `compose.yaml --profile autonomous-nodes`. |
| **`hybrid`** | Both workstations and autonomous container nodes enroll in the same organization. |

## Quick start (Podman Quadlet)

Prerequisites on the host:
- Separate OS account / subuid range from `agentux-command` (`agentux-node` runs as `uid/gid 10002`, distinct from Command's `10001`).
- NTP/chrony synchronized (`-60 s` to `+360 s` tolerance for signed commands per ADR 0031).
- Command TLS enabled (`AGENTUX_COMMAND_TLS_CERT_FILE` / `_KEY_FILE`).

1. Install the network, template, policy, and config:

   ```sh
   install -d -m 0755 /etc/containers/systemd/agentux-nodes /var/lib/agentux/nodes
   install -m 0644 deploy/nodes/quadlet/agentux-nodes.network /etc/containers/systemd/agentux-nodes/
   install -m 0644 deploy/nodes/quadlet/agentux-node@.container /etc/containers/systemd/agentux-nodes/
   install -m 0644 deploy/nodes/node-policy.yaml /var/lib/agentux/nodes/node-policy.yaml
   install -m 0600 deploy/nodes/node.env.example /var/lib/agentux/nodes/node.env
   # Edit /var/lib/agentux/nodes/node.env (set AGENTUX_COMMAND_URL, etc.)
   ```

2. Connect nodes to Command's TLS endpoint without joining `agentux-command.network`:
   - **Single host:** copy `quadlet/agentux-command-nodes.conf.example` to `/etc/containers/systemd/agentux-command/agentux-command.container.d/20-nodes-network.conf`, ensure the TLS cert SAN includes the hostname, and block Command-initiated outbound connections on the `agentux-nodes` interface/subnet (allow only `ct state established,related` replies).
   - **Behind a proxy:** set `AGENTUX_COMMAND_NODE_URL` and pass TLS through by SNI (no TLS termination proxy before `/v1/enroll` or `/v1/protocol/*`).

3. Provision nodes using a `0400` file holding a least-privilege `node.enroll` service token:

   ```sh
   deploy/nodes/provision-node.sh \
     --org acme \
     --command-url https://command.example.invalid:8080 \
     --service-token-file /run/secrets/command-enroll-token \
     --trust-anchor "$(deploy/scripts/keys.sh anchor)" \
     --prefix worker --count 2
   ```

4. Mount per-org provider API keys and MCP secrets as `0400` files owned by `10002` into `/run/agentux-credentials` (never `type=env`), then reload and start:

   ```sh
   systemctl daemon-reload
   systemctl start agentux-node@worker-1.service agentux-node@worker-2.service
   ```

   Quadlet generates these units, so `systemctl enable` refuses them. A node with a drop-in starts at boot; to stop that, remove its drop-in directory.

5. After first boot enrolls successfully, remove the spent single-use enrollment secret(s) and `Secret=` line from each drop-in.

## Quick start (Compose)

```sh
# Workstations only:
podman compose -f deploy/nodes/compose.yaml up -d

# With autonomous container nodes (one explicit service, token, and volume per node):
podman compose -f deploy/nodes/compose.yaml --profile autonomous-nodes up -d
```

With Docker Engine, replace `unmask=/proc/*` in the node service with the two lines below it. See [Docker Engine](scaler/README.md#docker-engine) for what they allow, and for AppArmor.

Do **not** use `--scale agentux-node=N` with a shared token or volume — enrollment tokens are single-use and each worker requires its own persistent `/var/lib/agentux-node` volume.

## Phase 3: egress allowlist, ephemeral nodes, capacity queue, and external scaler

- **Host-enforced egress allowlist (`egress-nodes.sh`):** installs the atomic `inet agentux_nodes_egress` nftables table allowing only Command's HTTPS port, optional DNS forwarder, and TCP 443 to hosts/CIDRs in `nodes-egress.conf.example`, while dropping `10.89.42.0/24`, inter-node traffic, RFC1918/CGNAT, and link-local/cloud metadata (`169.254.0.0/16`, `100.100.100.200/32`, `fe80::/10`, `fc00::/7`, `fd00:ec2::254`). Schedule with `systemd/agentux-nodes-egress.{service,timer}`. For dual-home Command hosts, set `COMMAND_NODES_IP` when running `deploy/scripts/egress.sh`.
- **Ephemeral nodes (`--ephemeral`):** `provision-node.sh --ephemeral` issues tokens with `ephemeral: true` and enables `AGENTUX_NODE_DRAIN_UNTIL_IDLE=1`. When revoked, ephemeral nodes are evicted from active registry and hidden from `GET /v1/nodes` and `GET /v1/enrollments` unless `?includeArchived=true` is passed (audit logs and revocation records remain intact).
- **Capacity-waiting queue API:** `GET /v1/organizations/<org>/capacity-queue` (authorized with `organization.read` or `node.enroll`) reports runs waiting specifically due to node saturation (`waitingReason == "capacity"`), grouped by `(nodeKind, harnesses)`, alongside connected capacity summaries.
- **External autoscaler (`scaler/`):** see [`scaler/README.md`](scaler/README.md) for the out-of-process `agentux-scaler.sh` controller (`podman-quadlet`, `docker`, and `dry-run` drivers).

## Security reminders

- Keep `agents.isolation: required` and `catalog.apply: confirm` in `node-policy.yaml`; `isolation.agents.mode: none` is prohibited in persistent multi-run containers.
- Never mount the host Podman/Docker socket or pass `--privileged`, `seccomp=unconfined`, or `label=disable`.
- Use a **combined** CA bundle (public roots + org CA) via `SSL_CERT_FILE` for non-root containers.
- Set `AGENTUX_NODE_KIND=autonomous_container` and `AGENTUX_NODE_MAX_ACTIVE_RUNS` (default `2`) so Command keeps the missions it places on a node within its limit and supports `node_requirements.node_kind` in hybrid fleets. Runs started on the node itself, or with a direct `run.start` command, count but are not held back.
- Restrict allowed git remotes with `repository_allowlist` in `node-policy.yaml`.
- Command rate-limits unauthenticated `POST /v1/enroll` per IP (default `30/min`, configurable via `AGENTUX_COMMAND_ENROLL_RATE_LIMIT_PER_MINUTE`).
- For multi-organization deployments, create one network per organization (`agentux-nodes-<org>.network`) and never reuse a persistent volume across organizations without wiping it.
- To re-provision an existing node name, revoke it in Command first (`POST /v1/nodes/<id>/revoke`).
- Containers stopped past the 30-day mTLS certificate lifetime lose renewal capability and must be revoked and re-enrolled.
