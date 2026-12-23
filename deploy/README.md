# AgentUX Command server bundle

For the supported production topology target, assumptions, Command/operator
responsibility split, unqualified objectives, and release gates, see the
[production readiness profile v1.0](../docs/production-readiness.md). The
bundle is a single-host deployment; its existence does not qualify availability
or capacity.

This directory contains the optional `command-server` profile bundle. It is
container-only: PostgreSQL, NATS and the Command service run
as rootless Podman Quadlets. No host RPM installation or mutable `/usr` change
is required.

## Bootstrap on AgentUX OS

The OS profile manager creates `/var/lib/agentux/command`. An operator then:

1. copies `config/command.env.example` to
   `/var/lib/agentux/command/command.env` and replaces every placeholder;
2. creates the Podman secret named in the Quadlet files (the PostgreSQL
   password secret is shared with the Command service as `PGPASSWORD`);
3. copies the Quadlet files (the `.container`, `.volume` and `.network`
   units) to `/etc/containers/systemd/`;
4. pins the Command image by digest in a local drop-in or release update;
5. runs `systemctl daemon-reload` and enables the units in dependency order;
6. issues the first administrator's service token (shown once; keep it in the
   operators' secret store). This token is for CLI and automation use; web
   operators sign in separately through the configured OIDC provider:

   ```sh
   podman exec agentux-command agentux-command token issue \
     --organization <org> --name admin \
     --capabilities auth.admin,organization.read,node.enroll,node.command,approval.decide
   ```

   Further tokens come from `POST /v1/service-tokens`. The PostgreSQL server
   refuses demo tokens and open-node mode by default. Their insecure switches
   are accepted only with `AGENTUX_COMMAND_DEVELOPMENT_MODE=1`, a literal
   loopback bind, and no configured public URL or OIDC provider; do not set
   these development options in a deployment.

### TLS

Nodes and browsers reach Command over HTTPS. Command can serve it itself, or
sit behind a TLS terminator:

- **Command serves HTTPS** when `AGENTUX_COMMAND_TLS_CERT_FILE` and
  `AGENTUX_COMMAND_TLS_KEY_FILE` name a PEM certificate chain and key
  (mounted read-only, for example with a Quadlet drop-in `Volume=`). It offers
  the hybrid post-quantum key exchange **X25519MLKEM768** first, then X25519
  and the NIST curves, and reads the files again when they change, so a
  renewal (ACME, OpenBao `pki`, the organization's CA) needs no restart.
- **Behind a terminator**, Command serves plain HTTP on the bundle's network.
  Use one that offers X25519MLKEM768 (OpenSSL 3.5 or later, rustls with
  `aws-lc-rs`, Go 1.24 or later), or the key exchange falls back to classical
  only: traffic recorded today could be decrypted later with a quantum
  computer.

AgentUX nodes (from the agentux-core release with [agentux-core#157](https://github.com/agentux-os/agentux-core/pull/157)) offer X25519MLKEM768 first and
trust the system's certificate authorities, so a certificate from the
organization's own CA works once that CA is in the node's system store.
Command's own outbound connections (A2A peers, the events webhook, OIDC,
notification channels) offer it too, and trust the container's system store.

The health check tries HTTPS, then HTTP, so it works either way.

For interactive web access, configure the canonical HTTPS
`AGENTUX_COMMAND_PUBLIC_URL`, OIDC issuer, client, and role map in
`command.env.example`. The published image includes the version-pinned Office
and Console bundles and serves them at `/office/` and `/console/` on the same
origin. Office 0.1.1 and Console 0.1.6 are pinned with their SHA-256 in the Command
`Containerfile`.
Each browser session is attributed to the signed-in operator and checked
against that operator's organization capabilities; do not share a service
token with web visitors.

Example secret setup (values must come from an operator-managed secret store):

```sh
printf '%s' "$POSTGRES_PASSWORD" | podman secret create agentux-command-postgres-password -
```

Do not commit the resulting env file, secrets or generated Quadlet drop-ins.

### Command's keys

Command signs the commands it sends to nodes (agentux-protocol ADR 0022) and
issues the nodes' client certificates (agentux ADR 0031) with keys made once,
on this host, by `deploy/scripts/keys.sh`:

```sh
deploy/scripts/keys.sh init /root/agentux-command-keys.sealed.json
```

It creates a node CA (ECDSA P-256, ten years) and a command-signing key
(Ed25519) inside Command's image, with no network, and keeps them as the
Podman secrets `agentux-command-node-ca-key`,
`agentux-command-node-ca-certificate` and `agentux-command-signing-key`. It
writes a copy sealed with a passphrase (PBKDF2-SHA256, AES-256-GCM) before it
creates any secret, and prints the trust anchor: the SHA-256 that `auxe2_`
enrollment tokens carry.

- Keep the sealed copy and its passphrase with the host's other secrets, not
  with the database backups. Losing the keys means re-enrolling every node.
- `keys.sh anchor` prints this host's trust anchor. `keys.sh check TOKEN`
  says whether a token carries it: compare tokens with this host, never with
  an anchor the Office displays.
- `keys.sh export COPY` writes a new sealed copy. On a rebuilt host,
  `keys.sh restore COPY` recreates the secrets from one; the anchor stays the
  same, so enrolled nodes keep trusting Command.
- `init` and `restore` refuse to run when any of the secrets exists.

Command's Quadlet mounts the three keys and names them in
`AGENTUX_COMMAND_SIGNING_KEY_FILE`, `AGENTUX_COMMAND_NODE_CA_CERTIFICATE_FILE`
and `AGENTUX_COMMAND_NODE_CA_KEY_FILE` (the last two issue node
certificates, below). With the first two, Command:
- signs every command to a node that negotiated `command.signatures.v1`, and
  signs a resend again; a node that did not negotiate it gets its commands as
  before;
- does not send a signed `commandId` again 24 hours after it first sent it:
  the operator route answers 409 and a mission step that the node never took
  fails. Command records when it first sent each one (migration 022);
- sends its keys with `node.keys` each time such a node connects. A node
  enrolled before Command had keys takes them on first use, unconfirmed:
  confirm it on the node with `aux node trust <anchor>`, the anchor from
  `keys.sh anchor`. The audit log (`node.keys.delivery`) records the anchor
  each node answered with and whether it is confirmed;
- issues `auxe2_` enrollment tokens carrying the trust anchor, refuses a
  token naming other keys, and returns the CA certificate and the signing key
  in the enrollment answer.

Nodes must keep time: a node whose clock is more than 60 seconds behind
Command's, or 6 minutes ahead, refuses signed commands. Command estimates
each node's offset from its heartbeats: `GET /v1/nodes` shows
`clockOffsetSeconds` and `clockStatus` (`ok`, `near_limit` from half the
limit, `beyond_limit`), and Command logs a node that leaves `ok`.

Command logs the trust anchor at startup; check it against `keys.sh anchor`.
#### Node certificates (mTLS)

With the CA key, Command issues each node a TLS client certificate
(agentux ADR 0031, agentux-protocol ADR 0023):
- **The certificate.** Its only identity is the URI
  `agentux://<instance>/<organization>/<node>`, and it is valid for 30 days.
- **Issuance.** A node that sends a certificate request with its
  enrollment gets the certificate in the answer. One enrolled before asks
  for it once with `node.certificate.renew`, authenticated with its bearer
  credential.
- **Renewal.** The node renews when a third of the lifetime is left, with a
  new key each time. The audit log records each certificate
  (`node.certificate.issued`).

When Command serves TLS itself (`AGENTUX_COMMAND_TLS_CERT_FILE`), it asks
every client for a certificate from the node CA, without requiring one:
- **Nodes** present theirs, and Command accepts only each node's current
  certificate. The previous one is still accepted for an hour after a
  renewal, until the node connects with the new one. After that hour it
  serves only to fetch the pending certificate again; any other request
  with it is refused and audited (`node.certificate.refused`).
- **Revocation** refuses a node's certificate at once.
- **Enrolling a node id again** refuses the previous holder's certificate.
- **Browsers and automation** present no certificate and sign in as before.
- **Bearer credentials** keep working during the migration.

Node traffic and `POST /v1/enroll` must reach Command's own TLS: a proxy
that terminates TLS passes them through by SNI. When nodes use another
host name for that, set it in `AGENTUX_COMMAND_NODE_URL`: provision files
and the enrollment instructions name it instead of
`AGENTUX_COMMAND_PUBLIC_URL`.

**Requiring certificates.** Once every node of an organization has a
certificate, set `node_authentication: certificate` under `organization` in
its definition and publish it:
- Command then refuses the organization's bearer credentials: enrolled
  credentials, static `AGENTUX_COMMAND_NODE_TOKENS`, and the development
  switch `AGENTUX_COMMAND_INSECURE_OPEN_NODES`.
- Command connections opened with a credential are closed; nodes with a
  certificate connect again with it.
- Publishing it needs the node CA key (409 otherwise), and the audit log
  records the change (`organization.node_authentication.changed`).
- A later definition without it accepts credentials again.

Before that, the Office lists, for each node, whether it last connected
with its certificate or a credential, and when its certificate expires.

**Revocations survive a restore.** Restoring a backup brings back the
nodes revoked since, and the certificates they held. So every revocation
also leaves the host:
- to the event sink (`node.revoked`), when one is configured;
- with each off-site backup (`agentux-command-revocations.jsonl`, from
  `deploy/scripts/revocations.sh export`).

`restore.sh` re-applies them (Restore, below).

#### Rotating the signing key

Rotate it when it may have leaked, or on a schedule, in two steps with an
overlap. The CA does not change.

1. `keys.sh rotate begin /root/agentux-command-keys-rotating.sealed.json`
   adds a next key and replaces the signing key secret, after writing a
   sealed copy. Restart Command (`systemctl restart agentux-command`). The
   current key still signs. Nodes reconnect and receive both keys with
   `node.keys`, and their confirmation carries over.
2. Wait until every node has answered `node.keys` with the new anchor: the
   anchor `keys.sh anchor` prints, in the `node.keys.delivery` audit events
   with status `applied`. A node that is offline throughout the overlap does
   not get the next key.
3. `keys.sh rotate finish /root/agentux-command-keys-rotated.sealed.json`
   makes the next key the only one, after writing a sealed copy. Restart
   Command. Nodes receive the new key alone, signed by it, and drop the old
   one.

A node that missed step 2 refuses commands signed by the new key
(`command_signature_invalid`). Enroll it again with a new `auxe2_` token.
Each step's sealed copy replaces the previous ones: keep the newest, and
destroy the older ones once the rotation is over. Enrollment tokens issued
before a step carry the old anchor, so issue new ones.

## Operations

What follows was run as written: the restore drill in CI
(`deploy/scripts/restore-drill.sh`, job `restore-drill`) backs up a filled
database, restores it into a fresh one and checks they match.

### Health

| Endpoint | Says | Used by |
|---|---|---|
| `/livez` | the process answers | the Quadlet's `HealthCmd`; with `HealthOnFailure=kill`, systemd restarts a Command that hangs |
| `/readyz` (and `/healthz`) | the process **and** PostgreSQL answer; 503 with `"database": "unreachable"` otherwise | monitoring, load balancers |

A database outage makes Command unready, not dead: it is not restarted in a
loop, and it answers again once PostgreSQL is back. Command refuses to start
if the database is unreachable or a migration fails (`journalctl -u
agentux-command`). PostgreSQL and NATS have their own health
commands (`podman healthcheck run <container>`).

Command `Requires=` PostgreSQL only. NATS comes with the
bundle for what is next ([ADR 0020](https://github.com/agentux-os/agentux/blob/main/docs/adr/0020-command-workflows-without-temporal.md));
Command keeps nothing in it today, and its failure does not stop it.

There is no object store in the bundle: Command keeps nothing in object
storage. S3 is optional, as one of the destinations for off-host backups
(see [Backups](#backups)).

### Metrics and alerting

Command exposes Prometheus text metrics at `/metrics` only when
`AGENTUX_COMMAND_METRICS_TOKEN` is configured. Supply a dedicated bearer token
of at least 32 random bytes through the operator's secret mechanism; do not
reuse an operator, node, OIDC, webhook, or database credential. Keep the
endpoint on a trusted monitoring network, restrict it at the firewall or
reverse proxy, and use TLS when the scrape crosses a host boundary. Without a
token, `/metrics` returns 404; a missing or incorrect bearer token receives
401. The token is never included in metric output or labels.

Example scrape from a monitoring host, with the token injected from its secret
store into the process environment:

```sh
curl --fail --silent -H "Authorization: Bearer ${AGENTUX_COMMAND_METRICS_TOKEN}" \
  https://command.example.invalid/metrics
```

Metrics use fixed label values only. They do not include organization, user,
node, run, URL, prompt, event payload, or credential values. HTTP `method` is
one of GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS/OTHER; `route` is a fixed route
group; `status_class` is 1xx–5xx/other. Run state, node presence, and
connection state use fixed enumerations. There are no tenant or resource ID
labels. Histograms use seconds and fixed buckets from 5 ms through 5 s plus
infinity.

| Metric | Type / unit | Labels | Meaning |
|---|---|---|---|
| `command_http_requests_total` | counter / requests | method, route, status_class | Requests handled by this process |
| `command_http_errors_total` | counter / responses | method, route, status_class | 4xx and 5xx responses |
| `command_http_request_duration_seconds` | histogram / seconds | method, route | Request latency |
| `command_database_configured` | gauge / boolean | none | PostgreSQL is configured |
| `command_database_ready` | gauge / boolean | none | PostgreSQL answered the scrape query |
| `command_event_sink_configured` | gauge / boolean | none | Optional webhook delivery sink is configured |
| `command_event_outbox_pending_events` | gauge / events | none | Undelivered database outbox rows |
| `command_event_outbox_failed_events` | gauge / events | none | Pending rows with a previous delivery failure |
| `command_event_outbox_oldest_age_seconds` | gauge / seconds | none | Age of the oldest pending event |
| `command_office_events_estimated_rows` | gauge / estimated rows | none | PostgreSQL statistics estimate of rows retained in the Office event log |
| `command_event_retention_enabled` | gauge / boolean | none | Archive-before-prune job is enabled |
| `command_database_size_bytes` | gauge / bytes | none | Current PostgreSQL database size |
| `command_mission_runs` | gauge / runs | state | Active runs in running or waiting state |
| `command_mission_waiting_oldest_age_seconds` | gauge / seconds | none | Age of the oldest waiting run |
| `command_mission_runs_waiting` | gauge / runs | reason | Waiting runs grouped by fixed reason (`capacity`, `node_unavailable`, `human_gate`, `node_confirmation`, `delegation`, `other`) |
| `command_mission_runs_waiting_capacity_oldest_age_seconds` | gauge / seconds | none | Age of the oldest run waiting specifically for node capacity |
| `command_nodes` | gauge / nodes | presence | Nodes grouped by heartbeat-derived online/degraded/offline state |
| `command_node_connections` | gauge / nodes | state | Connected or disconnected node protocol channels |
| `command_node_heartbeat_max_age_seconds` | gauge / seconds | none | Maximum age of a known node heartbeat |

Example Prometheus alert expressions (choose windows and thresholds to match
your measured workload and support objectives):

```promql
command_database_ready == 0
increase(command_http_errors_total{status_class="5xx"}[5m]) > 0
command_event_outbox_oldest_age_seconds > 300
command_mission_waiting_oldest_age_seconds > 1800
command_nodes{presence="offline"} > 0
node_filesystem_avail_bytes{mountpoint="/path/to/postgresql-volume"} / node_filesystem_size_bytes{mountpoint="/path/to/postgresql-volume"} < 0.15
```

Replace `/path/to/postgresql-volume` with the actual PostgreSQL volume
mountpoint reported by the host's filesystem exporter. Use the offline-node
alert only when every registered node is expected to be online. Gate outbox
backlog alerts on `command_event_sink_configured == 1`; an unconfigured sink
is an intentional operating mode. Set the outbox and waiting-run thresholds
from the deployment's delivery and workflow objectives; no universal
threshold is assumed. Compare database size with free space on the actual
PostgreSQL volume using host metrics. The scrape remains useful when the
optional event sink is not configured or unavailable: HTTP, database, outbox,
mission, and node metrics are local to Command and PostgreSQL. NATS is not
required for this scrape. Database query failures set
`command_database_ready` to 0 while process and in-memory metrics continue.

### Egress

Command can be limited to the destinations it needs, so that anything else it
tries to reach is dropped at the host ([ADR 0029](https://github.com/agentux-os/agentux/blob/main/docs/adr/0029-a2a-outbound-delegation.md)).
This matters most when `delegate` steps call external A2A agents. Command
already refuses forbidden addresses itself; the host rules are the second
line, which a resolver, proxy or routing change cannot get around.

The Command container has a fixed address, `10.89.42.10` on the bundle's
network `10.89.42.0/24`. `scripts/egress.sh` writes an nftables table,
`inet agentux_command_egress`, that lets traffic from that address go to:
- the replies of connections made to Command;
- the bundle's own network (PostgreSQL, NATS);
- the addresses of the hosts in `AGENTUX_COMMAND_OIDC_ISSUER` and
  `AGENTUX_COMMAND_EVENTS_URL`;
- the addresses of the external A2A peers in each organization's newest
  published definition;
- every host name, IPv4 address or range listed in
  `/var/lib/agentux/command/egress.conf`, one per line, with `#` comments.

Everything else from Command is dropped and logged (`agentux-command egress
drop:` in the kernel log, at most 6 lines a minute). Connections Command makes
to the host itself are not covered.

The script resolves names at each run. A timer runs it every 5 minutes, so a
newly published peer is reachable within 5 minutes of publication. If a name
does not resolve, or PostgreSQL does not answer, nothing changes: the rules in
place stay.

To turn it on:

1. **List the other destinations.** In `egress.conf`, list what the script
   cannot find by itself:
   - notification channels, such as `hooks.slack.com`, the Teams webhook host
     or the SMTP relay;
   - OIDC endpoints on another host than the issuer (see the issuer's
     `.well-known/openid-configuration`);
   - anything else Command calls.
2. **Install the script and units.** Copy `scripts/egress.sh` to
   `/usr/libexec/agentux-command/` (executable), and the two units in
   `systemd/system/` to `/etc/systemd/system/`.
3. **Check the rules before applying them:**

   ```sh
   /usr/libexec/agentux-command/egress.sh print
   ```

4. **Turn it on:**

   ```sh
   systemctl daemon-reload
   systemctl enable --now agentux-command-egress.timer
   ```

`egress.sh off` removes the rules. Watch `journalctl -u
agentux-command-egress` for names that stopped resolving.

A host whose addresses change often, such as behind a CDN, can be refused
between two runs. If calls to it fail with a connection error while the kernel
log shows drops, list its published ranges in `egress.conf` instead of its
name.

**Existing installations** need their network recreated once when upgrading
to 0.3.0 (see [Upgrades and rollback](#upgrades-and-rollback)).

### Backups

All of Command's state is in PostgreSQL: event log, projections,
definitions, runs, node state, enrollment, service tokens (hashed),
sessions and the event outbox. A database dump is a complete backup.

```sh
deploy/scripts/backup.sh /var/lib/agentux/command/backups
# /var/lib/agentux/command/backups/agentux-command-20261022T120000Z.dump (+ .sha256)
```

For scheduled off-host backups, install Restic on the host and use the
provided user-systemd services. Restic encrypts repository contents before
upload; use a dedicated repository for Command so `latest` always refers to a
Command database snapshot. Run the timers as the same OS account that owns the
rootless Command Podman containers (`agentux` in the examples).

1. Create an operator-managed Restic password file and environment file. Make
   the environment file `root:agentux` mode `0640`; make the password file
   readable by `agentux` but not other users. Do not put credentials in shell
   history, unit files, or this repository. Start from
   [`config/command-backup.env.example`](config/command-backup.env.example).
   The destination is any Restic repository, on another machine than
   Command's: a mounted disk or NAS (`/mnt/...`), SFTP (`sftp:`), a Restic
   REST server (`rest:`), or object storage (`s3:` on AWS or any
   S3-compatible server, `b2:`, `azure:`, `gs:`). S3 is not required. Add the
   chosen backend's credentials there (for example, the S3 access key
   variables). Keep the Restic password recovery key outside the backup
   destination.
2. Enable lingering so the rootless user manager and timers run when the
   account is logged out, then initialize the repository as that account:

   ```sh
   sudo loginctl enable-linger agentux
   sudo -iu agentux systemd-run --user --wait --pipe \
     --property=EnvironmentFile=/etc/agentux/command-backup.env /usr/bin/restic init
   ```

3. Install `backup-status.sh`, `backup-offsite.sh`,
   `backup-lock.sh`, `verify-offsite-backup.sh`, `backup.sh`, and `restore.sh` under
   `/usr/libexec/agentux-command/`, and the four units from `systemd/user/` in
   the account's `~/.config/systemd/user/`. Install the scripts as executable.
   Ensure the account can write `/var/lib/agentux/command` and the configured
   node_exporter textfile collector directory.
4. Configure node_exporter with
   `--collector.textfile.directory=/var/lib/node_exporter/textfile_collector`.
   The generated file contains only timestamps and counters; it has no labels
   or credential values. Scrape node_exporter for these host-job metrics;
   Command's `/metrics` endpoint itself runs inside the Command container.
5. Enable both timers:

   ```sh
   systemctl --user daemon-reload
   systemctl --user enable --now agentux-command-backup.timer
   systemctl --user enable --now agentux-command-backup-verify.timer
   ```

The backup timer runs daily by default. `BACKUP_KEEP_DAILY`,
`BACKUP_KEEP_WEEKLY`, and `BACKUP_KEEP_MONTHLY` default to 7, 4, and 3
snapshots. Keep `BACKUP_STAGING_DIR` the same across runs so Restic applies
retention to one stable source path. Override `OnCalendar=` with a timer
drop-in to change the interval; choose it from the deployment's recovery point
objective. The verification
timer runs monthly, checks the full Restic repository data, restores the
latest dump into a temporary PostgreSQL container, and runs
`agentux-command check` from the currently deployed Command image. It needs
network access to the Restic backend and the local Podman images. It does not
stop or write to production Command or PostgreSQL. The temporary database
uses trust authentication on a newly created internal-only Podman network
shared only with the one-shot check container; both the container and network
are removed when the job exits.

Inspect timer runs and logs with:

```sh
systemctl --user list-timers 'agentux-command-backup*'
journalctl --user -u agentux-command-backup.service -u agentux-command-backup-verify.service
```

Metrics published in the textfile collector:

| Metric | Meaning |
|---|---|
| `agentux_command_backup_last_success_timestamp_seconds` | Unix time of the last successful remote backup |
| `agentux_command_backup_failures_total` | Failed backup or retention attempts |
| `agentux_command_restore_verification_last_success_timestamp_seconds` | Unix time of the last successful full restore verification |
| `agentux_command_restore_verification_failures_total` | Failed repository, checksum, restore, or `check` attempts |

Example alerts (adjust for the configured backup and verification schedule):

```promql
agentux_command_backup_last_success_timestamp_seconds == 0 or time() - agentux_command_backup_last_success_timestamp_seconds > 36 * 3600
increase(agentux_command_backup_failures_total[1h]) > 0
agentux_command_restore_verification_last_success_timestamp_seconds == 0 or time() - agentux_command_restore_verification_last_success_timestamp_seconds > 45 * 86400
increase(agentux_command_restore_verification_failures_total[1d]) > 0
```

The systemd service's failed state and journal are also authoritative signals;
the metric file is refreshed on each attempt. Keep one manual pre-upgrade
backup with the existing `backup.sh` workflow as well.

### Restore

```sh
systemctl stop agentux-command
deploy/scripts/restore.sh --yes /var/lib/agentux/command/backups/agentux-command-<time>.dump \
    [<latest snapshot>/agentux-command-revocations.jsonl] [<node.revoked events>.jsonl]
systemctl start agentux-command
podman exec agentux-command agentux-command check
```

**Node revocations made after the backup** are re-applied (agentux ADR
0031):
- `restore.sh` reads the revocations of the database it replaces before
  replacing it.
- It also takes the files given after the dump: the revocations file of the
  latest off-site snapshot, when you restore an older one, and the
  `node.revoked` events your event sink received since the backup, one JSON
  event per line.
- A revocation applies only to the enrollment it was made for (or an older
  one), so a node id enrolled again later is left alone.

What this can not bring back:
- Without an event sink, revocations made after the last off-site upload
  are lost with the host.
- A certificate that was current at the time of the backup, and stolen
  since, is accepted again until its node connects with its newer one or
  the node is revoked again. Watch for nodes you replaced since the backup.

The restore checks the dump's sha256, then runs in one transaction (all or
nothing): it empties the database's `public` schema and loads the dump, so it
works over a database that is in use as well as over a new one. Staging
qualification restores over a running deployment, and the CI drill restores
into a new one. `agentux-command check` rebuilds every organization's Office
projection from its event log, compares it with the stored one, and prints
what the database holds (migration, organizations, events, definitions,
runs, nodes, tokens). It exits non-zero on a mismatch. To restore onto a
replacement host, install Restic and the operator-managed password/backend
credentials, then restore the latest snapshot to a temporary directory with
`restic restore latest --target <directory>`. Find the
`agentux-command-*.dump` and `.sha256` files there, bootstrap the Command
bundle, start PostgreSQL only, and run `deploy/scripts/restore.sh --yes
<restored-dump> <restored-dir>/agentux-command-revocations.jsonl`, adding
the `node.revoked` events your event sink received since. Start Command and run `podman exec agentux-command
agentux-command check` before reconnecting operators and nodes. Keep the
Restic password recovery key separate from the remote repository; without it,
encrypted snapshots cannot be recovered.

Nodes reconnect by themselves, and events they sent after the backup are
deduplicated when they replay them. Operators' sessions and tokens are those
of the backup: revoke anything issued after it was taken.

### Upgrades and rollback

1. Take a backup (above) and note the running image digest:
   `podman inspect --format '{{.Image}}' agentux-command`.
2. Change `Image=` in `agentux-command.container`, pinned by digest,
   `systemctl daemon-reload`, `systemctl restart agentux-command`.
3. Command applies its migrations at startup. They are forward-only and
   additive; one that fails leaves the database as it was, and Command does
   not start. Check `/readyz` and `agentux-command check`.

**Upgrading to the release that signs commands.** Its Quadlet names the
secrets of [Command's keys](#commands-keys), and Podman does not start
Command without them. Create them first, then install the new Quadlet:

```sh
deploy/scripts/keys.sh init /root/agentux-command-keys.sealed.json
```

Nodes enrolled before keep working: they get signed commands once their
Core offers `command.signatures.v1`. Tokens issued before the upgrade are
`auxe1_` and still enroll.

**Upgrading to 0.3.0.** The bundle network now has a fixed range and Command
a fixed address (see [Egress](#egress)). Podman keeps an existing network as
it is, so Command would not start on the old one. With the bundle stopped,
remove the network once before starting 0.3.0. Its data is in volumes and is
kept:

```sh
systemctl stop agentux-command agentux-command-nats agentux-command-postgres
podman network rm agentux-command
systemctl daemon-reload
systemctl start agentux-command-postgres agentux-command
```

0.3.0 applies migrations 011 to 020 at startup:
- most add tables and columns;
- 013 and 014 also fill node event cursors from what is already stored.

None removes data. Take the backup in step 1 first: once migrated, the
database is not meant for 0.2.1.

**Upgrading to 0.4.0.** Nothing to do on the network. 0.4.0 adds Sonar
reports (the README's Sonar reports section):
- Migration 021 adds their table, `sonar_reports`, at startup. It removes
  nothing.
- To let paid reports be unlocked, set `AGENTUX_COMMAND_SONAR_UNLOCK_KEYS` to
  the billing system's public keys (see `command.env.example`). Without them,
  reports can be published and previewed, but none can be unlocked.

**Upgrading to 0.4.1.** Nothing to do. AgentUX billing's public key is now
built in, so paid reports unlock without `AGENTUX_COMMAND_SONAR_UNLOCK_KEYS`.
A value set for 0.4.0 still applies, and replaces the built-in key.

**Upgrading past 0.4.1.** The bundle no longer has an object store: Command
never kept anything in it, and its image (`quay.io/minio/minio`) can no longer
be pulled, so the service only restarted in a loop
([#118](https://github.com/agentux-os/agentux-command/issues/118)). After
installing the new bundle, remove what the old one left:

```sh
systemctl stop agentux-command-object-store
rm /etc/containers/systemd/agentux-command/agentux-command-object-store.*
systemctl daemon-reload
podman volume rm agentux-command-object-store
podman secret rm agentux-command-minio-root-user agentux-command-minio-root-password
```

**Rollback:** a migrated database may not suit the previous version. Stop
Command, restore the backup from step 1, put the previous digest back and
start it. Events taken in between are lost from the log, though nodes resend
what they still hold. Upgrade PostgreSQL itself (a major version) through a
dump and restore into a new volume, never in place. The named volumes are
never removed with a profile.

### Recovery objectives and qualification

The profile sets an initial target RPO of 24 hours (conditional on a successful
daily off-host backup) and target RTO of 8 hours to restore `/readyz` and pass
`agentux-command check`. Both are **UNQUALIFIED** until measured in the
operator's environment. The Restic user-systemd timers above provide scheduled,
encrypted off-host backups and recurring repository/restore checks when
configured; they do not establish a production RPO/RTO until the operator
measures copy age and restore duration. The manual `backup.sh` remains useful
before upgrades. The CI restore drill is not a production-sized recovery-time
measurement. See the profile's [objectives and release qualification
checklist](../docs/production-readiness.md#objectives-and-qualification-status).

The initial topology is one host, one Command process, and one PostgreSQL
instance, with no automatic failover. The profile's 99.5% monthly readiness
target is also **UNQUALIFIED**; an external one-minute probe and retained
monthly results are required. The liveness check/restart is a process
supervision mechanism, not an availability commitment.

No numeric production capacity is qualified for organizations, nodes,
concurrent missions/operators, event ingestion, database size, or retention.
The former development-machine baseline is not production sizing guidance.
Use the [event growth report](#office-event-growth-report) for observation;
the measured envelope will be published through
[#52](https://github.com/agentux-os/agentux-command/issues/52). Follow
[#50](https://github.com/agentux-os/agentux-command/issues/50) for metrics and
alerting; the scheduled off-host backup and recurring restore verification
workflow was delivered in [#51](https://github.com/agentux-os/agentux-command/issues/51),
[#54](https://github.com/agentux-os/agentux-command/issues/54) for staging
release qualification, and [ADR 0027](https://github.com/agentux-os/agentux/blob/main/docs/adr/0027-command-single-host-production.md)
([#55](https://github.com/agentux-os/agentux-command/issues/55)) for the
single-host topology decision: run exactly one Command instance per database.

### Office event growth report

The event log keeps every event unless retention is turned on (below).
Collect a read-only baseline from a trusted Linux build host using the
same architecture as the Command container:

```sh
cargo build --release --bin agentux-command-storage-report
cp target/release/agentux-command-storage-report /tmp/agentux-command-storage-report
podman cp /tmp/agentux-command-storage-report agentux-command:/tmp/agentux-command-storage-report
podman exec agentux-command /tmp/agentux-command-storage-report > office-event-growth.json
podman exec agentux-command /tmp/agentux-command-storage-report --detailed > office-event-growth-detailed.json
podman exec agentux-command rm -f /tmp/agentux-command-storage-report
rm -f /tmp/agentux-command-storage-report
```

The summary reports database/schema, collection time, physical event-table and
partition sizes, and PostgreSQL's estimated row counts. `--detailed` additionally
scans event metadata to report exact receive-time bounds and counts by
organization; it never emits event payloads, but the output contains tenant
identifiers and should be handled as operationally sensitive data. Detailed
aggregation can take longer on a large log.

Capture reports periodically and compare total growth and partition skew,
and alert in your monitoring system before the volume's capacity.

### Event retention

**The policy: keep every event.** Nothing is ever deleted unless an operator
turns retention on, and then only after archiving:

```sh
# Once, by hand (a dry run first):
podman exec agentux-command agentux-command prune-events --older-than-days 365 --archive /var/lib/agentux-command/archive --dry-run
podman exec agentux-command agentux-command prune-events --older-than-days 365 --archive /var/lib/agentux-command/archive

# Or daily, from command.env (both are needed):
AGENTUX_COMMAND_EVENT_RETENTION_DAYS=365
AGENTUX_COMMAND_EVENT_ARCHIVE_DIR=/var/lib/agentux-command/archive
```

For each organization, in one transaction:

1. Events taken before the cutoff are written to
   `<archive>/<organization>/events-<from>-<to>.ndjson`, in the audit
   export's tamper-evident format (each line chained by sha256, with a final
   `digest`), and flushed to disk.
2. They are folded into the organization's **checkpoint**: its projection as
   of the last pruned event. `agentux-command check` and the projection
   verification then replay the checkpoint plus the remaining events, so a
   pruned log still verifies.
3. Only then are they deleted.

If the archive cannot be written, nothing is deleted. The cutoff must be at
least 30 days back. A node resending a pruned event is still refused by its
sequence cursor, which pruning never touches. The archives are listed in the
`office_event_archives` table (path, range, count, digest). Back them up with
the database and keep them as long as audits may ask. The log's replay API
says where it starts after pruning (`prunedThrough`).

**Why delete by time rather than drop time partitions.** The log is
hash-partitioned by organization (even spread, cheap per-organization
replay). Pruning deletes in batches by `received_at` under each
organization's projection lock, with no partitions to provision ahead, no
late-event edge at a partition boundary, and the same ordering guarantees as
appends. If deletion ever becomes the bottleneck, time sub-partitions can be
added behind the same `prune-events` without changing the policy.

Command applies embedded, versioned PostgreSQL migrations at startup. Event
append, per-node cursor advancement and projection updates share a transaction;
approval decisions and their organization-scoped idempotency records are
durable. Keep a verified database backup before upgrading the service image.
The bundle runs one Command and one PostgreSQL; it is not highly available.

## OpenBao (optional)

Organizations that already run [OpenBao](https://openbao.org/) can supply
Command's secrets through an optional OpenBao Agent sidecar without adding
OpenBao to the default bundle ([agentux ADR 0030](https://github.com/agentux-os/agentux/blob/main/docs/adr/0030-command-secrets-through-openbao.md)).

- The Quadlet, HCL example, drop-in, least-privilege policy, and unseal
  recommendations live in [`deploy/optional/`](optional/README.md), outside
  `deploy/quadlet/` and without the `agentux-command` prefix, so
  `profile-command` neither requires its secrets nor removes the unit.
- Templates must set `perms = "0600"` (or `"0640"`) and `backup = false`,
  be bind-mounted as **directories** (never single files, because atomic
  renames replace the inode), and use **one** `pkiCert` template for TLS
  with both `AGENTUX_COMMAND_TLS_CERT_FILE` and `AGENTUX_COMMAND_TLS_KEY_FILE`
  pointing at the same bundle file.
- Phase 2 adds mutually exclusive `*_FILE` variants that reload on change with
  no restart: `AGENTUX_COMMAND_OIDC_CLIENT_SECRET_FILE`,
  `AGENTUX_COMMAND_METRICS_TOKEN_FILE`, `AGENTUX_COMMAND_EVENTS_TOKEN_FILE`,
  and `AGENTUX_COMMAND_NODE_TOKENS_FILE`. `PGPASSWORD_FILE` is read when
  creating the database connection pool (restart Command after rotating it).
- KV rotations follow OpenBao Agent's `static_secret_render_interval` (`5m`
  default); leased secrets and certificates renew before expiry. If OpenBao
  is unreachable, the Agent keeps the last rendered files and retries so
  Command stays up while rotations wait.

## Autonomous container nodes (fleet modes)

By default this bundle runs Command for human-operated **`workstations`**. To also run headless **`autonomous-containers`** (or a **`hybrid`** fleet with both workstations and containers) using lightweight `agentux-node` OCI images, see the opt-in manifests and provisioning helper in [`deploy/nodes/`](nodes/README.md) ([ADR 0032](https://github.com/agentux-os/agentux/blob/main/docs/adr/0032-workstation-iso-and-containerized-autonomous-nodes.md)). They stay separate from `deploy/quadlet/` so workstation-only installs and `agentux-os`'s `profile-command` are unaffected. Phase 1 autonomous containers are scoped to **trusted repositories / non-production evaluation** until host-enforced egress allowlist filtering (ADR 0024) is in place.
