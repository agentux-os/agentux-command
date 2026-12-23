# AgentUX Command

<p align="center">
  <a href="https://agentuxos.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/agentux-os/agentux/main/brand/svg/lockup-dark.svg">
      <img alt="AgentUX" src="https://raw.githubusercontent.com/agentux-os/agentux/main/brand/svg/lockup-light.svg" width="320">
    </picture>
  </a>
</p>

<p>
  <a href="https://github.com/agentux-os/agentux-command/commits/main"><img alt="Last commit" src="https://img.shields.io/github/last-commit/agentux-os/agentux-command?label=updated&labelColor=0b0d10&color=4f7d0b"></a>
  <a href="https://github.com/agentux-os/agentux-command"><img alt="Top language" src="https://img.shields.io/github/languages/top/agentux-os/agentux-command?label=language&labelColor=0b0d10&color=4f7d0b"></a>
  <a href="https://github.com/agentux-os/agentux-protocol"><img alt="Protocol" src="https://img.shields.io/badge/protocol-AUXP%20v1-4f7d0b?labelColor=0b0d10"></a>
</p>

AgentUX Command is the remote control plane for organizations that run work on AgentUX nodes.

It models organizations, offices, missions, agents, policies and operations. It gives leadership a remote command center while AgentUX Core remains the local execution authority for worktrees, ACP sessions, permissions, gates and pull requests.

## Product boundary

```text
AgentUX Command
  organizations · missions · governance · scheduling · telemetry
                         │
                         ▼
AgentUX nodes
  agentuxd · ACP · worktrees · approvals · technical execution
```

Command must not manipulate a node's SQLite database or local Unix socket directly. The node gateway is implemented in agentux-core and connects through the versioned, authenticated AUXP contract for enrollment, capabilities, commands and events.

That contract is defined in [AgentUX Protocol](https://github.com/agentux-os/agentux-protocol).

## Initial stack

- Rust HTTP/WebSocket service (axum, tokio-postgres)
- PostgreSQL for remote product state, and for durable organization-level
  workflows: explicit state machines with a transactional outbox
  ([ADR 0020](https://github.com/agentux-os/agentux/blob/main/docs/adr/0020-command-workflows-without-temporal.md))
- AUXP over HTTP and WebSocket for authenticated node enrollment, telemetry and remote commands
- The deployment bundle also includes NATS for future integrations; the current Command service does not depend on it. There is no object store: S3 is optional, as an off-host backup destination

## Implemented capabilities

- Versioned organization definitions with validation, review, publication and audit history
- Durable mission runs with agent, approval-gate and recorded-action steps; pause, resume, cancel and recovery after restart
- Node enrollment, approval/revocation, health and harness telemetry, plus authenticated remote commands
- Organization-scoped event history, replay, live streams, audit export and Office projections for runs, approvals, artifacts and node status
- Organization cost and incident aggregates over a time window, by node, harness, mission or outcome, from reported values only ([docs/aggregates.md](docs/aggregates.md))
- Notification channels per organization (Slack, Microsoft Teams, e-mail, signed webhooks) with routing, quiet hours and digests, and approvals decided from a message through signed, single-use links ([docs/notifications.md](docs/notifications.md))
- OIDC operator sessions and capability-checked Console and Office access
- Durable one-time and recurring mission schedules with timezone-aware cron, missed-run and overlap policies, firing history, and run links
- Requirement-aware node placement: missions can require agent CLIs, and runs go to the least busy ready node that reports them (see [Missions](#missions))
- Organization tool catalogs and policies (MCP servers, skills, instructions, node policy and permission defaults), published with the definition and delivered to every node that accepts `organization.catalog.v1`, with per-node status and rollback (see [Organization catalogs](#organization-catalogs))
- Optional A2A 1.0 (HTTP+JSON) at the edge: external agents start an organization's published missions as tasks, read, list and cancel them, under the organization's tokens, policies and audit; and `delegate` steps hand work to external agents the definition declares (see [A2A](#a2a))

## Planned capabilities


## Non-goals

- Replacing `agentux-core`'s local execution engine
- Owning worktrees or ACP sessions directly
- Making the 2D Office view the source of truth
- Requiring AgentUX OS for every remote node

## Status

The implementation on `main` is the source of truth for current Command and gateway behavior. Versioned remote compatibility belongs to [AgentUX Protocol](https://github.com/agentux-os/agentux-protocol); this README does not assign release-specific protocol versions. Production availability and recovery remain unqualified until the evidence in the [production profile](docs/production-readiness.md) is collected. Capacity is measured on reference hardware only ([docs/capacity.md](docs/capacity.md)), and each release is qualified in staging ([qualification/](qualification/README.md)).

## Production profile

The initial production-readiness target is a single host running one Command
process and one PostgreSQL instance with the Podman bundle. It is not highly
available. Availability, recovery objectives, and numeric capacity ranges are
qualification targets; unmeasured values remain unqualified. See the versioned
[production readiness profile](docs/production-readiness.md) and its
[deployment runbook](deploy/README.md). This repository makes no broader
production availability or capacity claim.

## Node telemetry

AgentUX nodes report themselves with the AgentUX node gateway (`aux node enroll`, then `aux node gateway`, in agentux-core). They POST AUXP messages to `/v1/protocol/messages`: `node.hello`, `node.heartbeat`, and events (`harness.status`, `harness.limits_changed`, `approval.requested`, `run.updated`, `run.completed`, `run.failed`, ...). `GET /v1/nodes` (operators with `organization.read`) lists each node with its version, last heartbeat and capacity, its agent CLIs (installed, signed in, version, spend, plan usage), its usage limits, its latest run states and its pending approvals.

Events are applied once per node sequence (duplicates are ignored), and an enrolled node not yet known after a restart is registered by its first event. The registry is kept in PostgreSQL behind every change and read back at startup, so a restarted Command still knows its nodes; each node is listed with a `presence` (`online` when heard from within 90 seconds, `degraded` within 5 minutes, else `offline`). Enrolled nodes use their issued credential; static `AGENTUX_COMMAND_NODE_TOKENS=node-1=token,...` entries remain a compatibility option. The PostgreSQL production handler refuses unauthenticated nodes.

## Node enrollment

Every Command server has an **instance id** (`GET /v1/instance`), created once and kept in its database. Nodes join one server, and only that one:

1. An operator with `node.enroll` issues tokens: `POST /v1/enrollment-tokens` with `{ "organizationId", "count"?, "nodeName"?, "ttlMinutes"?, "requireApproval"? }`. A token (`auxe1_<instanceId>_<secret>`) names this server, is single use and expires (24 hours by default, 30 days at most). A token for a `nodeName` is for that node only. Tokens are shown once; only their hashes are stored.
2. On the node, `aux node enroll <url>` reads the token and calls `POST /v1/enroll` (`{ token, nodeName?, hostname? }`). It gets the node's own credential (`auxn1_<secret>`), its node id (unique on this server: a suffix is added when a host name is taken, never someone else's id), its organization and the instance id, which the node pins.
3. Nodes authenticate with that credential, which is bound to their node id and organization. A token of another Command server is refused (409), as is a message for another organization. With `requireApproval`, a node may only say hello until an operator approves it (`POST /v1/nodes/<id>/approve`); `POST /v1/nodes/<id>/revoke` cuts a node off and closes its connection. `GET /v1/enrollments` lists every enrolled node.

So two Command servers in one institution never take each other's nodes: tokens and credentials only work on the server that issued them, and nodes refuse commands from any other instance. Nodes are never discovered or joined automatically. The command connection answers with `X-AgentUX-Command-Instance`, `node.hello` with the `instanceId`, and every command carries `commandInstanceId`.

**Fleets of VMs.** Add `"provision": { "profile": "node", "user": "dev", "policy"?, "preferences"? }` to the token request, and each token comes with a ready provision file (`version`, `profile`, `user`, `command.url`, `command.enrollmentToken`, ...) for `aux provision` (agentux-core `docs/provision.md`): give each VM its file through QEMU fw_cfg, an `AGENTUX` disk or the kernel command line, and it comes up enrolled. The URL in it is `AGENTUX_COMMAND_PUBLIC_URL`, or the address the request came to.

Static tokens (`AGENTUX_COMMAND_NODE_TOKENS`) still work. Nodes that are neither enrolled nor listed are refused, except on the in-memory demo server or in the explicitly constrained local development mode described below.

## Node commands

Nodes keep a command connection open: the gateway dials `GET /v1/protocol/connect?nodeId=<id>` (WebSocket, with its enrollment credential (or a static token)). Operators send a node a command with `POST /v1/nodes/<nodeId>/commands` and `{ "method", "params", "commandId"? }`, with the `node.command` capability (`Bearer demo-leader` in the demo). Methods: `run.start`, `run.cancel`, `run.pause`, `run.resume`, `run.snapshot`, `request.resolve`, `bus.post`, `harness.list`, `harness.test`, `limits.clear`, `preferences.set`. Command fills in the envelope and a `commandId` when none is given, and answers with the node's `result` (200), its error (409 when the node holds the command for local confirmation or its policy denies it, 502 otherwise), 503 when the node is not connected, or 504 when it does not answer within 150 seconds. A command sent again with the same `commandId` gets the first answer. `GET /v1/nodes` says which nodes are `connected`.

## Operator access

Every operator request resolves to a principal holding capabilities **per
organization**: `organization.read`, `organization.edit`,
`organization.publish`, `node.command`, `node.enroll`, `approval.decide`,
`audit.read` and `auth.admin` (ADR 0015's vocabulary and how it maps:
[ADR 0015, Acceptance](https://github.com/agentux-os/agentux/blob/main/docs/adr/0015-organization-command-office-contract.md#acceptance)). A route acts on a record (a node, an
enrollment, an approval) only with the capability in **that record's
organization**; another organization's nodes and enrollments are not listed,
and are answered as unknown. No credential, or one Command does not accept,
is 401; a missing capability is 403. Without credentials every operator route
fails closed; `/healthz` and `/v1/instance` stay public and carry no tenant
data.

**Service tokens** (`auxs1_…`) are for automation and the first
administrator. Only their hashes are stored; the secret is shown once.

```sh
# The first administrator, on the server (straight in the database):
podman exec agentux-command agentux-command token issue \
  --organization acme --name admin \
  --capabilities auth.admin,organization.read,node.enroll,node.command,approval.decide

# Then, with auth.admin in that organization:
POST /v1/service-tokens        { "name", "organizationId", "capabilities": [...], "days"? }
GET  /v1/service-tokens?organizationId=acme
POST /v1/service-tokens/<id>/revoke
```

**Signing people in (OIDC).** With an OpenID Connect provider configured
(Ferriskey, Keycloak, Entra ID, Google, or GitHub through a provider that
brokers it), `GET /v1/auth/login?returnTo=/console/` sends the browser to the
provider (authorization code with PKCE S256 and a nonce), and
`/v1/auth/callback` accepts the ID token only when its signature checks
against the provider's published keys and its issuer, audience, expiry and
nonce are right. A sign-in can only be finished in the browser that started
it: login sets a short-lived cookie that the callback requires, so people must
open Command at `AGENTUX_COMMAND_PUBLIC_URL`, the callback's address. The
token's groups map to capabilities per organization
through a role map; a person whose groups map to nothing is not signed in
(403). The session is an `HttpOnly`, `SameSite=Lax` cookie (`Secure` over
HTTPS) lasting 8 hours, stored hashed in PostgreSQL; group changes at the
provider apply at the next sign-in. A state-changing request carried by the
cookie alone must come from this server's own origin (CSRF). `GET
/v1/auth/me` says who is signed in and what they may do; `POST
/v1/auth/logout` ends the session.

```sh
AGENTUX_COMMAND_PUBLIC_URL=https://command.acme.org      # the callback is <this>/v1/auth/callback
AGENTUX_COMMAND_OIDC_ISSUER=https://id.acme.org/realms/acme
AGENTUX_COMMAND_OIDC_CLIENT_ID=agentux-command
AGENTUX_COMMAND_OIDC_CLIENT_SECRET=…                     # from a Podman secret
AGENTUX_COMMAND_OIDC_ROLES=/var/lib/agentux/command/roles.json
AGENTUX_COMMAND_OIDC_GROUPS_CLAIM=groups                 # default
AGENTUX_COMMAND_OIDC_SCOPES="openid profile email groups"  # default
```

```json
{ "groups": {
    "agentux-leads":    { "acme": ["organization.read", "node.command", "node.enroll", "approval.decide"] },
    "agentux-admins":   { "acme": ["auth.admin", "organization.read"] },
    "agentux-auditors": { "acme": ["organization.read"], "beta": ["organization.read"] } } }
```
The demo tokens (`demo-leader`: every capability but `auth.admin` in every
organization; `demo-observer`: `organization.read`) work on the in-memory demo
server. The PostgreSQL server refuses the insecure demo switches unless
`AGENTUX_COMMAND_DEVELOPMENT_MODE=1` is also set, it binds to a literal
loopback address, and neither a public URL nor OIDC is configured. Never use
that development mode in a deployed server.

## Organization definitions

An organization's areas, roles, missions, workflows, gates, agents and nodes
are one versioned document, the
[organization definition v1 contract](https://github.com/agentux-os/agentux/blob/main/docs/contracts/organization-definition-v1.md)
(ADR 0015), kept field for field; fields this version does not know are kept.

```text
GET  /v1/organizations/<org>/definitions                    organization.read  (versions, newest first)
POST /v1/organizations/<org>/definitions                    organization.edit  (a new draft)
GET  /v1/organizations/<org>/definitions/<version>          organization.read
PUT  /v1/organizations/<org>/definitions/<version>          organization.edit  (a draft only; 409 once published)
POST /v1/organizations/<org>/definitions?from=<version>     organization.edit  (a new draft from a version: the next change, or a rollback)
POST /v1/organizations/<org>/definitions/<version>/reviews  approval.decide    {"decision": "approved" | "changes_requested", "comment"}
POST /v1/organizations/<org>/definitions/<version>/publish  organization.publish
GET  /v1/organizations/<org>/audit                          organization.read  (drafted, replaced, published; actor and time)
```

A draft is validated every time it is saved and keeps its problems (missing
or duplicate ids, references to areas, roles, missions, gates or steps that do
not exist, a step going outside its workflow, unknown permissions, a
`human-required` gate no human role can pass, a `schema_version` other than
1.x). Only a draft without problems is published (422 otherwise); a published
version never changes again, and the next change is a new draft with the next
number.

Editors work on revisions: a draft's `revision` goes up with every save, and
responses carry it as `ETag`. A save or publication sent with `If-Match:
"<revision>"` is refused with 409 `stale_draft` (and `currentRevision`) if
someone saved the draft since; nobody overwrites changes they did not see.
Reviews approve a revision or ask for changes, and nobody reviews their own
edits (403). An organization whose definition says `"publication_policy":
"review-required"` publishes only a revision someone other than its editor
approved (409 `review_required` otherwise; a later save needs a new approval).
Two publications of the same draft: the second gets 409. Publishing records `organization.definition.published` in the Office
event log, and the Office projection takes the organization, its areas,
missions and agents, and the definition version from it.

## Organization catalogs

A definition may carry a `catalog` section: the organization's tools and
rules for its nodes (protocol ADR 0021).

```json
"catalog": {
  "tools": {
    "mcp": [{"name": "github", "command": "github-mcp-server",
             "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": {"secret": "GITHUB_TOKEN"}}}],
    "skills": [{"name": "review", "git": "https://git.example.org/skills.git",
                "rev": "<full commit id>", "digest": "sha256:<tree digest>"}],
    "instructions": [{"name": "house-style", "text": "…"}]
  },
  "node_policy": {"commands": {"run.start": "confirm"}},
  "permissions": {"default": "ask", "read": "allow", "roles": {"reviewer": {"edit": "deny"}}}
}
```

It is drafted, reviewed, published and audited with the definition, and it
validates against the protocol's rules: secrets are `{secret: NAME}`
references each node resolves locally, skills come only from pinned Git,
and `node_policy` cannot name `catalog.apply`.

- **Assignment:** publishing a version whose `catalog` differs from the one in
  force makes it the organization's catalog; its `catalogVersion` is that
  definition version. A publication that leaves the catalog as it was
  assigns nothing.
- **Delivery:** Command sends `catalog.apply` to every node of the
  organization that accepted `organization.catalog.v1`, when the catalog
  changes and when a node connects without it. Each delivery has a per-node
  `applyRevision` above any the node holds, so nothing older ever replaces
  something newer. Nodes without the capability are listed as `unsupported`
  and sent nothing. `catalog.apply` cannot be sent through
  `/v1/nodes/<node>/commands`.
- **Rollback:** an earlier published version's catalog is put back as a new
  assignment, which nodes get as a newer revision.
- **Audit:** `catalog.assigned` (who, which version, which nodes) and
  `catalog.delivery` (each node's answer, its conflicts or error code) go to
  the organization's event log.

```text
GET  /v1/organizations/<org>/catalog           organization.read     (the catalog in force and each node's status)
POST /v1/organizations/<org>/catalog/rollback  organization.publish  {"definitionVersion": <published version>}
```

Each node's `status` is `applied`, `pending`, `sending`,
`awaiting_confirmation` (held for someone at the node), `denied`, `failed`
(with the node's `error.code`, such as `catalog_invalid` or
`catalog_stale`), `unreachable`, `unsupported`, or `none` when nothing is
assigned. Where a node's own policy is stricter than the organization's,
`delivery.conflicts` says which rule won.

## A2A

Command can speak [A2A 1.0](https://a2a-protocol.org/v1.0.1/specification/)
over its HTTP+JSON binding, so that external agents can start an
organization's missions
([ADR 0025](https://github.com/agentux-os/agentux/blob/main/docs/adr/0025-a2a-at-command-edge.md)).
It is off unless an operator sets `AGENTUX_COMMAND_A2A=on`, which needs an
https `AGENTUX_COMMAND_PUBLIC_URL`. Nodes never speak A2A: AUXP stays the
Command-to-node contract.

**Skills.** An organization offers only what its published definition lists
under `a2a.skills`. Each skill is one mission and the repository it works in:

```json
"a2a": {"skills": [{
  "id": "fix-bug", "name": "Fix a bug", "description": "Fixes a reported bug in the app",
  "mission_id": "fix", "repository": "https://git.example.org/acme/app.git",
  "tags": ["bugs"], "examples": ["The login button does nothing"]
}]}
```

A caller cannot choose a node, step, tool or policy, and the repository is
never shown to callers. A definition whose skills name a missing mission, or a
mission without a workflow, does not publish.

```text
GET  /a2a/<org>/.well-known/agent-card.json   organization.read  (no public card)
POST /a2a/<org>/message:send                  node.command       SendMessage
GET  /a2a/<org>/tasks/<task>                  organization.read  GetTask
GET  /a2a/<org>/tasks                         organization.read  ListTasks (contextId, status, pageSize ≤ 100, pageToken, statusTimestampAfter)
POST /a2a/<org>/tasks/<task>:cancel           node.command       CancelTask
```

- **Callers:** callers authenticate with an organization's service token as
  `Bearer`. A browser session is never accepted, so no page can act for a
  signed-in operator. Requests carry `A2A-Version: 1.0`, and anything else is
  refused with `VERSION_NOT_SUPPORTED`. Errors use the binding's
  `google.rpc.Status` shape, with an `ErrorInfo` reason for A2A errors.
- **Admission:** a message has text parts only (at most 32 KiB, in a request
  of at most 64 KiB). It names its skill in `metadata.skillId`, which may be
  left out when there is only one. It is admitted as a run of that mission
  under the newest published definition, with the message's text as the
  prompt.
  - A request refused before admission creates nothing: no task, no run.
  - `SendMessage` answers with the task as soon as the run exists, because
    runs can take hours. Callers follow it with `GetTask`.
  - A resend of the same `messageId` by the same caller is the same task.
- **Task state:** a task has its own id and context, never the run's. Its
  state comes from the run:
  - queued, held at a node or waiting for an approval: `TASK_STATE_SUBMITTED`;
  - an agent step running on a node: `TASK_STATE_WORKING`;
  - then `COMPLETED`, `FAILED`, `CANCELED`, or `REJECTED` (a gate or node
    refused it).

  A terminal state is kept, even if an operator resumes the run later. A
  failure says only that the mission did not succeed, never the run's error.
- **Cancelling:** `CancelTask` cancels the run as an operator would, and the
  node's policy still applies.
- **Limits:** a caller has at most `AGENTUX_COMMAND_A2A_MAX_ACTIVE_TASKS` (10)
  unfinished tasks per organization; more gets 429.
- **Audit:** the event log records `a2a.task.submitted`,
  `a2a.task.cancel_requested` and `a2a.request.denied` (who, which task, run
  and skill), never the message text.
- **Not supported:** streaming, push notifications, continuing a task
  (`taskId` in a message), non-text parts and the extended card.

### Delegating to external agents

A workflow step can hand work to an external A2A agent
([ADR 0029](https://github.com/agentux-os/agentux/blob/main/docs/adr/0029-a2a-outbound-delegation.md)).
This is off unless an operator sets `AGENTUX_COMMAND_A2A_OUTBOUND=on` and
`AGENTUX_COMMAND_A2A_SECRETS_DIR`. Where it is off, a `delegate` step fails
with that reason rather than being skipped.

**Peers.** The agents an organization may call are declared in its definition,
so they are reviewed and published like the rest of it:

```json
"a2a": {"peers": [{
  "id": "vendor", "url": "https://agents.example.org/a2a",
  "skills": ["classify"], "secret": "vendor-token"
}]}
```

- **Credential:** the peer's bearer credential is the file named by `secret`
  in the secrets directory. It is read at each call, so replacing the file
  rotates it.
- **What publishing refuses:**
  - a URL that is not `https`;
  - an IP address instead of a hostname;
  - credentials, a query or a fragment in the URL;
  - a port other than 443 unless `"port"` says so.
- **Internal peers:** a peer inside the network lists the narrow private
  ranges it may resolve to in `allowed_cidrs` (within 10/8, 172.16/12,
  192.168/16, 100.64/10 or fc00::/7).

**The step:**

```json
{ "id": "triage", "kind": "delegate", "peer_id": "vendor", "skill_id": "classify",
  "instructions": "Classify the reported problem.", "send_input": true,
  "timeout_minutes": 60, "next": ["review"] }
```

- **What is sent:** only `instructions`, plus the run's prompt when
  `send_input` is true. The repository, node names, paths, tokens and files
  stay inside. Put a gate before the step if a person must approve sending.
- **The connection:** before each call, Command resolves the peer's name and
  refuses the call if any address is loopback, link-local, private (outside
  `allowed_cidrs`), multicast, reserved or a metadata endpoint. It then
  connects only to the addresses it checked, with TLS verified against the
  registered name, no proxy and no redirects. Answers are limited to 1 MiB.
  On the host, also restrict Command's egress with the bundle's rules (see
  [Egress](deploy/README.md#egress)), so a resolver or routing change cannot
  widen it.
- **How it runs:** Command runs the step itself; no node is involved. It
  sends the message and follows the remote task by polling, from 15 seconds
  up to 5 minutes, on the run's own record, so a restart does not lose it.
  - A call that does not get through is retried with the same `messageId`.
  - A refusal fails the step.
  - An operator's resume sends a new message.
- **Cancelling:** when the deadline passes, when the peer asks for input or
  authentication, or when the run is cancelled, Command asks the peer to
  cancel, then checks until the task has ended. After an hour without
  confirmation, the step reports the delegation unresolved and emits
  `a2a.delegation.unresolved`, which notification routes can send to a
  channel.
- **What comes back:** the answer's text (up to 64 KiB), and the names and
  types of other parts, is kept on the step for operators. It is not passed
  to later steps, and nothing it links to is fetched.
- **Limits and audit:**
  - at most `AGENTUX_COMMAND_A2A_MAX_DELEGATIONS` (10) delegations in flight
    per organization;
  - audit events `a2a.delegation.sent`, `.completed`, `.failed`,
    `.cancel_requested` and `.unresolved`, which record ids, never text.

## Sonar reports

A mission run can carry a Sonar security and PQC readiness report: findings
and a CycloneDX CBOM. Reports are kept in PostgreSQL, one per run.

- **Publish:** `PUT /v1/organizations/{org}/runs/{run}/sonar-report`, with
  `node.command` or `organization.publish`, to a run the organization has.
  The answer is the teaser.
- **Read:** `GET …/sonar-report?mode=teaser` (the default) gives scores and
  each finding's id, severity, sector, title and category. `mode=full` gives
  everything, including targets, remediation and the CBOM, once the report is
  unlocked. Before that it answers `402 Payment Required` with the teaser.
- **Unlock:** `POST …/sonar-report/unlock` with `{"unlockToken": "…"}`, by an
  operator with `organization.publish`.

**The unlock token** comes from the billing system once the report is paid
for. It is a JWT signed with Ed25519 (`alg` `EdDSA`), with these claims:

| Claim | Value |
| --- | --- |
| `aud` | `agentux-command:sonar-unlock` |
| `org`, `run` | the organization and the run |
| `digest` | the report's `digestSha256`, from the teaser |
| `ref` | the payment's reference, kept as the report's `unlockRef` (at most 256 bytes) |
| `exp` | expiry, at most a day after `iat` (or after now, without `iat`) |

**The keys.** Command checks the signature against AgentUX billing's public
keys, which are built in (`sonar_reports::AGENTUX_BILLING_KEYS`). A paid
report therefore unlocks wherever Command runs, with nothing to configure,
and a new key arrives with a release. A token for another organization, run
or content is refused (`403`).

`AGENTUX_COMMAND_SONAR_UNLOCK_KEYS` changes that:
- unset: AgentUX billing's keys;
- `off`: nothing can be unlocked (`503`);
- a list of keys (the base64url `x` of each key's JWK, comma-separated):
  those keys **instead**, for an installation with its own billing. List
  AgentUX billing's keys too to keep accepting its tokens.

AgentUX billing's private key is kept as the repository secret
`SONAR_UNLOCK_SIGNING_KEY`. CI checks that it still signs what the built-in
keys verify. Your own billing keys are made like this:

```sh
openssl genpkey -algorithm ed25519 -out sonar-unlock-key.pem
openssl pkey -in sonar-unlock-key.pem -pubout -outform DER | tail -c 32 \
  | base64 -w0 | tr '+/' '-_' | tr -d '='   # AGENTUX_COMMAND_SONAR_UNLOCK_KEYS
```

**By hand.** When a payment is confirmed outside a billing system, sign the
token with the same key. The command needs no database, and the token is
valid for an hour by default (`--minutes`, at most a day):

```sh
agentux-command sonar-unlock-token --key sonar-unlock-key.pem \
  --organization acme --run run-1 --digest <digestSha256> --ref <payment reference>
```

An unlock belongs to the content it was paid for, so the digest covers the
findings and the CBOM:
- publishing the same content again keeps the unlock;
- publishing other content locks the report again;
- if the content changes while an unlock is in flight, the unlock answers
  `409`.

Publishing is audited as `sonar.report.published`, and the first unlock of a
report as `sonar.report.unlocked`.

## The whole workflow, end to end

`tests/end_to_end.rs` runs an organization from definition to finished
mission with nothing stubbed but the agents, and no model credentials. It
needs Linux or macOS and git, and runs in CI on every change:

```sh
cargo test --test end_to_end
```

1. A leader drafts the organization. Validation catches a broken step, the
   leader fixes it and publishes version 1.
2. A node (agentux-core's gateway in front of an agentuxd with scripted
   agents and a git project) enrolls with a token from this Command, pins it,
   connects and advertises its capabilities.
3. A mission run starts. Its agent step goes to the node as `run.start`.
4. The node's own run asks to approve its plan. The approval appears in the
   Office projection, a leader decides it, and the decision goes back to the
   node (`request.resolve`).
5. The node's run completes, and the mission's human-required gate asks for
   approval. A service token is refused (403), a person approves, and the
   action step finishes the mission.
6. The event log holds every step (definition, run, node and approval events),
   each with its actor and `definitionVersion`, and the Office projection
   shows the mission run and the node's run as completed, with the pull
   request the node opened as the run's artifact.

When a run request includes `nodeId`, Command validates that the node is
registered to the same organization before persisting the run. The node stays
pinned while offline: the run waits for that node and never silently falls
back to another one. If the node is removed or reassigned before a retry,
Command fails the step before sending another command.

To try it by hand, run Command with demo tokens and Office against it:

```sh
AGENTUX_COMMAND_DATABASE_URL=postgres://... AGENTUX_COMMAND_ADDR=127.0.0.1:8080 \
  AGENTUX_COMMAND_DEVELOPMENT_MODE=1 AGENTUX_COMMAND_INSECURE_DEMO_TOKENS=1 cargo run
# in agentux-apps:
COMMAND_URL=http://127.0.0.1:8080 COMMAND_TOKEN=demo-leader COMMAND_ORGANIZATION=acme npm run serve
```

Then edit and publish the organization in Office's editor
(`http://127.0.0.1:4173/editor.html`), enroll an AgentUX machine
(`aux node enroll <token>`, with a token from `POST /v1/enrollment-tokens`),
start a mission (`POST /v1/organizations/acme/runs`) and follow it on the
floor.

## Missions

A mission runs as its workflow from the organization's newest published
definition, and stays pinned to that version
([ADR 0020](https://github.com/agentux-os/agentux/blob/main/docs/adr/0020-command-workflows-without-temporal.md):
a state machine in PostgreSQL, no Temporal).

```text
POST /v1/organizations/<org>/runs                    node.command        {"missionId", "repository", "prompt", "title"?, "nodeId"?}
GET  /v1/organizations/<org>/runs                    organization.read   (newest first)
GET  /v1/organizations/<org>/runs/<run>              organization.read
POST /v1/organizations/<org>/runs/<run>/pause        node.command
POST /v1/organizations/<org>/runs/<run>/resume       node.command        (a failed run retries its step)
POST /v1/organizations/<org>/runs/<run>/cancel       node.command
GET  /v1/organizations/<org>/schedules              organization.read
POST /v1/organizations/<org>/schedules              node.command
GET  /v1/organizations/<org>/schedules/<schedule>   organization.read
PATCH /v1/organizations/<org>/schedules/<schedule>   node.command        {"expectedRevision", "schedule": {...}}
POST /v1/organizations/<org>/schedules/<schedule>/pause   node.command
POST /v1/organizations/<org>/schedules/<schedule>/resume  node.command
DELETE /v1/organizations/<org>/schedules/<schedule>  node.command        (soft delete)
```

- **agent** steps go to a node of the organization as AUXP `run.start` (see
  [Placement](#placement) for which node), with command id
  `<run>:<step>:<attempt>`, so a resend after a crash is the same command.
  The node's `run.completed` or `run.failed` ends the step. If Command
  missed those, it asks the node (`run.snapshot`) every minute. A step
  running longer than 24 h fails.
- **gate** steps request an approval in the Office (`approval.requested`, id
  `<run>-<step>-<attempt>`). A `human-required` gate is decided by a person
  (a signed-in operator) with `approval.decide`; a service token gets 403.
  Rejected, the run fails; resumed, the gate asks again.
- **action** steps are recorded as done (Command does not execute them).
- **Held at the node**: a node's policy may hold `run.start` for someone there
  to confirm (the default). The run waits (`held`) without retrying, and the
  node's `command.completed` starts the step, or fails it if it was rejected.
- **No node**: the run `waiting` with the reason, and it tries again every 30 s.
  **A node refusing** (its policy) or failing the step: the run `failed`,
  and resume retries the step as a new attempt.
- Every transition is saved with a revision check (two Command instances
  cannot both move a run) and goes into the event log as `mission.run.*`,
  with its actor and `definitionVersion`; the log is the run's audit trail.
  The Office projection shows each run with `kind: "mission"`. Due runs move
  on their own every 2 s, including after a restart.
- Schedules accept either a one-time UTC `runAt`, or a five-field cron
  expression plus an IANA `timezone`. `missedPolicy` is `skip`, `run_once`, or
  `run_all`; `concurrencyPolicy` is `skip`, `queue`, or `allow`. PostgreSQL
  records each intended firing with a stable run ID, and the worker claims due
  schedules using row locks so restarts and replicas do not create a second
  run for one occurrence. Scheduled runs still pass through node policy and
  human approval gates. Operators manage schedules in Office
  (`/office/schedules.html`) and in the Command console's Schedules view
  ([agentux-apps #23](https://github.com/agentux-os/agentux-apps/issues/23)),
  both on this API.

### Placement

A mission can declare what its node needs in the organization definition
(schema 1.0, an optional field):

```json
{ "id": "ship", "node_requirements": { "harnesses": ["codex"] } }
```

`harnesses` lists agent CLI ids as nodes report them in AUXP `harness.status`.
Publishing refuses any other requirement, because Command can only check
what nodes report. Placement uses only what each node last reported over AUXP:

- **Candidates:** nodes of the run's organization that are online (heard
  within the presence window) and have their command connection open.
- **Eligible:** the node's heartbeat status is not `draining` or `error`, and
  each required harness is in its `harness.status` inventory, `installed`,
  and not `signedIn: false`. A harness that cannot tell whether it is signed
  in is not refused. A node that reported no inventory has no harnesses.
- **Choice:** the eligible node with the fewest `capacity.activeRuns` from its
  heartbeat; the node id breaks ties. The same node state always gives the
  same node.
- **None eligible:** the run waits with a reason that names each candidate
  and why it was refused (for example, `node-a does not report harness codex;
  node-b is draining`). It tries again every minute, so a node that signs
  in or finishes draining picks it up.
- **Operator's node:** a run started with `nodeId` goes only to that node. If
  the node does not meet the requirements, the run waits with `the selected
  node ...` instead of moving to another node.

Each agent step records the chosen node and why in `steps.<step>.placement`
(`selected by the operator`, or for example `least busy eligible node (0
active runs, has codex); 2 of 3 connected nodes eligible`).

## Events

Every event Command takes (a node's reports, an approval decision, a
published definition) goes into the organization's event log in the same
transaction as the state it changes, deduplicated by `eventId`. Events carry
ADR 0015's envelope: the organization, `correlationId`, `actor` (`{"kind":
"user" | "service" | "operator" | "node", "id": …}`; a node's own events are
the node's) and, once the organization has a published definition,
`definitionVersion`.

```text
GET /v1/organizations/<org>/events?after=<cursor>&since=<time>&until=<time>&limit=<n>   organization.read
```

replays the log oldest first: after a cursor, within a time range (RFC 3339,
`since` inclusive, `until` exclusive), at most `limit` (100, up to 1000).
Each entry is `{"cursor": n, "event": {...}}`; `next` is the cursor to go on
from.

```text
GET /v1/organizations/<org>/events/stream?after=<cursor>   organization.read   (text/event-stream)
```

is the same log, live: what comes after the cursor (`after`, or the
`Last-Event-ID` a reconnecting `EventSource` sends by itself), then each event
as Command takes it. Each message is one event (`id:` its cursor,
`event: office.event`, `data:` the event). Delivery is at least once: dedupe
by `eventId`. `event: unavailable` means the log cannot be read at the moment;
the stream keeps trying. A slow reader is sent only as fast as it reads, and a
comment every 15 s keeps proxies from closing the stream. Signed-in operators'
browsers authenticate with their session cookie, which `EventSource` sends.
With event retention disabled, cursors remain replayable because the log is
kept. When retention is enabled, older events are archived and pruned from the
live event table; API replay covers retained events, while older history must
be recovered from the operator-managed archive ([Event retention](deploy/README.md#event-retention)).

With `AGENTUX_COMMAND_EVENTS_URL` set, Command also POSTs each event as JSON
to that URL (`Idempotency-Key: <eventId>`, and `Authorization: Bearer
<AGENTUX_COMMAND_EVENTS_TOKEN>` when that is set), from an outbox written in
the same transaction (ADR 0020): at least once, in order per organization (an
organization's next event waits while an earlier one fails), retried with a
backoff from 5 s to 10 min that survives restarts. Delivered events leave the
outbox after a day; one the sink has not taken in 7 days is dropped from it,
and stays in the event log for replay until event retention prunes it.

### Aggregates

```text
GET /v1/organizations/<org>/aggregates?from=<time>&to=<time>&groupBy=<node|harness|mission|outcome>&bucket=day   organization.read
```

gives the organization's reported cost and its incidents (node alerts and
failed runs) over a window, with data freshness. Costs are only what nodes
reported; runs without a reported cost are counted, not summed as zero.
[docs/aggregates.md](docs/aggregates.md) defines the `office-aggregates.v1`
semantics.

## Audit

The organization's event log is its audit trail. Besides what nodes report
and what runs do, it records, with the operator as `actor`:

| Event | When |
|---|---|
| `organization.definition.drafted`, `.replaced`, `.published` | a definition changes |
| `approval.resolved` | someone decides an approval (the decision, the reason) |
| `mission.run.*` | a run starts, is paused, resumed or cancelled (and every step it takes) |
| `node.command.sent` | an operator sends a node a command: the method, the command id and the outcome; never its params |
| `node.enrollment_tokens.issued`, `node.approved`, `node.revoked` | nodes join or leave |
| `auth.service_token.issued`, `.revoked` | service tokens change (never their secrets) |
| `audit.exported` | someone exports the trail |

```text
GET /v1/organizations/<org>/audit/export?since=<time>&until=<time>   audit.read   (application/x-ndjson)
```

exports it, oldest first. Each line is `{"cursor", "event", "prev", "hash"}`,
where `hash` is the hex sha256 of `prev`, a newline, and the line's compact
JSON without `hash`. `prev` is the line before's `hash`, empty for the first.
The last line is `{"organizationId", "count", "digest", "since", "until",
"exportedAt"}`, where `digest` is the last hash. Keep the digest apart from the
file: a line changed, dropped or reordered no longer chains to it. Free text
in events (`prompt`, `detail`, `message`, `body`, `answer`, `reason`) is
exported as `[redacted]`. One export carries at most 100,000 events
(`"truncated": true` beyond that), so export by time range.

To check a file in Python:

```python
import hashlib, json
lines = [json.loads(l) for l in open("audit.ndjson")]
prev = ""
for record in lines[:-1]:
    h = record.pop("hash")
    assert record["prev"] == prev
    assert h == hashlib.sha256((prev + "\n" + json.dumps(record, separators=(",", ":"), ensure_ascii=False)).encode()).hexdigest()
    prev = h
assert lines[-1]["digest"] == prev
```

## Office projection

**AgentUX Office is served at `/office/`** when `AGENTUX_COMMAND_OFFICE_DIR`
points at its versioned bundle (the image pins it by version and checksum).
The published image pins [Office 0.1.1](https://github.com/agentux-os/agentux-apps/releases/tag/office-v0.1.1)
and [Console 0.1.6](https://github.com/agentux-os/agentux-apps/releases/tag/console-v0.1.6),
and serves the console at `/console/` via `AGENTUX_COMMAND_CONSOLE_DIR`. Both share
Command's origin and OIDC session. Their browser requests use the operator's
`HttpOnly` session cookie; each API route checks that operator's organization
capabilities. No shared service token is placed in browser configuration or
forwarded on visitors' behalf. The Office config includes only the selected
organization and whether sign-in is configured. The Console config contains
only same-origin and sign-in flags. Only bundle web files are served, with a
strict content security policy. OIDC must be configured for interactive web
access; service tokens remain available for automation and CLI use.

```text
GET  /v1/office/projection?organizationId=<org>      organization.read in <org>
GET  /v1/organizations/<org>/runs/<run>/activity     organization.read in <org>
POST /v1/approvals/{approvalId}/resolve               approval.decide in the body's organization
```

`execution.activity` messages follow the typed activity and privacy bounds in
[AUXP Protocol](https://github.com/agentux-os/agentux-protocol). Command keeps
the node `eventId` and sequence in the durable organization event log and
exposes the nested typed activity from the run endpoint above. Use its `next`
cursor as `after` when reconnecting; duplicate event IDs are idempotent, and
events from other runs do not consume a page. The response reports the node's
current `nodePresence` and corresponding `freshness` (`fresh`, `degraded`,
`stale`, or `unknown`). Activity is returned only when a node sends it; Command
does not synthesize task, tool, delegation, or artifact events from run status.

Activity is stored in the organization's event log, so it follows the same
retention: kept indefinitely by default, archived and pruned with the rest of
the log when event retention is on
([Event retention](deploy/README.md#event-retention)). Each activity is
bounded by the v1 schema, which Command validates before storing it (IDs up to
128 characters, `summary` 2,000, at most 16 artifact references); the largest
it admits is about 43 KB of JSON, about 1.3 KB stored, and a typical tool event
is about 0.6 KB stored. A page holds at most 1,000 activities. Pages are read
through the partial index `office_events_activity_run_idx`, whatever plan
PostgreSQL chooses: measured on PostgreSQL 16 with 2,000,000 events over 50
organizations (30% activity), a page took 0.1–0.4 ms for an ordinary run and
for a run with 20,000 activities, early or late in its history.

For reconnect replay, durable cursors, ACK rules, legacy behavior and expired
cursor recovery limits, see [AUXP node event replay](docs/node-event-replay.md).

The projection is `office-projection.v1` from
[agentux-protocol](https://github.com/agentux-os/agentux-protocol), and
`tests/contract.rs` checks what Command serves against that schema (through
`auxp::schemas`, at the revision Command pins). What fills it:

- **Nodes' events.** A node's `run.*` events keep one entry per run in
  `runs` (its title, step, cost, branch, pull request, `status` and
  `nodeId`); `approval.requested` adds a pending approval (its `requestId` is
  the id, its `kind` the action); `artifact.available` adds to `artifacts`.
  `gate.completed`, `node.status_changed`, `node.alert` and `command.*` go to
  the timeline. Harness status and session traffic stay in the node registry
  (`GET /v1/nodes`).
- **Published definitions**: the organization, its areas, missions and
  agents, and `definitionVersion` ([Organization definitions](#organization-definitions)).
- **Nodes and freshness, when read.** `nodes` lists the organization's nodes
  as Command sees them at that moment (`presence` `online`, `degraded` or
  `offline`, `lastHeartbeatAt`, `connected`), and `freshness` follows them:
  `fresh` while every node reports, `degraded` while some do not, `stale`
  when none does. `projectedAt` is when the last event was taken.
- **Timeline.** `events` holds the latest 100; the whole log, from any
  cursor or time, is [replayed](#events) from
  `/v1/organizations/<org>/events`.

Operators authenticate as described in [Operator access](#operator-access);
the demo server also accepts `Bearer demo-leader` and `Bearer demo-observer`.

Projection responses carry `schemaVersion`, `definitionVersion`, `projectedAt`,
`source`, `freshness`, `lastEventId` and event replay metadata. Events use
organization/entity IDs, `eventId`, `nodeId` and a monotonic per-node sequence.
Both the in-memory and PostgreSQL stores deduplicate events before updating the
materialized read model. Approval mutations require an idempotency key and replay
the original decision on retry.

The local demo uses deterministic in-memory data. The deployed server requires
PostgreSQL and stores the append-only event log, per-node replay cursors,
materialized projection and organization-scoped approval idempotency records.
Event insertion, cursor advancement and projection update commit atomically.
The event table is hash-partitioned by organization and indexed by organization
and receive time for time-window replay and retention queries.
Operators can collect read-only partition-size and growth diagnostics with the
standalone `agentux-command-storage-report` command; detailed per-organization
aggregates are opt-in. See [the operations runbook](deploy/README.md#office-event-growth-report).
Events are kept indefinitely by default; an operator can turn on retention,
which archives old events and keeps projections verifiable through checkpoints
([Event retention](deploy/README.md#event-retention)).
Approval decisions are also appended to the event log, so the read model can be
rebuilt and checked against replay after restart. The Office JSON contract stays
independent of the storage implementation. Live updates depend on authenticated
organization sessions; Office keeps current by loading the projection once
and then following [the live stream](#events) from its `lastEventId`'s cursor.

The PostgreSQL-backed service requires `AGENTUX_COMMAND_DATABASE_URL`, connects to the
database, applies versioned migrations and only then listens for requests.
`/healthz` checks database connectivity. The command-server Quadlet receives
the PostgreSQL password through the Podman secret; the database URL does not
contain the password.

Build and run the tests locally (Rust stable; the PostgreSQL tests run when
`AGENTUX_COMMAND_TEST_DATABASE_URL` points at a test database, and are
skipped otherwise):

```sh
cargo build --release      # target/release/agentux-command, agentux-command-storage-report
cargo test
cargo clippy --all-targets -- -D warnings
```

The image the Quadlet runs, `ghcr.io/agentux-os/agentux-command`, is built
from `Containerfile` for amd64 and arm64 by `.github/workflows/image.yml`:
`:main` and `:sha-<12>` from `main`, `:X.Y.Z` and `:latest` from a `vX.Y.Z`
tag that matches `Cargo.toml`. Locally: `podman build -t agentux-command -f Containerfile .`

**Releases.** A pull request bumps `version` in `Cargo.toml`, `Cargo.lock` and
the image the Quadlet pins (`deploy/quadlet/agentux-command.container`); CI
checks they agree. Pushing the matching `vX.Y.Z` tag publishes the image
`:X.Y.Z` and the GitHub release with both binaries for x86_64 and aarch64, the
deploy bundle and the migrations (`.github/workflows/release.yml`).


