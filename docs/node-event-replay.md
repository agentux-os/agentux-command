# AUXP node event replay in Command

Command negotiates `execution.activity.v1` and `node.event_replay.v1` from the
authenticated node's `node.hello` and returns only the supported intersection.
The accepted list is stored before Command acknowledges the hello and is
reloaded with node state after a restart. A node without the replay capability
keeps the existing live event behavior; Command does not send it replay or ACK
commands.

Every authenticated notification is recorded by organization, node, sequence,
event ID, method and a SHA-256 digest of its normalized params (excluding the
delivery-specific `messageId`); unprojected raw payloads are not retained.
Organization and node identity are bound to the
authenticated credential or WebSocket and overwrite the values in the message
before persistence. Exact retries are idempotent. Reusing a new
event ID at an existing sequence, changing the payload for an existing event,
or reusing an event ID at another sequence is rejected. For replay-capable
nodes, a sequence gap is rejected without moving the cursor. Legacy nodes may
deliver out of order; Command stages those records but only advances the ACK
cursor when every sequence from the prior cursor is present.

For projected event types, the identity/digest ledger row, contiguous cursor
and Office event projection commit in the same PostgreSQL transaction. An ACK
is sent on the authenticated WebSocket only after that commit and only through
the highest contiguous sequence. If a message arrives over HTTP without an open command
connection, its successful HTTP response follows the durable commit; the next
`node.resume` carries that stored cursor.

The node registry is a separate read model written through an asynchronous
writer. Its projection may not yet be durable when the ledger ACK is sent;
non-Office summaries such as `harness.status` can therefore be lost on a
Command crash in that interval. See Command #79. The durable ACK guarantee
covers the event ledger and transactional Office projection, not that registry
summary.

Command currently retains the receiver ledger indefinitely; there is no Command
retention or pruning setting for these rows. Migration 013 seeded legacy
cursors from node and Office high-water marks, which cannot prove that every
earlier sequence was received. Migration 014 derives the verified contiguous
prefix from ledger rows and preserves the old resume cursor. The currently
stored accepted-capability list is replaced on each hello, so its absence
cannot prove the node never received a replay ACK in an earlier session. A
lower cursor could therefore ask Core to replay events it has already pruned.
If the old cursor exceeds the verified prefix, Command persists
`history_gap_through_sequence` and includes a `historyGap` marker in the run
activity response. That marker reports that historical activity may be
incomplete; it does not invent missing events or advance the resume cursor.
This conservative migration can leave a stale high cursor on a node that
never negotiated replay, so automatic recovery of its still-retained older
events is deferred until Command can establish durable historical ACK
provenance. Payloads predating the ledger cannot be verified against an old
event ID; old Office entries remain protected by their own event identity.
New rows receive full duplicate and conflict checks.

On a WebSocket reconnect, Command sends `node.resume` with its durable cursor and
validates the returned replay metadata. What happens when the node reports
`cursor_expired` depends on whether both sides negotiated
`node.snapshot_checkpoint.v1` (AUXP ADR 0016). Command accepts that
capability only together with `node.event_replay.v1`, and only with
PostgreSQL.

With the capability, Command takes an atomic node snapshot checkpoint:

1. It sends `node.snapshot` with a new `checkpointId`, the expired cursor as
   `requestedAfterSequence` and `pageSize` 100, then follows `nextPageToken`
   until the last page. Each page request has its own `commandId`; a page that
   times out is asked again with the same `commandId` (up to three times).
2. It keeps the exact bytes of every page result and validates the whole
   chain with `auxp::snapshot::validate_page_chain`, then checks that the
   chain's organization, node, checkpoint and starting cursor are the ones it
   asked for. Nothing is written while pages arrive.
3. In one transaction it replaces the node's eleven checkpoint projection
   inventories, records the history gap `(requestedAfterSequence,
   highWaterSequence]` and moves its cursor to `highWaterSequence`
   (`apply_node_checkpoint`).
4. Only after that commit it sends `node.events.ack` with
   `acknowledgementType: "snapshot_checkpoint"`, the `checkpointId` and
   `throughSequence` equal to `highWaterSequence`. Its `commandId` is
   `ack-<checkpointId>`, so a resend is the same command to the node.
5. When the node accepts the ACK, Command records it
   (`command_node_checkpoints.acknowledged_at`), replaces the node's cached
   runs with the checkpoint's run inventory and sends `node.resume` again
   from the high-water mark. Later events are applied contiguously and
   acknowledged as usual.

An invalid, refused, foreign or incomplete snapshot writes nothing and leaves
the cursor where it was; Command then falls back to the per-run refresh below.
If the connection drops after the commit but before the node accepts the ACK,
the next connection sends the pending ACK before `node.resume`. A node that
refuses that ACK is logged and does not hold the stream back.

The run activity API reports the skipped interval as
`historyGap: {"kind": "snapshot_checkpoint", "fromSequence", "throughSequence"}`.
The checkpoint carries current state only: activity, approvals, audit and
Office timeline events inside the gap are not recreated.

Without the capability (older nodes, or the in-memory demo server), Command
requests `run.snapshot` for runs currently known in that node's registry and
replaces those cached run summaries. It does not pretend that a run snapshot
recreates missing activity, audit, or Office timeline events, and it does not
advance the node-wide cursor or ACK across the gap: `run.snapshot` is per-run
and cannot prove every run and event stream is covered. Cursor expiry on such
a node still requires operator intervention.

Nodes built before AUXP defined heartbeat states (agentux-core through
76a8476) send `node.heartbeat` with `status: "online"`. Command reads it as
`ready`, the state it meant, so those nodes stay connected.

## Artifact lifecycle

Command accepts `artifact.lifecycle.v1` (AUXP ADR 0020) only with PostgreSQL and
only together with `execution.activity.v1`, `node.event_replay.v1` and
`node.snapshot_checkpoint.v1`, as the protocol requires.

- **Activities:** every `execution.activity` passes
  `auxp::validate_with_capabilities`. An `artifact_removed` from a node that
  did not negotiate the whole lifecycle is refused and not recorded. Under the
  capability, each `artifact_available` reference must name its exact revision
  on the sending node, as `artifact://<nodeId>/<artifactId>/<sha256>`. The
  Office projection keeps one entry per artifact with its current revision,
  replaced by an update and taken away by a removal.
- **Checkpoints:** with the capability, every live artifact in a checkpoint must
  carry `runId`, `revision`, `mediaType`, `byteLength` and its exact `uri` on
  that node (`require_artifact_lifecycle_profile`). Otherwise the checkpoint
  is invalid and the cursor does not move.
- **Downloads:**
  `GET /v1/organizations/{org}/nodes/{node}/artifacts/{artifactId}/{sha256}`
  (`organization.read`) reads the revision from its node with `artifact.get`,
  256 KiB at a time over the command connection. Every chunk is checked
  against the identity, digest and offset that were asked for. The assembled
  bytes are checked against the declared length and the SHA-256 before
  anything is returned. Chunk answers are not kept in the command answer
  cache. The response is an attachment (`application/octet-stream`,
  `X-Content-Type-Options: nosniff`) with the artifact's media type in
  `X-Artifact-Media-Type`.
  - **Responses:**
    - `409`: the node did not negotiate the lifecycle;
    - `503`: the node is not connected;
    - `404`: the node does not have the revision;
    - `410`: its retention ended;
    - `502`: the node sent invalid or mismatching bytes.
  - The generic `/v1/nodes/{node}/commands` route refuses `artifact.get`.
