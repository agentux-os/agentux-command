//! The Office read model: an organization's projection, built from its event
//! log, and approval decisions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::Digest;

use crate::now_rfc3339;

pub mod aggregates;
mod growth;
mod migrations;
mod postgres;
pub mod retention;

pub use growth::{
    DetailedGrowth, GrowthReport, OrganizationGrowth, PartitionGrowth, collect_growth_report,
};
pub use migrations::{migrate, migration_versions};
pub use postgres::{
    PostgresStore, RUN_ACTIVITY_SQL, append_event, open_postgres, pool, with_env_password,
};

/// Events kept in a projection; older ones stay in the log only.
const PROJECTION_EVENT_LIMIT: usize = 100;

#[async_trait]
pub trait OfficeRepository: Send + Sync {
    async fn ping(&self) -> Result<(), Error>;
    async fn get_projection(&self, organization_id: &str) -> Result<Option<Projection>, Error>;
    async fn apply_event(&self, event: Event) -> Result<(), Error>;
    /// Durably records one authenticated node notification and, when present,
    /// applies its Office projection in the same transaction.
    async fn record_node_event(
        &self,
        _event: NodeEvent,
        _projection: Option<Event>,
        _require_contiguous: bool,
    ) -> Result<NodeEventReceipt, Error> {
        Err(Error::Storage(
            "node event ledger is not implemented by this store".into(),
        ))
    }
    /// Highest contiguous node sequence durably recorded by Command.
    async fn node_event_cursor(
        &self,
        _organization_id: &str,
        _node_id: &str,
    ) -> Result<i64, Error> {
        Ok(0)
    }
    /// Legacy event history below this sequence may have been acknowledged
    /// before Command had a verifiable receiver ledger.
    async fn node_event_history_gap(
        &self,
        _organization_id: &str,
        _node_id: &str,
    ) -> Result<Option<i64>, Error> {
        Ok(None)
    }
    /// Atomically replaces a node's current-state checkpoint and advances its
    /// verified cursor. Implementations must reject an unexpected starting cursor.
    async fn apply_node_checkpoint(
        &self,
        _checkpoint: NodeCheckpoint,
    ) -> Result<CheckpointReceipt, Error> {
        Err(Error::Storage(
            "node checkpoints are not implemented by this store".into(),
        ))
    }
    /// The most recent `(fromSequence, throughSequence)` interval a snapshot
    /// checkpoint skipped: events in it were never received.
    async fn node_checkpoint_gap(
        &self,
        _organization_id: &str,
        _node_id: &str,
    ) -> Result<Option<(i64, i64)>, Error> {
        Ok(None)
    }
    /// The node's latest committed checkpoint when its ACK has not yet been
    /// accepted by the node.
    async fn pending_checkpoint_ack(
        &self,
        _organization_id: &str,
        _node_id: &str,
    ) -> Result<Option<PendingCheckpointAck>, Error> {
        Ok(None)
    }
    /// Records that the node accepted the ACK for this checkpoint.
    async fn mark_checkpoint_acknowledged(
        &self,
        _organization_id: &str,
        _node_id: &str,
        _checkpoint_id: &str,
    ) -> Result<(), Error> {
        Ok(())
    }
    /// Part of an organization's event log, oldest first.
    async fn events(&self, organization_id: &str, replay: &Replay) -> Result<Vec<Logged>, Error>;
    /// The cost and incident facts of an organization for a report's window.
    async fn aggregate_facts(
        &self,
        organization_id: &str,
        query: &aggregates::Query,
    ) -> Result<aggregates::Facts, Error>;
    async fn resolve_approval(
        &self,
        approval_id: &str,
        request: ResolutionRequest,
    ) -> Result<ResolutionResponse, Error>;
}

/// A committed checkpoint whose `node.events.ack` the node has not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingCheckpointAck {
    pub checkpoint_id: String,
    pub requested_after_sequence: i64,
    pub high_water_sequence: i64,
}

/// The projection inventories carried by the accepted checkpoint contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointProjection {
    Approval,
    Artifact,
    Command,
    Gate,
    Harness,
    Limit,
    Node,
    NodeAlert,
    Run,
    Session,
    Task,
}

impl CheckpointProjection {
    pub const ALL: [Self; 11] = [
        Self::Approval,
        Self::Artifact,
        Self::Command,
        Self::Gate,
        Self::Harness,
        Self::Limit,
        Self::Node,
        Self::NodeAlert,
        Self::Run,
        Self::Session,
        Self::Task,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Artifact => "artifact",
            Self::Command => "command",
            Self::Gate => "gate",
            Self::Harness => "harness",
            Self::Limit => "limit",
            Self::Node => "node",
            Self::NodeAlert => "node_alert",
            Self::Run => "run",
            Self::Session => "session",
            Self::Task => "task",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckpointEntry {
    pub projection: CheckpointProjection,
    pub entry_id: String,
    /// `Some` is a complete projection state; `None` is a validated tombstone.
    pub state: Option<Value>,
    pub removed_at_sequence: Option<i64>,
    pub run_id: Option<String>,
}

/// A complete, already wire-validated checkpoint. Construction is restricted
/// to this module so partial page chains cannot reach the storage primitive.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NodeCheckpoint {
    organization_id: String,
    node_id: String,
    checkpoint_id: String,
    snapshot_id: String,
    requested_after_sequence: i64,
    high_water_sequence: i64,
    entries: Vec<CheckpointEntry>,
}

impl NodeCheckpoint {
    /// Creates a checkpoint after validating its identity, sequence range, and entries.
    pub fn from_validated_pages(
        organization_id: String,
        node_id: String,
        checkpoint_id: String,
        snapshot_id: String,
        requested_after_sequence: i64,
        high_water_sequence: i64,
        entries: Vec<CheckpointEntry>,
    ) -> Result<Self, Error> {
        if organization_id.is_empty()
            || node_id.is_empty()
            || checkpoint_id.is_empty()
            || snapshot_id.is_empty()
            || requested_after_sequence < 0
            || high_water_sequence < requested_after_sequence
        {
            return Err(Error::Invalid(
                "invalid checkpoint identity or sequence range".into(),
            ));
        }
        let mut ids = HashSet::new();
        for entry in &entries {
            if entry.entry_id.is_empty()
                || !entry
                    .entry_id
                    .starts_with(&format!("{}:", entry.projection.as_str()))
                || !ids.insert(entry.entry_id.clone())
            {
                return Err(Error::Invalid(
                    "checkpoint entry IDs must be unique and projection-prefixed".into(),
                ));
            }
            match (&entry.state, entry.removed_at_sequence) {
                (Some(state), None) if state.is_object() => {}
                (None, Some(sequence))
                    if sequence > requested_after_sequence && sequence <= high_water_sequence => {}
                _ => {
                    return Err(Error::Invalid(
                        "checkpoint entry state or tombstone is invalid".into(),
                    ));
                }
            }
            if let Some(state) = &entry.state {
                let object = state.as_object().unwrap();
                let identity = entry
                    .entry_id
                    .split_once(':')
                    .map(|(_, id)| id)
                    .unwrap_or_default();
                let identity_field = match entry.projection {
                    CheckpointProjection::Approval => "approvalId",
                    CheckpointProjection::Artifact => "artifactId",
                    CheckpointProjection::Command => "commandId",
                    CheckpointProjection::Gate => "gateId",
                    CheckpointProjection::Harness => "harnessId",
                    CheckpointProjection::Limit => "limitId",
                    CheckpointProjection::Node => "nodeId",
                    CheckpointProjection::NodeAlert => "alertId",
                    CheckpointProjection::Run => "runId",
                    CheckpointProjection::Session => "sessionId",
                    CheckpointProjection::Task => "taskId",
                };
                if object.get(identity_field).and_then(Value::as_str) != Some(identity)
                    || !object.get("currentState").is_some_and(Value::is_object)
                    || object
                        .get("currentState")
                        .and_then(Value::as_object)
                        .is_some_and(|v| v.is_empty())
                {
                    return Err(Error::Invalid(
                        "checkpoint state identity or currentState mismatch".into(),
                    ));
                }
                if matches!(
                    entry.projection,
                    CheckpointProjection::Approval
                        | CheckpointProjection::Artifact
                        | CheckpointProjection::Command
                        | CheckpointProjection::Gate
                        | CheckpointProjection::Run
                        | CheckpointProjection::Session
                        | CheckpointProjection::Task
                ) && object.get("organizationId").and_then(Value::as_str)
                    != Some(organization_id.as_str())
                {
                    return Err(Error::Invalid(
                        "checkpoint projection organization scope mismatch".into(),
                    ));
                }
                if entry.projection == CheckpointProjection::Node && identity != node_id {
                    return Err(Error::Invalid(
                        "checkpoint node projection scope mismatch".into(),
                    ));
                }
                if entry.projection == CheckpointProjection::Run
                    && (object.get("owner").and_then(Value::as_str) != Some("command")
                        || !object
                            .get("commandId")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.is_empty())
                        || !object
                            .get("missionId")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.is_empty())
                        || !object
                            .get("status")
                            .and_then(Value::as_str)
                            .is_some_and(|s| !s.is_empty()))
                {
                    return Err(Error::Invalid("run checkpoint is not command-owned".into()));
                }
            } else if entry.projection == CheckpointProjection::Run
                && entry.run_id.as_deref() != entry.entry_id.strip_prefix("run:")
            {
                return Err(Error::Invalid("run tombstone identity mismatch".into()));
            }
        }
        Ok(Self {
            organization_id,
            node_id,
            checkpoint_id,
            snapshot_id,
            requested_after_sequence,
            high_water_sequence,
            entries,
        })
    }
}

impl NodeCheckpoint {
    /// The strict artifact profile of `artifact.lifecycle.v1` (Protocol
    /// ADR 0020): every live artifact names its run, its exact revision,
    /// media type and length, and the URI of that revision on this node.
    pub fn require_artifact_lifecycle_profile(&self) -> Result<(), Error> {
        for entry in &self.entries {
            if entry.projection != CheckpointProjection::Artifact {
                continue;
            }
            let Some(state) = entry.state.as_ref().and_then(Value::as_object) else {
                continue;
            };
            let text = |key: &str| {
                state
                    .get(key)
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
            };
            let complete = match (text("artifactId"), text("revision")) {
                (Some(artifact_id), Some(revision)) => {
                    text("runId").is_some_and(|run| run.chars().count() <= 128)
                        && artifact_id.chars().count() <= 128
                        && revision.len() == 64
                        && revision
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        && text("mediaType").is_some_and(|media| media.chars().count() <= 127)
                        && state
                            .get("byteLength")
                            .and_then(Value::as_u64)
                            .is_some_and(|length| length <= 25 * 1024 * 1024)
                        && text("uri")
                            == Some(
                                format!("artifact://{}/{artifact_id}/{revision}", self.node_id)
                                    .as_str(),
                            )
                }
                _ => false,
            };
            if !complete {
                return Err(Error::Invalid(
                    "artifact checkpoint state is incomplete for artifact.lifecycle.v1".into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointReceipt {
    pub contiguous_sequence: i64,
    pub duplicate: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeEvent {
    pub organization_id: String,
    pub node_id: String,
    pub method: String,
    pub event_id: String,
    pub sequence: i64,
    /// SHA-256 of the normalized params; raw unprojected payloads are not
    /// retained in the replay ledger.
    pub payload_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeEventReceipt {
    pub contiguous_sequence: i64,
    pub duplicate: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    #[serde(default)]
    pub event_id: String,
    #[serde(default)]
    pub event_type: String,
    #[serde(default)]
    pub organization_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub occurred_at: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub received_at: String,
    #[serde(default)]
    pub sequence: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub correlation_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub causation_id: String,
    /// Who caused it (ADR 0015): `{"kind": "user" | "service" | "operator" |
    /// "node", "id": …}`. A node's events without one are the node's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<Value>,
    /// The organization definition the event happened under, when known
    /// (`definition-<n>`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub definition_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// An event as the log keeps it: its place in the organization's log, for
/// replay from a cursor.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Logged {
    pub cursor: i64,
    pub event: Event,
}

/// Which part of an organization's log to replay: after a cursor, within a
/// time range (when the event was taken), at most `limit` events.
#[derive(Debug, Clone, Default)]
pub struct Replay {
    pub after: i64,
    pub since: Option<chrono::DateTime<chrono::Utc>>,
    pub until: Option<chrono::DateTime<chrono::Utc>>,
    pub limit: i64,
    /// Optional mission-workspace filters. Both are applied before the page
    /// limit so `after` remains a resumable event-log cursor.
    pub run_id: Option<String>,
    pub event_type: Option<String>,
}

impl Replay {
    fn takes(&self, cursor: i64, event: &Event) -> bool {
        let at = chrono::DateTime::parse_from_rfc3339(&event.received_at).ok();
        cursor > self.after
            && self.since.is_none_or(|s| at.is_some_and(|at| at >= s))
            && self.until.is_none_or(|u| at.is_some_and(|at| at < u))
            && self.run_id.as_deref().is_none_or(|id| event.run_id == id)
            && self
                .event_type
                .as_deref()
                .is_none_or(|kind| event.event_type == kind)
    }
}

/// An event without a definition version happened under the one the
/// organization's projection has, when it has one.
pub(crate) fn stamp_definition(event: &mut Event, projection: &Projection) {
    if event.definition_version.is_empty()
        && !projection.definition_version.is_empty()
        && projection.definition_version != "definition-unknown"
    {
        event.definition_version = projection.definition_version.clone();
    }
}

/// The organization's nodes as Command sees them now (each with `id` and
/// `presence`: `online`, `degraded` or `offline`) replace the projected ones,
/// and set the freshness: `fresh` while every node reports, `degraded` while
/// some do not, `stale` when none does, since then nothing can bring the
/// projection up to date. Without nodes the stored freshness stands.
pub fn with_nodes(projection: &mut Projection, nodes: Vec<Object>) {
    if nodes.is_empty() {
        return;
    }
    let online = nodes
        .iter()
        .filter(|n| n.get("presence").and_then(Value::as_str) == Some("online"))
        .count();
    projection.freshness = match online {
        n if n == nodes.len() => "fresh",
        0 => "stale",
        _ => "degraded",
    }
    .into();
    projection.nodes = nodes;
}

/// The envelope fields of an AUXP message's params; the rest is the event's
/// data.
const ENVELOPE: &[&str] = &[
    "protocolVersion",
    "organizationId",
    "nodeId",
    "messageId",
    "occurredAt",
    "eventId",
    "sequence",
    "correlationId",
    "causationId",
    "definitionVersion",
];

/// The node events the Office log takes: what runs, approvals, gates,
/// artifacts, alerts and commands do. Harness status and session traffic
/// stay in the node registry.
const NODE_EVENTS: &[&str] = &[
    "node.status_changed",
    "node.alert",
    "run.accepted",
    "run.started",
    "run.updated",
    "run.completed",
    "run.failed",
    "approval.requested",
    "gate.completed",
    "artifact.available",
    "execution.activity",
    "command.denied",
    "command.completed",
];

/// The Office event for a node's AUXP event (`params` as the node sent
/// them), when the Office shows that kind. A node's approval is known by its
/// `requestId`, and its `kind` is the approval's action.
pub fn from_node_event(method: &str, params: &Value) -> Option<Event> {
    if !NODE_EVENTS.contains(&method) {
        return None;
    }
    let text = |key: &str| {
        params
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let mut data: Object = params.as_object()?.clone();
    data.retain(|k, _| !ENVELOPE.contains(&k.as_str()));
    if method == "approval.requested" {
        if !data.contains_key("id")
            && let Some(id) = data.get("requestId").cloned()
        {
            data.insert("id".into(), id);
        }
        if !data.contains_key("action")
            && let Some(kind) = data.get("kind").cloned()
        {
            data.insert("action".into(), kind);
        }
        // The node that asked: a decision goes back to it (request.resolve).
        if let Some(node) = params.get("nodeId").cloned() {
            data.insert("nodeId".into(), node);
        }
    }
    Some(Event {
        event_id: text("eventId"),
        event_type: method.into(),
        organization_id: text("organizationId"),
        node_id: text("nodeId"),
        run_id: if method == "execution.activity" {
            params
                .get("activity")
                .and_then(|activity| activity.get("runId"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        } else {
            text("runId")
        },
        occurred_at: text("occurredAt"),
        sequence: params.get("sequence").and_then(Value::as_i64).unwrap_or(0),
        correlation_id: text("correlationId"),
        causation_id: text("causationId"),
        definition_version: text("definitionVersion"),
        data: Some(Value::Object(data)),
        ..Event::default()
    })
}

/// Inserts `item` into `list`, or merges it into the one with the same `id`.
fn upsert(list: &mut Vec<Object>, item: Object) {
    match list.iter_mut().find(|o| o.get("id") == item.get("id")) {
        Some(existing) => existing.extend(item),
        None => list.push(item),
    }
}

/// Stamps what the log needs on an event it takes: when, and who for a
/// node's own events.
pub(crate) fn prepare(event: &mut Event) {
    if event.received_at.is_empty() {
        event.received_at = now_rfc3339();
    }
    if event.actor.is_none() && !event.node_id.is_empty() && !event.node_id.starts_with("command") {
        event.actor = Some(json!({"kind": "node", "id": event.node_id}));
    }
}

pub type Object = Map<String, Value>;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Projection {
    pub organization_id: String,
    pub schema_version: String,
    pub definition_version: String,
    pub projected_at: String,
    pub source: String,
    pub freshness: String,
    pub last_event_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_node_id: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub last_sequence: i64,
    #[serde(default)]
    pub cursors: BTreeMap<String, i64>,
    #[serde(default)]
    pub organization: Object,
    #[serde(default)]
    pub areas: Vec<Object>,
    #[serde(default)]
    pub missions: Vec<Object>,
    #[serde(default)]
    pub agents: Vec<Object>,
    #[serde(default)]
    pub nodes: Vec<Object>,
    #[serde(default)]
    pub runs: Vec<Object>,
    #[serde(default)]
    pub approvals: Vec<Object>,
    #[serde(default)]
    pub artifacts: Vec<Object>,
    #[serde(default)]
    pub events: Vec<Event>,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ResolutionRequest {
    #[serde(deserialize_with = "crate::nullable")]
    pub organization_id: String,
    #[serde(deserialize_with = "crate::nullable")]
    pub decision: String,
    #[serde(
        skip_serializing_if = "String::is_empty",
        deserialize_with = "crate::nullable"
    )]
    pub reason: String,
    #[serde(deserialize_with = "crate::nullable")]
    pub idempotency_key: String,
    /// Who decides: set by the server from the caller, never from the body.
    #[serde(skip)]
    pub actor: Option<Value>,
    /// Where the decision was made (`{"kind": "slack", "id": "ops"}`, or
    /// `{"kind": "command"}` for Office, the console and the API): set by
    /// the server, never from the body.
    #[serde(skip)]
    pub channel: Option<Value>,
}

/// The data of an `approval.resolved` event.
pub(crate) fn resolution_data(approval_id: &str, request: &ResolutionRequest) -> Value {
    let mut data = json!({"approvalId": approval_id, "decision": request.decision, "reason": request.reason, "idempotencyKey": request.idempotency_key});
    if let Some(channel) = &request.channel {
        data["decidedThrough"] = channel.clone();
    }
    data
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolutionResponse {
    pub ok: bool,
    pub organization_id: String,
    pub approval_id: String,
    pub decision: String,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub idempotent_replay: bool,
}

/// A request the read model refuses, shaped as agentux-protocol's
/// approval-resolution `conflict`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Conflict {
    pub code: String,
    pub message: String,
}

#[derive(Debug)]
pub enum Error {
    Conflict(Conflict),
    Invalid(String),
    Storage(String),
}

impl Error {
    fn conflict(code: &str, message: impl Into<String>) -> Self {
        Error::Conflict(Conflict {
            code: code.into(),
            message: message.into(),
        })
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Conflict(c) => f.write_str(&c.message),
            Error::Invalid(message) | Error::Storage(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

/// An in-memory read model with a demo organization: the demo server and
/// tests.
pub struct Store {
    state: Mutex<MemoryState>,
}

struct MemoryCheckpoint {
    ack: PendingCheckpointAck,
    digest: String,
    acknowledged: bool,
}

struct MemoryState {
    projections: HashMap<String, Projection>,
    /// Approval status by organization and approval.
    approvals: HashMap<(String, String), String>,
    /// Decisions by organization, approval and idempotency key.
    decisions: HashMap<(String, String, String), ResolutionResponse>,
    events: HashSet<(String, String)>,
    /// The last sequence by organization and node.
    sequences: HashMap<(String, String), i64>,
    /// Every event taken, in order, with its cursor.
    log: Vec<Logged>,
    node_events: HashMap<(String, String, i64), NodeEvent>,
    node_event_ids: HashMap<(String, String, String), i64>,
    node_event_cursors: HashMap<(String, String), i64>,
    checkpoints: HashMap<(String, String), MemoryCheckpoint>,
    checkpoint_entries: HashMap<(String, String, String), CheckpointEntry>,
    checkpoint_gaps: Vec<(String, String, i64, i64)>,
    aggregates: aggregates::Folded,
}

fn objects(value: Value) -> Vec<Object> {
    serde_json::from_value(value).unwrap_or_default()
}

impl Default for Store {
    fn default() -> Self {
        Self::new()
    }
}

impl Store {
    pub fn new() -> Self {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let expires = (chrono::Utc::now() + chrono::Duration::hours(1))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let demo = Projection {
            organization_id: "org-demo".into(),
            schema_version: "office-projection.v1".into(),
            definition_version: "definition-3".into(),
            projected_at: now.clone(),
            source: "command-memory".into(),
            freshness: "fresh".into(),
            last_event_id: "evt-107".into(),
            last_sequence: 7,
            cursors: BTreeMap::from([("node-01".into(), 7)]),
            organization: serde_json::from_value(
                json!({"id": "org-demo", "name": "Acme Robotics"}),
            )
            .unwrap(),
            areas: objects(
                json!([{"id": "area-engineering", "name": "Engineering"}, {"id": "area-operations", "name": "Operations"}]),
            ),
            missions: objects(
                json!([{"id": "mission-release", "areaId": "area-engineering", "name": "Ship release", "status": "active"}]),
            ),
            agents: objects(
                json!([{"id": "agent-atlas", "name": "Atlas", "status": "active", "missionId": "mission-release"}]),
            ),
            nodes: objects(json!([{"id": "node-01", "status": "online", "lastHeartbeatAt": now}])),
            runs: objects(
                json!([{"id": "run-01", "missionId": "mission-release", "status": "waiting", "nodeId": "node-01"}]),
            ),
            approvals: objects(
                json!([{"id": "approval-01", "runId": "run-01", "status": "pending", "action": "publish", "expiresAt": expires}]),
            ),
            artifacts: Vec::new(),
            events: vec![Event {
                event_id: "evt-107".into(),
                event_type: "approval.requested".into(),
                organization_id: "org-demo".into(),
                node_id: "node-01".into(),
                run_id: "run-01".into(),
                occurred_at: now.clone(),
                received_at: now,
                sequence: 7,
                correlation_id: "corr-01".into(),
                ..Event::default()
            }],
            ..Projection::default()
        };
        Self {
            state: Mutex::new(MemoryState {
                projections: HashMap::from([("org-demo".into(), demo)]),
                approvals: HashMap::from([(
                    ("org-demo".into(), "approval-01".into()),
                    "pending".into(),
                )]),
                decisions: HashMap::new(),
                events: HashSet::from([("org-demo".into(), "evt-107".into())]),
                sequences: HashMap::from([(("org-demo".into(), "node-01".into()), 7)]),
                log: Vec::new(),
                node_events: HashMap::new(),
                node_event_ids: HashMap::new(),
                node_event_cursors: HashMap::new(),
                checkpoints: HashMap::new(),
                checkpoint_entries: HashMap::new(),
                checkpoint_gaps: Vec::new(),
                aggregates: aggregates::Folded::default(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The decision itself, under the lock: the response, the approval's run,
    /// and whether it is a replay.
    fn decide(
        &self,
        approval_id: &str,
        request: &ResolutionRequest,
    ) -> Result<(ResolutionResponse, Option<String>), Error> {
        let mut state = self.lock();
        let key = (
            request.organization_id.clone(),
            approval_id.to_string(),
            request.idempotency_key.clone(),
        );
        if let Some(previous) = state.decisions.get(&key) {
            return Ok((
                ResolutionResponse {
                    idempotent_replay: true,
                    ..previous.clone()
                },
                None,
            ));
        }
        let approval_key = (request.organization_id.clone(), approval_id.to_string());
        match state.approvals.get(&approval_key).map(String::as_str) {
            None => return Err(Error::conflict("not_found", "approval not found")),
            Some("pending") => {}
            Some(_) => {
                return Err(Error::conflict(
                    "already_decided",
                    "approval already decided",
                ));
            }
        }
        let response = ResolutionResponse {
            ok: true,
            organization_id: request.organization_id.clone(),
            approval_id: approval_id.to_string(),
            decision: request.decision.clone(),
            idempotency_key: request.idempotency_key.clone(),
            idempotent_replay: false,
        };
        state.decisions.insert(key, response.clone());
        state
            .approvals
            .insert(approval_key, request.decision.clone());
        let run_id = state
            .projections
            .get(&request.organization_id)
            .and_then(|p| {
                p.approvals
                    .iter()
                    .find(|a| a.get("id").and_then(Value::as_str) == Some(approval_id))
            })
            .and_then(|a| a.get("runId").and_then(Value::as_str))
            .unwrap_or_default()
            .to_string();
        Ok((response, Some(run_id)))
    }
}

#[async_trait]
impl OfficeRepository for Store {
    async fn ping(&self) -> Result<(), Error> {
        Ok(())
    }

    async fn get_projection(&self, organization_id: &str) -> Result<Option<Projection>, Error> {
        Ok(self.lock().projections.get(organization_id).cloned())
    }

    async fn apply_event(&self, mut event: Event) -> Result<(), Error> {
        validate_event(&event)?;
        prepare(&mut event);
        let mut state = self.lock();
        apply_memory_event(&mut state, event)
    }

    async fn record_node_event(
        &self,
        event: NodeEvent,
        projection: Option<Event>,
        require_contiguous: bool,
    ) -> Result<NodeEventReceipt, Error> {
        if event.organization_id.is_empty()
            || event.node_id.is_empty()
            || event.event_id.is_empty()
            || event.sequence < 1
        {
            return Err(Error::Invalid(
                "node event requires authenticated identity, eventId and positive sequence".into(),
            ));
        }
        let mut state = self.lock();
        let stream = (event.organization_id.clone(), event.node_id.clone());
        let id_key = (
            event.organization_id.clone(),
            event.node_id.clone(),
            event.event_id.clone(),
        );
        let cursor = state.node_event_cursors.get(&stream).copied().unwrap_or(0);
        let sequence_key = (
            event.organization_id.clone(),
            event.node_id.clone(),
            event.sequence,
        );
        if let Some(previous) = state.node_events.get(&sequence_key) {
            if previous.organization_id == event.organization_id
                && previous.event_id == event.event_id
                && previous.method == event.method
                && previous.payload_digest == event.payload_digest
            {
                let mut contiguous = cursor;
                loop {
                    let next = (
                        event.organization_id.clone(),
                        event.node_id.clone(),
                        contiguous.saturating_add(1),
                    );
                    if !state.node_events.contains_key(&next) {
                        break;
                    }
                    contiguous += 1;
                }
                state.node_event_cursors.insert(stream, contiguous);
                return Ok(NodeEventReceipt {
                    contiguous_sequence: contiguous,
                    duplicate: true,
                });
            }
            return Err(Error::conflict(
                "event_identity_conflict",
                "node event sequence was reused with different content",
            ));
        }
        if state.node_event_ids.contains_key(&id_key) {
            return Err(Error::conflict(
                "event_identity_conflict",
                "node event ID was reused at a different sequence",
            ));
        }
        // Rows that predate the ledger are represented by the migrated cursor;
        // their payloads are no longer available for identity verification.
        if event.sequence <= cursor {
            return Ok(NodeEventReceipt {
                contiguous_sequence: cursor,
                duplicate: true,
            });
        }
        if require_contiguous && event.sequence != cursor.saturating_add(1) {
            return Err(Error::conflict(
                "event_sequence_gap",
                format!(
                    "expected node event sequence {}, received {}",
                    cursor + 1,
                    event.sequence
                ),
            ));
        }
        if let Some(projection) = projection {
            let projection_cursor = state
                .sequences
                .get(&(event.organization_id.clone(), event.node_id.clone()))
                .copied()
                .unwrap_or(0);
            if projection.sequence > projection_cursor {
                apply_memory_event(&mut state, projection)?;
            }
        }
        state.node_events.insert(sequence_key, event.clone());
        state.node_event_ids.insert(id_key, event.sequence);
        let mut contiguous = cursor;
        loop {
            let next = (
                event.organization_id.clone(),
                event.node_id.clone(),
                contiguous.saturating_add(1),
            );
            if !state.node_events.contains_key(&next) {
                break;
            }
            contiguous += 1;
        }
        state.node_event_cursors.insert(stream, contiguous);
        Ok(NodeEventReceipt {
            contiguous_sequence: contiguous,
            duplicate: false,
        })
    }

    async fn node_event_cursor(&self, organization_id: &str, node_id: &str) -> Result<i64, Error> {
        Ok(self
            .lock()
            .node_event_cursors
            .get(&(organization_id.to_string(), node_id.to_string()))
            .copied()
            .unwrap_or(0))
    }

    async fn node_event_history_gap(
        &self,
        organization_id: &str,
        node_id: &str,
    ) -> Result<Option<i64>, Error> {
        Ok(self
            .lock()
            .checkpoint_gaps
            .iter()
            .filter(|(org, node, _, _)| org == organization_id && node == node_id)
            .map(|(_, _, _, through)| *through)
            .max())
    }

    async fn node_checkpoint_gap(
        &self,
        organization_id: &str,
        node_id: &str,
    ) -> Result<Option<(i64, i64)>, Error> {
        Ok(self
            .lock()
            .checkpoint_gaps
            .iter()
            .filter(|(org, node, _, _)| org == organization_id && node == node_id)
            .map(|(_, _, from, through)| (*from, *through))
            .max_by_key(|(_, through)| *through))
    }

    async fn pending_checkpoint_ack(
        &self,
        organization_id: &str,
        node_id: &str,
    ) -> Result<Option<PendingCheckpointAck>, Error> {
        Ok(self
            .lock()
            .checkpoints
            .get(&(organization_id.to_string(), node_id.to_string()))
            .filter(|checkpoint| !checkpoint.acknowledged)
            .map(|checkpoint| checkpoint.ack.clone()))
    }

    async fn mark_checkpoint_acknowledged(
        &self,
        organization_id: &str,
        node_id: &str,
        checkpoint_id: &str,
    ) -> Result<(), Error> {
        if let Some(checkpoint) = self
            .lock()
            .checkpoints
            .get_mut(&(organization_id.to_string(), node_id.to_string()))
            .filter(|checkpoint| checkpoint.ack.checkpoint_id == checkpoint_id)
        {
            checkpoint.acknowledged = true;
        }
        Ok(())
    }

    async fn apply_node_checkpoint(
        &self,
        checkpoint: NodeCheckpoint,
    ) -> Result<CheckpointReceipt, Error> {
        let mut state = self.lock();
        let key = (
            checkpoint.organization_id.clone(),
            checkpoint.node_id.clone(),
        );
        let cursor = state.node_event_cursors.get(&key).copied().unwrap_or(0);
        let serialized =
            serde_json::to_vec(&checkpoint).map_err(|e| Error::Invalid(e.to_string()))?;
        let digest = format!("{:x}", sha2::Sha256::digest(serialized));
        if let Some(prior) = state.checkpoints.get(&key) {
            if prior.ack.checkpoint_id == checkpoint.checkpoint_id
                && prior.ack.high_water_sequence == checkpoint.high_water_sequence
                && prior.digest == digest
            {
                return Ok(CheckpointReceipt {
                    contiguous_sequence: prior.ack.high_water_sequence,
                    duplicate: true,
                });
            }
            if prior.ack.checkpoint_id == checkpoint.checkpoint_id {
                return Err(Error::conflict(
                    "checkpoint_identity_conflict",
                    "checkpoint ID was reused with different content",
                ));
            }
        }
        if cursor != checkpoint.requested_after_sequence {
            return Err(Error::conflict(
                "checkpoint_cursor_conflict",
                "checkpoint starting cursor is stale",
            ));
        }
        let prefix = (
            checkpoint.organization_id.clone(),
            checkpoint.node_id.clone(),
        );
        state
            .checkpoint_entries
            .retain(|(org, node, _), _| org != &prefix.0 || node != &prefix.1);
        for entry in checkpoint.entries.iter().cloned() {
            state.checkpoint_entries.insert(
                (prefix.0.clone(), prefix.1.clone(), entry.entry_id.clone()),
                entry,
            );
        }
        if checkpoint.high_water_sequence > checkpoint.requested_after_sequence {
            state.checkpoint_gaps.push((
                prefix.0.clone(),
                prefix.1.clone(),
                checkpoint.requested_after_sequence + 1,
                checkpoint.high_water_sequence,
            ));
        }
        state.checkpoints.insert(
            key.clone(),
            MemoryCheckpoint {
                ack: PendingCheckpointAck {
                    checkpoint_id: checkpoint.checkpoint_id,
                    requested_after_sequence: checkpoint.requested_after_sequence,
                    high_water_sequence: checkpoint.high_water_sequence,
                },
                digest,
                acknowledged: false,
            },
        );
        state
            .node_event_cursors
            .insert(key, checkpoint.high_water_sequence);
        Ok(CheckpointReceipt {
            contiguous_sequence: checkpoint.high_water_sequence,
            duplicate: false,
        })
    }

    async fn aggregate_facts(
        &self,
        organization_id: &str,
        _query: &aggregates::Query,
    ) -> Result<aggregates::Facts, Error> {
        // The memory store is for development: it hands over every fact,
        // and the report keeps those of the window.
        let state = self.lock();
        Ok(aggregates::Facts {
            runs: state
                .aggregates
                .runs
                .iter()
                .filter(|((org, _, _), _)| org == organization_id)
                .map(|(_, fact)| fact.clone())
                .collect(),
            incidents: state
                .aggregates
                .incidents
                .iter()
                .filter(|((org, _), _)| org == organization_id)
                .map(|(_, incident)| incident.clone())
                .collect(),
            last_event_received_at: state
                .log
                .iter()
                .rev()
                .find(|logged| logged.event.organization_id == organization_id)
                .map(|logged| logged.event.received_at.clone()),
            nodes_with_history_gaps: state
                .checkpoint_gaps
                .iter()
                .filter(|(org, _, _, _)| org == organization_id)
                .map(|(_, node, _, _)| node.clone())
                .collect(),
        })
    }

    async fn events(&self, organization_id: &str, replay: &Replay) -> Result<Vec<Logged>, Error> {
        Ok(self
            .lock()
            .log
            .iter()
            .filter(|l| {
                l.event.organization_id == organization_id && replay.takes(l.cursor, &l.event)
            })
            .take(replay.limit.max(0) as usize)
            .cloned()
            .collect())
    }

    async fn resolve_approval(
        &self,
        approval_id: &str,
        request: ResolutionRequest,
    ) -> Result<ResolutionResponse, Error> {
        validate_resolution(&request)?;
        let (response, run_id) = self.decide(approval_id, &request)?;
        let Some(run_id) = run_id else {
            return Ok(response);
        };
        // In the log as in PostgreSQL: who decided, and how.
        use sha2::{Digest, Sha256};
        let identity = Sha256::digest(
            format!(
                "{}\0{approval_id}\0{}",
                request.organization_id, request.idempotency_key
            )
            .as_bytes(),
        );
        let resolution = Event {
            event_id: format!("approval-resolved-{}", hex::encode(identity)),
            event_type: "approval.resolved".into(),
            organization_id: request.organization_id.clone(),
            node_id: "command.approvals".into(),
            run_id: run_id.clone(),
            occurred_at: now_rfc3339(),
            correlation_id: if run_id.is_empty() {
                approval_id.to_string()
            } else {
                run_id
            },
            actor: request.actor.clone(),
            data: Some(resolution_data(approval_id, &request)),
            ..Event::default()
        };
        self.apply_event(resolution).await?;
        Ok(response)
    }
}

fn apply_memory_event(state: &mut MemoryState, mut event: Event) -> Result<(), Error> {
    validate_event(&event)?;
    prepare(&mut event);
    let event_key = (event.organization_id.clone(), event.event_id.clone());
    if state.events.contains(&event_key) {
        return Ok(());
    }
    let stream = (event.organization_id.clone(), event.node_id.clone());
    let last = state.sequences.get(&stream).copied().unwrap_or(0);
    if event.sequence == 0 {
        event.sequence = last + 1;
    }
    if event.sequence <= last {
        return Err(Error::Invalid(format!(
            "event sequence {} is not after {last} for {}/{}",
            event.sequence, stream.0, stream.1
        )));
    }
    let mut projection = state
        .projections
        .get(&event.organization_id)
        .cloned()
        .unwrap_or_else(|| Projection {
            source: "command-memory".into(),
            ..empty_projection(&event.organization_id)
        });
    stamp_definition(&mut event, &projection);
    apply_projection_event(&mut projection, &event)?;
    state.events.insert(event_key);
    state.sequences.insert(stream, event.sequence);
    let data = event.data.as_ref();
    if event.event_type == "approval.requested" {
        let id = data
            .and_then(|d| d.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        state
            .approvals
            .insert((event.organization_id.clone(), id.into()), "pending".into());
    } else if event.event_type == "approval.resolved" {
        let id = data
            .and_then(|d| d.get("approvalId"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let decision = data
            .and_then(|d| d.get("decision"))
            .and_then(Value::as_str)
            .unwrap_or("");
        state
            .approvals
            .insert((event.organization_id.clone(), id.into()), decision.into());
    }
    state.aggregates.fold(&event);
    state
        .projections
        .insert(event.organization_id.clone(), projection);
    let cursor = state.log.len() as i64 + 1;
    state.log.push(Logged { cursor, event });
    Ok(())
}

pub(crate) fn validate_event(event: &Event) -> Result<(), Error> {
    // Command's own streams (`command.*`) may leave the sequence to the log.
    let numbered =
        event.sequence >= 1 || (event.sequence == 0 && event.node_id.starts_with("command."));
    if event.event_id.is_empty() || event.organization_id.is_empty() || !numbered {
        return Err(Error::Invalid(
            "event requires eventId, organizationId and positive sequence".into(),
        ));
    }
    let resolved = event.event_type == "approval.resolved";
    if event.event_type == "approval.requested" || resolved {
        let Some(data) = event.data.as_ref().and_then(Value::as_object) else {
            return Err(Error::Invalid(format!(
                "decode {} data: not an object",
                event.event_type
            )));
        };
        let key = if resolved { "approvalId" } else { "id" };
        if data
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty()
        {
            return Err(Error::Invalid(format!(
                "{} data requires {key}",
                event.event_type
            )));
        }
        if resolved
            && !matches!(
                data.get("decision").and_then(Value::as_str),
                Some("approved" | "rejected")
            )
        {
            return Err(Error::Invalid(
                "approval.resolved data has invalid decision".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_resolution(request: &ResolutionRequest) -> Result<(), Error> {
    if request.organization_id.is_empty() {
        return Err(Error::conflict(
            "stale_version",
            "organizationId is required",
        ));
    }
    if request.decision != "approved" && request.decision != "rejected" {
        return Err(Error::conflict(
            "denied",
            "decision must be approved or rejected",
        ));
    }
    if request.idempotency_key.is_empty() {
        return Err(Error::conflict(
            "stale_version",
            "idempotencyKey is required",
        ));
    }
    Ok(())
}

pub(crate) fn empty_projection(organization_id: &str) -> Projection {
    Projection {
        organization_id: organization_id.into(),
        schema_version: "office-projection.v1".into(),
        definition_version: "definition-unknown".into(),
        projected_at: now_rfc3339(),
        source: "command-postgres".into(),
        freshness: "fresh".into(),
        organization: serde_json::from_value(json!({"id": organization_id})).unwrap(),
        ..Projection::default()
    }
}

pub(crate) fn apply_projection_event(
    projection: &mut Projection,
    event: &Event,
) -> Result<(), Error> {
    projection.organization_id = event.organization_id.clone();
    projection.schema_version = "office-projection.v1".into();
    if projection.definition_version.is_empty() {
        projection.definition_version = "definition-unknown".into();
    }
    projection.projected_at = event.received_at.clone();
    if projection.source.is_empty() {
        projection.source = "command-postgres".into();
    }
    projection.freshness = "fresh".into();
    projection.last_event_id = event.event_id.clone();
    projection.last_node_id = event.node_id.clone();
    projection.last_sequence = event.sequence;
    let cursor = projection.cursors.entry(event.node_id.clone()).or_insert(0);
    if event.sequence > *cursor {
        *cursor = event.sequence;
    }
    projection.events.push(event.clone());
    if projection.events.len() > PROJECTION_EVENT_LIMIT {
        let excess = projection.events.len() - PROJECTION_EVENT_LIMIT;
        projection.events.drain(..excess);
    }
    let data = || event.data.clone().unwrap_or(Value::Null);
    if event.event_type == "approval.requested" {
        let Value::Object(mut approval) = data() else {
            return Err(Error::Invalid(
                "approval.requested data is not an object".into(),
            ));
        };
        approval.insert("status".into(), Value::String("pending".into()));
        projection.approvals.push(approval);
    }
    if event.event_type == "organization.definition.published"
        && let Some(Value::Object(data)) = &event.data
    {
        if let Some(version) = data.get("definition_version").and_then(Value::as_i64) {
            projection.definition_version = format!("definition-{version}");
        }
        if let Some(Value::Object(organization)) = data.get("organization") {
            projection.organization = organization.clone();
        }
        let objects = |key: &str| -> Option<Vec<Object>> {
            data.get(key)
                .and_then(|v| serde_json::from_value(v.clone()).ok())
        };
        if let Some(areas) = objects("areas") {
            projection.areas = areas;
        }
        if let Some(missions) = objects("missions") {
            projection.missions = missions;
        }
        if let Some(agents) = objects("agents") {
            projection.agents = agents;
        }
    }
    let run_status = match event.event_type.as_str() {
        "run.accepted" => Some("accepted"),
        "run.started" | "run.updated" => Some("running"),
        "run.completed" => Some("completed"),
        "run.failed" => Some("failed"),
        _ => None,
    };
    if let Some(status) = run_status {
        let mut run = data().as_object().cloned().unwrap_or_default();
        let id = run
            .remove("runId")
            .or_else(|| (!event.run_id.is_empty()).then(|| Value::String(event.run_id.clone())));
        if let Some(id) = id {
            // A node's own word for the state (`waiting`, `paused`, ...) wins
            // over the method's while the run goes on.
            let state = run.remove("state");
            let status = match (status, state) {
                ("running", Some(Value::String(s))) if !s.is_empty() => s,
                _ => status.to_string(),
            };
            run.insert("id".into(), id);
            run.insert("status".into(), Value::String(status));
            if !event.node_id.is_empty() {
                run.insert("nodeId".into(), Value::String(event.node_id.clone()));
            }
            run.insert("updatedAt".into(), Value::String(event.occurred_at.clone()));
            // A run's pull request is its artifact (AUXP has artifact.available
            // for others; nodes report pull requests on the run).
            if let Some(Value::Object(pr)) = run.get("pullRequest").cloned() {
                let uri = pr.get("url").and_then(Value::as_str).unwrap_or_default();
                let number = pr.get("number").map(|n| n.to_string()).unwrap_or_default();
                let mut artifact = Object::new();
                let id = if uri.is_empty() {
                    format!("pr-{}-{number}", run["id"].as_str().unwrap_or_default())
                } else {
                    uri.to_string()
                };
                artifact.insert("id".into(), Value::String(id));
                artifact.insert("kind".into(), Value::String("pull_request".into()));
                if !uri.is_empty() {
                    artifact.insert("uri".into(), Value::String(uri.into()));
                }
                artifact.insert(
                    "name".into(),
                    Value::String(format!("Pull request #{number}")),
                );
                artifact.insert("runId".into(), run["id"].clone());
                if !event.node_id.is_empty() {
                    artifact.insert("nodeId".into(), Value::String(event.node_id.clone()));
                }
                upsert(&mut projection.artifacts, artifact);
            }
            upsert(&mut projection.runs, run);
        }
    }
    if event.event_type.starts_with("mission.run.")
        && let Some(Value::Object(data)) = &event.data
    {
        let mut run = Object::new();
        for (from, to) in [
            ("runId", "id"),
            ("missionId", "missionId"),
            ("workflowId", "workflowId"),
            ("status", "status"),
            ("step", "step"),
            ("error", "error"),
        ] {
            if let Some(value) = data.get(from) {
                run.insert(to.into(), value.clone());
            }
        }
        run.insert("kind".into(), Value::String("mission".into()));
        run.insert(
            "definitionVersion".into(),
            Value::String(event.definition_version.clone()),
        );
        run.insert("updatedAt".into(), Value::String(event.occurred_at.clone()));
        if run.contains_key("id") {
            upsert(&mut projection.runs, run);
        }
    }
    if event.event_type == "artifact.available" {
        let mut artifact = data().as_object().cloned().unwrap_or_default();
        let id = artifact
            .get("artifactId")
            .or_else(|| artifact.get("id"))
            .cloned()
            .unwrap_or_else(|| Value::String(event.event_id.clone()));
        artifact.insert("id".into(), id);
        if !event.node_id.is_empty() {
            artifact.insert("nodeId".into(), Value::String(event.node_id.clone()));
        }
        if !event.run_id.is_empty() {
            artifact.insert("runId".into(), Value::String(event.run_id.clone()));
        }
        upsert(&mut projection.artifacts, artifact);
    }
    // Typed artifact activity (Protocol ADR 0020): a revision becomes the
    // artifact's current one, or the artifact is removed.
    if event.event_type == "execution.activity" {
        let activity = data().get("activity").cloned().unwrap_or_default();
        match activity.get("type").and_then(Value::as_str) {
            Some("artifact_available") => {
                for reference in activity
                    .get("artifacts")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    let mut artifact = Object::new();
                    for key in ["artifactId", "sha256", "mediaType", "byteLength", "uri"] {
                        if let Some(value) = reference.get(key) {
                            artifact.insert(key.into(), value.clone());
                        }
                    }
                    let Some(id) = artifact.get("artifactId").cloned() else {
                        continue;
                    };
                    artifact.insert("id".into(), id);
                    for key in ["agentId", "roleId", "summary"] {
                        if let Some(value) = activity.get(key) {
                            artifact.insert(key.into(), value.clone());
                        }
                    }
                    artifact.insert("nodeId".into(), Value::String(event.node_id.clone()));
                    artifact.insert("runId".into(), Value::String(event.run_id.clone()));
                    upsert(&mut projection.artifacts, artifact);
                }
            }
            Some("artifact_removed") => {
                let id = activity.get("artifactId");
                projection.artifacts.retain(|artifact| {
                    artifact.get("id") != id
                        || artifact.get("nodeId").and_then(Value::as_str)
                            != Some(event.node_id.as_str())
                });
            }
            _ => {}
        }
    }
    if event.event_type == "approval.resolved" {
        let Value::Object(resolution) = data() else {
            return Err(Error::Invalid(
                "approval.resolved data is not an object".into(),
            ));
        };
        for approval in &mut projection.approvals {
            if approval.get("id") == resolution.get("approvalId") {
                approval.insert(
                    "status".into(),
                    resolution.get("decision").cloned().unwrap_or(Value::Null),
                );
                if let Some(channel) = resolution.get("decidedThrough") {
                    approval.insert("decidedThrough".into(), channel.clone());
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(id: &str, org: &str, node: &str, sequence: i64) -> Event {
        Event {
            event_id: id.into(),
            event_type: "run.updated".into(),
            organization_id: org.into(),
            node_id: node.into(),
            sequence,
            ..Event::default()
        }
    }

    #[tokio::test]
    async fn deduplicates_events_and_keeps_the_last_sequence() {
        let store = Store::new();
        let e = event("evt-1", "org-demo", "node-01", 8);
        store.apply_event(e.clone()).await.unwrap();
        store.apply_event(e).await.unwrap();
        let projection = store.get_projection("org-demo").await.unwrap().unwrap();
        assert_eq!(projection.last_event_id, "evt-1");
        assert_eq!(projection.last_sequence, 8);
    }

    fn raw_node_event(sequence: i64, event_id: &str, payload: Value) -> NodeEvent {
        NodeEvent {
            organization_id: "org-a".into(),
            node_id: "node-a".into(),
            method: "run.updated".into(),
            event_id: event_id.into(),
            sequence,
            payload_digest: payload.to_string(),
        }
    }

    #[tokio::test]
    async fn node_event_ledger_deduplicates_exact_retries_and_rejects_conflicts_and_gaps() {
        let store = Store::new();
        let first = raw_node_event(1, "evt-1", json!({"state": "running"}));
        let receipt = store
            .record_node_event(first.clone(), None, true)
            .await
            .unwrap();
        assert_eq!(receipt.contiguous_sequence, 1);
        assert!(!receipt.duplicate);

        let retry = store.record_node_event(first, None, true).await.unwrap();
        assert_eq!(retry.contiguous_sequence, 1);
        assert!(retry.duplicate);

        assert!(
            store
                .record_node_event(
                    raw_node_event(1, "different-id", json!({"state": "running"})),
                    None,
                    true,
                )
                .await
                .is_err()
        );
        assert!(
            store
                .record_node_event(
                    raw_node_event(1, "evt-1", json!({"state": "failed"})),
                    None,
                    true,
                )
                .await
                .is_err()
        );
        assert!(
            store
                .record_node_event(
                    raw_node_event(2, "evt-1", json!({"state": "running"})),
                    None,
                    true,
                )
                .await
                .is_err()
        );
        assert!(
            store
                .record_node_event(
                    raw_node_event(3, "evt-3", json!({"state": "running"})),
                    None,
                    true,
                )
                .await
                .is_err()
        );
        assert_eq!(store.node_event_cursor("org-a", "node-a").await.unwrap(), 1);
    }

    #[tokio::test]
    async fn legacy_node_gaps_are_staged_without_advancing_the_contiguous_ack() {
        let store = Store::new();
        let later = store
            .record_node_event(raw_node_event(2, "evt-2", json!({})), None, false)
            .await
            .unwrap();
        assert_eq!(later.contiguous_sequence, 0);
        let earlier = store
            .record_node_event(raw_node_event(1, "evt-1", json!({})), None, false)
            .await
            .unwrap();
        assert_eq!(earlier.contiguous_sequence, 2);
    }

    #[test]
    fn freshness_follows_the_organizations_nodes() {
        let mut projection = empty_projection("acme");
        let nodes = |states: &[(&str, &str)]| -> Vec<Object> {
            states
                .iter()
                .map(|(n, p)| objects(json!([{"id": n, "presence": p}])).remove(0))
                .collect()
        };
        with_nodes(&mut projection, Vec::new());
        assert_eq!(projection.freshness, "fresh", "no nodes: as stored");
        with_nodes(
            &mut projection,
            nodes(&[("n1", "online"), ("n2", "offline")]),
        );
        assert_eq!(projection.freshness, "degraded");
        assert_eq!(projection.nodes.len(), 2);
        with_nodes(&mut projection, nodes(&[("n1", "degraded")]));
        assert_eq!(projection.freshness, "stale");
        with_nodes(&mut projection, nodes(&[("n1", "online")]));
        assert_eq!(projection.freshness, "fresh");
    }

    fn node_event(method: &str, sequence: i64, extra: Value) -> Event {
        let mut params = json!({
            "protocolVersion": "v1", "organizationId": "acme", "nodeId": "node-1",
            "messageId": format!("m-{sequence}"), "occurredAt": "2026-10-22T12:00:00Z",
            "eventId": format!("e-{sequence}"), "sequence": sequence,
        });
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        from_node_event(method, &params).unwrap()
    }

    #[tokio::test]
    async fn typed_artifact_activity_updates_and_removes_the_artifact() {
        let store = Store::new();
        let sha = |c: char| c.to_string().repeat(64);
        let activity = |kind: Value| {
            let mut activity = json!({
                "schemaVersion": "v1", "activityId": "a", "missionId": "m1",
                "runId": "command-run-1", "agentId": "agent-1", "roleId": "implementer",
                "summary": "Artifact Report is available",
            });
            activity
                .as_object_mut()
                .unwrap()
                .extend(kind.as_object().unwrap().clone());
            json!({ "activity": activity })
        };
        let available = |revision: &str| {
            activity(json!({"type": "artifact_available", "artifacts": [{
                "artifactId": "art-1", "mediaType": "text/markdown", "byteLength": 7,
                "sha256": revision, "uri": format!("artifact://node-1/art-1/{revision}"),
            }]}))
        };
        store
            .apply_event(node_event("execution.activity", 1, available(&sha('a'))))
            .await
            .unwrap();
        store
            .apply_event(node_event("execution.activity", 2, available(&sha('b'))))
            .await
            .unwrap();
        let p = store.get_projection("acme").await.unwrap().unwrap();
        assert_eq!(p.artifacts.len(), 1, "an update keeps the artifact");
        let artifact = &p.artifacts[0];
        assert_eq!(artifact["id"], "art-1");
        assert_eq!(artifact["sha256"], sha('b'));
        assert_eq!(
            artifact["uri"],
            format!("artifact://node-1/art-1/{}", sha('b'))
        );
        assert_eq!(artifact["runId"], "command-run-1");
        assert_eq!(artifact["nodeId"], "node-1");
        assert_eq!(artifact["agentId"], "agent-1");

        store
            .apply_event(node_event(
                "execution.activity",
                3,
                activity(json!({"type": "artifact_removed", "artifactId": "art-1",
                    "summary": "Artifact removed"})),
            ))
            .await
            .unwrap();
        let p = store.get_projection("acme").await.unwrap().unwrap();
        assert!(p.artifacts.is_empty(), "{:?}", p.artifacts);
    }

    #[test]
    fn the_artifact_lifecycle_checkpoint_profile_requires_the_exact_revision() {
        let revision = "c".repeat(64);
        let entry = |state: Value| CheckpointEntry {
            projection: CheckpointProjection::Artifact,
            entry_id: "artifact:art-1".into(),
            state: Some(state),
            removed_at_sequence: None,
            run_id: Some("run-1".into()),
        };
        let complete = json!({
            "artifactId": "art-1", "organizationId": "acme", "runId": "run-1",
            "revision": revision, "mediaType": "text/plain", "byteLength": 3,
            "uri": format!("artifact://node-1/art-1/{revision}"),
            "currentState": {"artifactId": "art-1", "revision": revision},
        });
        let checkpoint = |state: Value| {
            NodeCheckpoint::from_validated_pages(
                "acme".into(),
                "node-1".into(),
                "cp-1".into(),
                "snap-1".into(),
                0,
                4,
                vec![entry(state)],
            )
            .unwrap()
        };
        checkpoint(complete.clone())
            .require_artifact_lifecycle_profile()
            .unwrap();
        let mut tombstone = entry(complete.clone());
        tombstone.state = None;
        tombstone.removed_at_sequence = Some(3);
        NodeCheckpoint::from_validated_pages(
            "acme".into(),
            "node-1".into(),
            "cp-2".into(),
            "snap-2".into(),
            0,
            4,
            vec![tombstone],
        )
        .unwrap()
        .require_artifact_lifecycle_profile()
        .unwrap();

        for (field, value) in [
            ("runId", Value::Null),
            ("revision", json!("C".repeat(64))),
            ("mediaType", Value::Null),
            ("byteLength", json!(25 * 1024 * 1024 + 1)),
            ("uri", json!(format!("artifact://node-2/art-1/{revision}"))),
            ("uri", json!("https://example.com/report")),
        ] {
            let mut state = complete.clone();
            if value.is_null() {
                state.as_object_mut().unwrap().remove(field);
            } else {
                state[field] = value.clone();
            }
            assert!(
                checkpoint(state)
                    .require_artifact_lifecycle_profile()
                    .is_err(),
                "{field}: {value}"
            );
        }
    }

    #[tokio::test]
    async fn node_events_project_runs_approvals_and_artifacts() {
        assert!(from_node_event("harness.status", &json!({})).is_none());
        let store = Store::new();
        for event in [
            node_event(
                "run.updated",
                1,
                json!({"runId": "r1", "state": "waiting", "title": "Fix", "costUsd": 0.5}),
            ),
            node_event(
                "approval.requested",
                2,
                json!({"runId": "r1", "requestId": "q1", "kind": "push", "title": "Push?"}),
            ),
            node_event(
                "artifact.available",
                3,
                json!({"runId": "r1", "artifactId": "a1", "name": "report.md"}),
            ),
            node_event(
                "run.completed",
                4,
                json!({"runId": "r1", "state": "done", "costUsd": 0.9}),
            ),
        ] {
            store.apply_event(event).await.unwrap();
        }
        let p = store.get_projection("acme").await.unwrap().unwrap();
        assert_eq!(p.runs.len(), 1, "one run, updated in place");
        let run = &p.runs[0];
        assert_eq!(
            (run["id"].as_str(), run["status"].as_str()),
            (Some("r1"), Some("completed"))
        );
        assert_eq!(
            (run["title"].as_str(), run["costUsd"].as_f64()),
            (Some("Fix"), Some(0.9))
        );
        assert_eq!(run["nodeId"], "node-1");
        let approval = &p.approvals[0];
        assert_eq!(
            (
                approval["id"].as_str(),
                approval["action"].as_str(),
                approval["status"].as_str()
            ),
            (Some("q1"), Some("push"), Some("pending"))
        );
        assert_eq!(p.artifacts[0]["id"], "a1");
        assert_eq!(p.events.len(), 4);
        assert_eq!(
            p.events[0].actor,
            Some(json!({"kind": "node", "id": "node-1"}))
        );
        assert!(
            p.events[0]
                .data
                .as_ref()
                .unwrap()
                .get("protocolVersion")
                .is_none(),
            "the envelope is the event's, not its data"
        );
    }

    #[tokio::test]
    async fn returns_the_original_approval_for_an_idempotent_retry() {
        let store = Store::new();
        let request = ResolutionRequest {
            organization_id: "org-demo".into(),
            decision: "approved".into(),
            reason: "reviewed".into(),
            idempotency_key: "idem-01".into(),
            ..ResolutionRequest::default()
        };
        let first = store
            .resolve_approval("approval-01", request.clone())
            .await
            .unwrap();
        assert!(!first.idempotent_replay);
        let replay = store
            .resolve_approval("approval-01", request)
            .await
            .unwrap();
        assert!(replay.idempotent_replay);
        assert_eq!(replay.decision, "approved");
    }

    #[tokio::test]
    async fn keeps_node_sequences_and_event_ids_per_organization() {
        let store = Store::new();
        for org in ["org-a", "org-b"] {
            store
                .apply_event(event("evt-shared", org, "node-01", 1))
                .await
                .unwrap();
        }
        for org in ["org-a", "org-b"] {
            let projection = store.get_projection(org).await.unwrap().unwrap();
            assert_eq!(projection.last_sequence, 1);
            assert_eq!(projection.organization_id, org);
            assert_eq!(projection.last_event_id, "evt-shared");
        }
    }

    #[test]
    fn execution_activity_maps_only_contract_fields_and_uses_nested_run_id() {
        let params = json!({
            "organizationId": "acme",
            "nodeId": "node-1",
            "eventId": "event-1",
            "sequence": 7,
            "activity": {
                "schemaVersion": "v1",
                "activityId": "activity-1",
                "missionId": "mission-1",
                "runId": "run-1",
                "agentId": "agent-a",
                "roleId": "worker",
                "type": "task_created",
                "taskId": "task-1",
                "taskName": "Review",
                "status": "pending",
                "summary": "Review requested.",
            }
        });
        let event = from_node_event("execution.activity", &params).unwrap();
        assert_eq!(event.run_id, "run-1");
        assert_eq!(event.event_type, "execution.activity");
        assert_eq!(event.sequence, 7);
        assert_eq!(event.data.as_ref().unwrap()["activity"]["taskId"], "task-1");
        assert!(event.data.as_ref().unwrap().get("organizationId").is_none());
    }

    #[tokio::test]
    async fn activity_replay_filters_by_run_without_advancing_on_other_runs() {
        let store = Store::new();
        for (id, run, sequence) in [("e1", "run-a", 1), ("e2", "run-b", 2), ("e3", "run-a", 3)] {
            let mut event = event(id, "acme", "node-1", sequence);
            event.event_type = "execution.activity".into();
            event.run_id = run.into();
            event.data = Some(json!({"activity": {"runId": run}}));
            store.apply_event(event).await.unwrap();
        }
        let page = store
            .events(
                "acme",
                &Replay {
                    run_id: Some("run-a".into()),
                    event_type: Some("execution.activity".into()),
                    limit: 1,
                    ..Replay::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            page.iter()
                .map(|e| e.event.event_id.as_str())
                .collect::<Vec<_>>(),
            ["e1"]
        );
        let next = page[0].cursor;
        let page = store
            .events(
                "acme",
                &Replay {
                    after: next,
                    run_id: Some("run-a".into()),
                    event_type: Some("execution.activity".into()),
                    limit: 1,
                    ..Replay::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            page.iter()
                .map(|e| e.event.event_id.as_str())
                .collect::<Vec<_>>(),
            ["e3"]
        );
    }

    #[tokio::test]
    async fn scopes_approval_idempotency_by_organization_and_approval() {
        let store = Store::new();
        let mut request = ResolutionRequest {
            organization_id: "org-demo".into(),
            decision: "approved".into(),
            idempotency_key: "shared-key".into(),
            ..ResolutionRequest::default()
        };
        let first = store
            .resolve_approval("approval-01", request.clone())
            .await
            .unwrap();
        assert!(!first.idempotent_replay);
        request.organization_id = "org-other".into();
        match store.resolve_approval("approval-01", request).await {
            Err(Error::Conflict(c)) => assert_eq!(c.code, "not_found"),
            other => panic!("expected not_found, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn keeps_independent_node_cursors() {
        let store = Store::new();
        store
            .apply_event(event("evt-node-a", "org-demo", "node-a", 9))
            .await
            .unwrap();
        store
            .apply_event(event("evt-node-b", "org-demo", "node-b", 3))
            .await
            .unwrap();
        let projection = store.get_projection("org-demo").await.unwrap().unwrap();
        assert_eq!(projection.cursors["node-a"], 9);
        assert_eq!(projection.cursors["node-b"], 3);
    }

    #[tokio::test]
    async fn seeds_the_demo_node_cursor_from_its_projection() {
        let store = Store::new();
        assert!(
            store
                .apply_event(event("evt-old-demo", "org-demo", "node-01", 6))
                .await
                .is_err()
        );
    }

    #[test]
    fn conflicts_use_the_protocol_shape() {
        let conflict = Conflict {
            code: "already_decided".into(),
            message: "approval already decided".into(),
        };
        assert_eq!(
            serde_json::to_value(conflict).unwrap(),
            json!({"code": "already_decided", "message": "approval already decided"})
        );
    }

    #[tokio::test]
    async fn checkpoint_commit_advances_cursor_records_gap_and_retries_idempotently() {
        let store = Store::new();
        let checkpoint = NodeCheckpoint::from_validated_pages(
            "acme".into(),
            "node-1".into(),
            "cp-1".into(),
            "snap-1".into(),
            0,
            4,
            vec![],
        )
        .unwrap();
        let first = store
            .apply_node_checkpoint(checkpoint.clone())
            .await
            .unwrap();
        assert_eq!(
            first,
            CheckpointReceipt {
                contiguous_sequence: 4,
                duplicate: false
            }
        );
        assert_eq!(store.node_event_cursor("acme", "node-1").await.unwrap(), 4);
        assert_eq!(
            store
                .node_event_history_gap("acme", "node-1")
                .await
                .unwrap(),
            Some(4)
        );
        let retry = store.apply_node_checkpoint(checkpoint).await.unwrap();
        assert_eq!(
            retry,
            CheckpointReceipt {
                contiguous_sequence: 4,
                duplicate: true
            }
        );
    }

    #[tokio::test]
    async fn checkpoint_rejects_stale_cursor_without_advancing_it() {
        let store = Store::new();
        let checkpoint = NodeCheckpoint::from_validated_pages(
            "acme".into(),
            "node-1".into(),
            "cp-1".into(),
            "snap-1".into(),
            2,
            4,
            vec![],
        )
        .unwrap();
        assert!(store.apply_node_checkpoint(checkpoint).await.is_err());
        assert_eq!(store.node_event_cursor("acme", "node-1").await.unwrap(), 0);
        assert_eq!(
            store
                .node_event_history_gap("acme", "node-1")
                .await
                .unwrap(),
            None
        );
    }
}
