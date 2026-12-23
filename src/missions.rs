//! Missions run as workflows (ADR 0015, ADR 0020): a run is pinned to the
//! published definition version it started under and walks its workflow's
//! steps as an explicit state machine kept in the database.
//!
//! - **agent** steps go to a node as AUXP `run.start`, with a command id
//!   derived from the run, the step and the attempt, so a resend after a
//!   crash is the same command. The step finishes with the node's
//!   `run.completed` or `run.failed`; if Command missed those, it asks the
//!   node (`run.snapshot`) when the step is due.
//! - **gate** steps request an approval in the Office; a `human-required`
//!   gate is decided only by a human with `approval.decide`.
//! - **action** steps (and kinds Command does not execute) are recorded as
//!   done.
//!
//! Every transition is saved with a revision check and announced as an
//! Office event (`mission.run.*`, the run's actor, its definition version),
//! so the event log is the run's audit trail. A run waits, rather than
//! fails, while no node is reachable; a failed run can be resumed, which
//! retries its step.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::definitions::{self, Actor};
use crate::delegation::{self, CallError, Peer, Peers};
use crate::nodes::Slot;
use crate::office::{self, OfficeRepository};

/// How often a waiting agent step asks its node, when no event came.
const RECONCILE_AFTER: i64 = 60;
/// How long a run waits for a node of its organization before trying again.
const RETRY_NODE_AFTER: i64 = 30;
/// How long an agent step may run before it is given up.
const STEP_TIMEOUT_HOURS: i64 = 24;
/// A delegation asks its peer again after this long, doubling up to
/// `POLL_MAX` (agentux ADR 0029).
const POLL_FIRST: i64 = 15;
const POLL_MAX: i64 = 300;
/// How long a cancelled delegation is checked before it is reported
/// unresolved.
const RECONCILE_MINUTES: i64 = 60;
/// The most result text a delegation keeps.
const EVIDENCE_LIMIT: usize = 64 * 1024;

pub const RUNNING: &str = "running";
pub const WAITING: &str = "waiting";
pub const PAUSED: &str = "paused";
pub const COMPLETED: &str = "completed";
pub const FAILED: &str = "failed";
pub const CANCELLED: &str = "cancelled";

pub const WAIT_CAPACITY: &str = "capacity";
pub const WAIT_NODE_UNAVAILABLE: &str = "node_unavailable";
pub const WAIT_HUMAN_GATE: &str = "human_gate";
pub const WAIT_NODE_CONFIRMATION: &str = "node_confirmation";
pub const WAIT_DELEGATION: &str = "delegation";

/// What a run is asked to do: the repository and prompt its agent steps
/// start from, and optionally the node to run on.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Input {
    pub mission_id: String,
    pub repository: String,
    pub prompt: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_id: String,
}

/// One step's progress.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Step {
    pub kind: String,
    /// `dispatching`, `held` (at the node, for someone to confirm),
    /// `waiting`, `done`, `failed` or `rejected`.
    pub status: String,
    pub attempt: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_id: String,
    /// Why `node_id` was chosen, as placement explained it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub placement: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_run_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub approval_id: String,
    /// A gate's approval reached the Office. Until it has, the scheduler
    /// asks again: a gate nobody can see would wait forever.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub recorded: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// A `delegate` step's call to an external agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Delegation>,
}

/// A `delegate` step's remote task (agentux ADR 0029).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Delegation {
    pub peer_id: String,
    pub skill_id: String,
    /// The same for every send of one attempt, so a peer may deduplicate.
    pub message_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remote_task_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remote_context_id: String,
    /// The remote task's state, as the peer last reported it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub remote_state: String,
    pub deadline: Option<DateTime<Utc>>,
    /// Seconds until the next call, doubling up to a limit.
    pub poll_after: i64,
    /// Calls made to send the message.
    pub sends: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancel_requested_at: Option<DateTime<Utc>>,
    /// Why Command asked the peer to cancel.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cancel_reason: String,
    /// The peer never confirmed that a cancelled task ended.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub unresolved: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
}

/// What a peer answered, kept for operators and passed to no other step.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Evidence {
    /// The answer's text parts.
    pub text: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// Other parts, by media type and name only: never fetched.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub other_parts: Vec<Value>,
}

/// A mission's run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Run {
    pub run_id: String,
    pub organization_id: String,
    pub definition_version: i64,
    pub mission_id: String,
    pub workflow_id: String,
    pub status: String,
    /// The current step; empty once the run is over.
    pub step: String,
    pub input: Input,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheduled_for: Option<DateTime<Utc>>,
    pub steps: BTreeMap<String, Step>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// Why the run is currently waiting (`capacity`, `node_unavailable`,
    /// `human_gate`, `node_confirmation`, `delegation`); empty otherwise.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub waiting_reason: String,
    /// Placement requirements when `waiting_reason == "capacity"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waiting_requirements: Option<Requirements>,
    /// When the engine looks at the run next, if it has to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_at: Option<DateTime<Utc>>,
    pub created_by: Actor,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    /// Bumped by every save; also the sequence of the run's events.
    pub revision: i64,
}

/// Stable identity and schedule metadata for idempotent run starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunIdentity {
    pub run_id: String,
    pub schedule_id: Option<String>,
    pub scheduled_for: Option<DateTime<Utc>>,
}

impl Run {
    pub fn finished(&self) -> bool {
        matches!(self.status.as_str(), COMPLETED | CANCELLED)
    }
}

#[derive(Debug)]
pub enum Error {
    NotFound,
    /// The request does not fit the run or the definition.
    Invalid(String),
    /// Someone else changed the run first.
    Conflict,
    Storage(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotFound => f.write_str("run not found"),
            Error::Invalid(m) | Error::Storage(m) => f.write_str(m),
            Error::Conflict => f.write_str("the run changed meanwhile"),
        }
    }
}

impl std::error::Error for Error {}

impl From<tokio_postgres::Error> for Error {
    fn from(e: tokio_postgres::Error) -> Self {
        Error::Storage(e.to_string())
    }
}

impl From<deadpool_postgres::PoolError> for Error {
    fn from(e: deadpool_postgres::PoolError) -> Self {
        Error::Storage(e.to_string())
    }
}

/// Where runs are kept.
#[async_trait]
pub trait Store: Send + Sync {
    async fn insert(&self, run: &Run) -> Result<bool, Error>;
    async fn get(&self, organization_id: &str, run_id: &str) -> Result<Run, Error>;
    /// The organization's runs, newest first.
    async fn list(&self, organization_id: &str) -> Result<Vec<Run>, Error>;
    /// Saves `run` if it is still at revision `run.revision - 1`.
    async fn save(&self, run: &Run) -> Result<(), Error>;
    /// Runs the engine still drives (running or waiting), in an
    /// organization or in all.
    async fn active(&self, organization_id: Option<&str>) -> Result<Vec<Run>, Error>;
    /// Cancelled runs with something left to check: a delegation whose
    /// cancellation the peer has not confirmed. None in a store that keeps
    /// no such runs.
    async fn reconciling(&self) -> Result<Vec<Run>, Error> {
        Ok(Vec::new())
    }
}

/// Runs in memory: the demo server and tests.
#[derive(Default)]
pub struct Memory {
    runs: Mutex<BTreeMap<String, Run>>,
}

impl Memory {
    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Run>> {
        self.runs.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl Store for Memory {
    async fn insert(&self, run: &Run) -> Result<bool, Error> {
        let mut runs = self.lock();
        if runs.contains_key(&run.run_id) {
            return Ok(false);
        }
        runs.insert(run.run_id.clone(), run.clone());
        Ok(true)
    }

    async fn get(&self, org: &str, run_id: &str) -> Result<Run, Error> {
        self.lock()
            .get(run_id)
            .filter(|r| r.organization_id == org)
            .cloned()
            .ok_or(Error::NotFound)
    }

    async fn list(&self, org: &str) -> Result<Vec<Run>, Error> {
        let mut runs: Vec<Run> = self
            .lock()
            .values()
            .filter(|r| r.organization_id == org)
            .cloned()
            .collect();
        runs.sort_by_key(|r| std::cmp::Reverse(r.created_at));
        Ok(runs)
    }

    async fn save(&self, run: &Run) -> Result<(), Error> {
        let mut runs = self.lock();
        match runs.get(&run.run_id) {
            Some(stored) if stored.revision == run.revision - 1 => {
                runs.insert(run.run_id.clone(), run.clone());
                Ok(())
            }
            Some(_) => Err(Error::Conflict),
            None => Err(Error::NotFound),
        }
    }

    async fn active(&self, org: Option<&str>) -> Result<Vec<Run>, Error> {
        Ok(self
            .lock()
            .values()
            .filter(|r| org.is_none_or(|o| r.organization_id == o))
            .filter(|r| matches!(r.status.as_str(), RUNNING | WAITING))
            .cloned()
            .collect())
    }

    async fn reconciling(&self) -> Result<Vec<Run>, Error> {
        Ok(self
            .lock()
            .values()
            .filter(|r| r.status == CANCELLED && r.run_at.is_some())
            .cloned()
            .collect())
    }
}

/// Runs in Command's database (migration 008_mission_runs).
pub struct Postgres {
    pool: deadpool_postgres::Pool,
}

impl Postgres {
    pub fn new(pool: deadpool_postgres::Pool) -> Self {
        Self { pool }
    }
}

use tokio_postgres::types::Json;

#[async_trait]
impl Store for Postgres {
    async fn insert(&self, run: &Run) -> Result<bool, Error> {
        let client = self.pool.get().await?;
        let inserted = client
            .execute(
                "INSERT INTO mission_runs (run_id, organization_id, status, run_at, revision, doc, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (run_id) DO NOTHING",
                &[&run.run_id, &run.organization_id, &run.status, &run.run_at, &run.revision, &Json(run), &run.created_at],
            )
            .await?;
        Ok(inserted == 1)
    }

    async fn get(&self, org: &str, run_id: &str) -> Result<Run, Error> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT doc FROM mission_runs WHERE organization_id = $1 AND run_id = $2",
                &[&org, &run_id],
            )
            .await?
            .ok_or(Error::NotFound)?;
        Ok(row.get::<_, Json<Run>>(0).0)
    }

    async fn list(&self, org: &str) -> Result<Vec<Run>, Error> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT doc FROM mission_runs WHERE organization_id = $1 ORDER BY created_at DESC LIMIT 200",
                &[&org],
            )
            .await?;
        Ok(rows.iter().map(|r| r.get::<_, Json<Run>>(0).0).collect())
    }

    async fn save(&self, run: &Run) -> Result<(), Error> {
        let client = self.pool.get().await?;
        let changed = client
            .execute(
                "UPDATE mission_runs SET status = $3, run_at = $4, revision = $5, doc = $6
                 WHERE organization_id = $1 AND run_id = $2 AND revision = $7",
                &[
                    &run.organization_id,
                    &run.run_id,
                    &run.status,
                    &run.run_at,
                    &run.revision,
                    &Json(run),
                    &(run.revision - 1),
                ],
            )
            .await?;
        if changed == 1 {
            Ok(())
        } else {
            Err(Error::Conflict)
        }
    }

    async fn active(&self, org: Option<&str>) -> Result<Vec<Run>, Error> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT doc FROM mission_runs WHERE status IN ('running', 'waiting') AND ($1::text IS NULL OR organization_id = $1)",
                &[&org],
            )
            .await?;
        Ok(rows.iter().map(|r| r.get::<_, Json<Run>>(0).0).collect())
    }

    async fn reconciling(&self) -> Result<Vec<Run>, Error> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT doc FROM mission_runs WHERE status = 'cancelled' AND doc->>'runAt' IS NOT NULL",
                &[],
            )
            .await?;
        Ok(rows.iter().map(|r| r.get::<_, Json<Run>>(0).0).collect())
    }
}

/// A node's answer to a command that did not succeed.
#[derive(Debug, Clone, PartialEq)]
pub enum NodeError {
    /// Not connected, or it went away: try again later.
    Unreachable(String),
    /// Its policy holds the command for someone at the node to confirm; the
    /// node reports the outcome later (`command.completed`).
    Held(String),
    /// It answered with an error (its policy, or the command failed).
    Refused(String),
}

/// What a mission asks of the node that runs it: the organization
/// definition's `missions[].node_requirements`. Only facts a node reports
/// over AUXP can be required.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Requirements {
    /// Agent CLIs (harness ids from `harness.status`) the node must have
    /// installed and not signed out of.
    pub harnesses: Vec<String>,
    /// Optional required node kind (`workstation` or `autonomous_container`).
    pub node_kind: Option<String>,
}

impl Requirements {
    /// The requirements of `mission_id` in a definition document.
    pub fn of(document: &Value, mission_id: &str) -> Self {
        let mission = document["missions"]
            .as_array()
            .and_then(|missions| missions.iter().find(|m| m["id"] == mission_id));
        let harnesses = mission
            .and_then(|m| m["node_requirements"]["harnesses"].as_array())
            .map(|list| {
                let mut ids: Vec<String> = list
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                ids.sort();
                ids.dedup();
                ids
            })
            .unwrap_or_default();
        let node_kind = mission
            .and_then(|m| m["node_requirements"]["node_kind"].as_str())
            .filter(|k| matches!(*k, "workstation" | "autonomous_container"))
            .map(str::to_string);
        Self {
            harnesses,
            node_kind,
        }
    }
}

/// The node placement chose and why, with the run's place on it.
#[derive(Debug)]
pub struct Placement {
    pub node_id: String,
    pub reason: String,
    pub slot: Slot,
}

/// The nodes the engine talks to: the server's command channel.
#[async_trait]
pub trait Nodes: Send + Sync {
    /// Whether the registered node belongs to this organization. This check
    /// is independent of connection state so an explicitly selected offline
    /// node can remain pinned while the run waits for it to reconnect.
    fn belongs_to(&self, organization_id: &str, node_id: &str) -> bool;
    /// The node of the organization that should take a run needing
    /// `requirements` now, or a stable explanation of why none can.
    fn place(
        &self,
        organization_id: &str,
        requirements: &Requirements,
    ) -> Result<Placement, String>;
    /// Whether an operator-selected node meets `requirements` as it last
    /// reported, taking a place for the run on it; why not otherwise.
    /// Connection state is not checked here: a pinned node that is offline is
    /// waited for.
    fn suits(
        &self,
        organization_id: &str,
        node_id: &str,
        requirements: &Requirements,
    ) -> Result<Slot, String>;
    /// A place for a run that may already be on the node, whatever its limit.
    fn occupy(&self, _node_id: &str) -> Slot {
        Slot::default()
    }
    /// Sends a command (its `params` carry `commandId`); the node's result.
    async fn command(
        &self,
        organization_id: &str,
        node_id: &str,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<Value, NodeError>;
}

/// What a request to change a run asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Pause,
    Resume,
    Cancel,
}

/// The engine: starts runs and moves them along.
pub struct Engine {
    store: Arc<dyn Store>,
    definitions: Arc<dyn definitions::Store>,
    office: Arc<dyn OfficeRepository>,
    /// External agents, when outbound A2A is on.
    peers: Option<(Arc<dyn Peers>, delegation::Config)>,
}

/// The engine's own actor, for transitions nobody asked for.
fn engine_actor() -> Value {
    json!({"kind": "service", "id": "command.missions"})
}

fn step_of<'a>(workflow: &'a Value, id: &str) -> Option<&'a Value> {
    workflow["steps"]
        .as_array()?
        .iter()
        .find(|s| s["id"].as_str() == Some(id))
}

impl Engine {
    pub fn new(
        store: Arc<dyn Store>,
        definitions: Arc<dyn definitions::Store>,
        office: Arc<dyn OfficeRepository>,
    ) -> Self {
        Self {
            store,
            definitions,
            office,
            peers: None,
        }
    }

    /// Lets `delegate` steps call external agents (agentux ADR 0029).
    pub fn with_peers(mut self, peers: Arc<dyn Peers>, config: delegation::Config) -> Self {
        self.peers = Some((peers, config));
        self
    }

    pub fn store(&self) -> &Arc<dyn Store> {
        &self.store
    }

    /// The definition document a run follows.
    async fn document(&self, run: &Run) -> Result<Value, Error> {
        self.definitions
            .get(&run.organization_id, run.definition_version)
            .await
            .map(|d| d.document)
            .map_err(|e| Error::Storage(e.to_string()))
    }

    fn workflow<'a>(document: &'a Value, run: &Run) -> Option<&'a Value> {
        document["workflows"]
            .as_array()?
            .iter()
            .find(|w| w["id"].as_str() == Some(run.workflow_id.as_str()))
    }

    /// Starts `input.mission_id` under the organization's newest published
    /// definition.
    pub async fn start(
        &self,
        org: &str,
        input: Input,
        actor: &Actor,
        nodes: &dyn Nodes,
    ) -> Result<Run, Error> {
        self.start_with_id(
            org,
            input,
            actor,
            nodes,
            RunIdentity {
                run_id: format!("run-{}", crate::random_hex(8)),
                schedule_id: None,
                scheduled_for: None,
            },
        )
        .await
    }

    /// Starts a mission with a caller-supplied idempotency key. Scheduled
    /// occurrences use their stable id so a retry after a crash reuses a run.
    pub async fn start_with_id(
        &self,
        org: &str,
        input: Input,
        actor: &Actor,
        nodes: &dyn Nodes,
        identity: RunIdentity,
    ) -> Result<Run, Error> {
        if input.repository.trim().is_empty() || input.prompt.trim().is_empty() {
            return Err(Error::Invalid("repository and prompt are required".into()));
        }
        if !input.node_id.is_empty() && !nodes.belongs_to(org, &input.node_id) {
            return Err(Error::Invalid(
                "nodeId is not available in this organization".into(),
            ));
        }
        let published = self
            .definitions
            .list(org)
            .await
            .map_err(|e| Error::Storage(e.to_string()))?
            .into_iter()
            .find(|d| d.status == "published")
            .ok_or_else(|| Error::Invalid("the organization has no published definition".into()))?;
        let document = self
            .definitions
            .get(org, published.definition_version)
            .await
            .map_err(|e| Error::Storage(e.to_string()))?
            .document;
        let workflow = document["workflows"]
            .as_array()
            .and_then(|ws| {
                ws.iter()
                    .find(|w| w["mission_id"].as_str() == Some(input.mission_id.as_str()))
            })
            .ok_or_else(|| {
                Error::Invalid(format!(
                    "mission {:?} has no workflow in definition {}",
                    input.mission_id, published.definition_version
                ))
            })?;
        let first = workflow["steps"][0]["id"]
            .as_str()
            .ok_or_else(|| Error::Invalid("the mission's workflow has no steps".into()))?;
        let now = Utc::now();
        let run = Run {
            run_id: identity.run_id,
            organization_id: org.into(),
            definition_version: published.definition_version,
            mission_id: input.mission_id.clone(),
            workflow_id: workflow["id"].as_str().unwrap_or_default().into(),
            status: RUNNING.into(),
            step: first.into(),
            input,
            schedule_id: identity.schedule_id,
            scheduled_for: identity.scheduled_for,
            steps: BTreeMap::new(),
            error: String::new(),
            waiting_reason: String::new(),
            waiting_requirements: None,
            run_at: None,
            created_by: actor.clone(),
            created_at: now,
            updated_at: now,
            revision: 1,
        };
        if !self.store.insert(&run).await? {
            return self.store.get(org, &run.run_id).await;
        }
        let actor = serde_json::to_value(actor).ok();
        self.announce(&run, "mission.run.started", actor).await;
        let run_id = run.run_id.clone();
        match self.advance(run, nodes).await {
            // The run exists and a scheduler tick moved it first: it is that
            // tick's to drive now. Answer with the run as stored, so a caller
            // never takes a created run for a failed start and retries it.
            Err(Error::Conflict) => self.store.get(org, &run_id).await,
            other => other,
        }
    }

    /// Saves the next revision of `run` and announces it as `event_type`.
    async fn commit(
        &self,
        mut run: Run,
        event_type: &str,
        actor: Option<Value>,
    ) -> Result<Run, Error> {
        if run.status != WAITING {
            run.waiting_reason.clear();
            run.waiting_requirements = None;
        }
        run.revision += 1;
        run.updated_at = Utc::now();
        self.store.save(&run).await?;
        self.announce(&run, event_type, actor).await;
        Ok(run)
    }

    /// The Office event for the run as it is now.
    async fn announce(&self, run: &Run, event_type: &str, actor: Option<Value>) {
        let event = office::Event {
            event_id: format!("{}-{}", run.run_id, run.revision),
            event_type: event_type.into(),
            organization_id: run.organization_id.clone(),
            node_id: format!("command.run.{}", run.run_id),
            run_id: run.run_id.clone(),
            occurred_at: crate::now_rfc3339(),
            sequence: run.revision,
            correlation_id: run.run_id.clone(),
            actor: actor.or_else(|| Some(engine_actor())),
            definition_version: format!("definition-{}", run.definition_version),
            data: Some(json!({
                "runId": run.run_id,
                "missionId": run.mission_id,
                "workflowId": run.workflow_id,
                "status": run.status,
                "step": run.step,
                "error": run.error,
            })),
            ..office::Event::default()
        };
        if let Err(e) = self.office.apply_event(event).await {
            eprintln!(
                "agentux-command: run {} {event_type}: the Office did not take it: {e}",
                run.run_id
            );
        }
    }

    /// Moves `run` as far as it goes now, saving each transition.
    pub async fn advance(&self, mut run: Run, nodes: &dyn Nodes) -> Result<Run, Error> {
        let document = self.document(&run).await?;
        let Some(workflow) = Self::workflow(&document, &run).cloned() else {
            run.status = FAILED.into();
            run.error = format!("workflow {} is not in its definition", run.workflow_id);
            return self.commit(run, "mission.run.failed", None).await;
        };
        // Each pass handles one step; a finished step hands on to the next.
        for _ in 0..64 {
            if !matches!(run.status.as_str(), RUNNING | WAITING) {
                return Ok(run);
            }
            let Some(spec) = step_of(&workflow, &run.step).cloned() else {
                run.status = FAILED.into();
                run.error = format!("step {} is not in workflow {}", run.step, run.workflow_id);
                return self.commit(run, "mission.run.failed", None).await;
            };
            let state = run.steps.get(&run.step).cloned().unwrap_or_default();
            match state.status.as_str() {
                "done" => {
                    let next = spec["next"][0].as_str().map(str::to_string);
                    run = match next {
                        Some(next) => {
                            run.step = next;
                            run.status = RUNNING.into();
                            run.run_at = None;
                            self.commit(run, "mission.run.step_started", None).await?
                        }
                        None => {
                            run.step = String::new();
                            run.status = COMPLETED.into();
                            run.run_at = None;
                            return self.commit(run, "mission.run.completed", None).await;
                        }
                    };
                }
                "failed" | "rejected" => {
                    run.status = FAILED.into();
                    run.error = state.error.clone();
                    run.run_at = None;
                    return self.commit(run, "mission.run.failed", None).await;
                }
                _ => {
                    let kind = spec["kind"].as_str().unwrap_or_default().to_string();
                    let before = run.revision;
                    run = match kind.as_str() {
                        "agent" => self.agent_step(run, state, &document, nodes).await?,
                        "gate" => self.gate_step(run, state, &document, &spec).await?,
                        "delegate" => self.delegate_step(run, state, &document, &spec).await?,
                        _ => {
                            let now = Utc::now();
                            let step = Step {
                                kind,
                                status: "done".into(),
                                started_at: Some(now),
                                finished_at: Some(now),
                                ..Step::default()
                            };
                            run.steps.insert(run.step.clone(), step);
                            self.commit(run, "mission.run.step_completed", None).await?
                        }
                    };
                    let state = run.steps.get(&run.step).map(|s| s.status.as_str());
                    if run.revision == before
                        || !matches!(state, Some("done" | "failed" | "rejected"))
                    {
                        // Waiting on a node, a person or a retry.
                        return Ok(run);
                    }
                }
            }
        }
        Ok(run)
    }

    /// An agent step: dispatch it, or see whether its node run ended.
    async fn agent_step(
        &self,
        mut run: Run,
        mut state: Step,
        document: &Value,
        nodes: &dyn Nodes,
    ) -> Result<Run, Error> {
        let now = Utc::now();
        if state.status == "held" {
            // The node answers with command.completed once someone decides.
            return Ok(run);
        }
        if state.status == "waiting" {
            if run.run_at.is_some_and(|at| at > now) {
                return Ok(run);
            }
            if state
                .started_at
                .is_some_and(|at| now - at > Duration::hours(STEP_TIMEOUT_HOURS))
            {
                state.status = "failed".into();
                state.error = format!("step {} ran longer than {STEP_TIMEOUT_HOURS} h", run.step);
                state.finished_at = Some(now);
                run.steps.insert(run.step.clone(), state);
                return self.commit(run, "mission.run.step_failed", None).await;
            }
            // No event came: ask the node.
            let mut params = Map::new();
            params.insert(
                "commandId".into(),
                Value::String(format!(
                    "{}:{}:snapshot:{}",
                    run.run_id, run.step, run.revision
                )),
            );
            params.insert("runId".into(), Value::String(state.node_run_id.clone()));
            if !nodes.belongs_to(&run.organization_id, &state.node_id) {
                return self.fail_node_scope(run, state).await;
            }
            return match nodes
                .command(&run.organization_id, &state.node_id, "run.snapshot", params)
                .await
            {
                Ok(snapshot) => match snapshot_status(&snapshot) {
                    Some("done" | "completed") => self.finish_agent(run, "run.completed", "").await,
                    Some("failed" | "cancelled") => {
                        let error = snapshot_error(&snapshot).unwrap_or("the node's run failed");
                        self.finish_agent(run, "run.failed", error).await
                    }
                    _ => {
                        run.run_at = Some(now + Duration::seconds(RECONCILE_AFTER));
                        self.commit(run, "mission.run.checked", None).await
                    }
                },
                Err(_) => {
                    run.run_at = Some(now + Duration::seconds(RECONCILE_AFTER));
                    self.commit(run, "mission.run.checked", None).await
                }
            };
        }
        // Not dispatched yet, or dispatched without an answer saved: send
        // (again) the same command.
        let first_dispatch = state.status.is_empty();
        // The same commandId is not sent again after the resend window
        // (agentux-protocol ADR 0022): the node may no longer remember it.
        if !first_dispatch
            && state
                .started_at
                .is_some_and(|at| now - at >= Duration::hours(STEP_TIMEOUT_HOURS))
        {
            state.status = "failed".into();
            state.error = format!(
                "step {} was not taken by node {} within {STEP_TIMEOUT_HOURS} h",
                run.step, state.node_id
            );
            state.finished_at = Some(now);
            run.steps.insert(run.step.clone(), state);
            return self.commit(run, "mission.run.step_failed", None).await;
        }
        let (node, placement, mut slot) = if !state.node_id.is_empty() && !first_dispatch {
            // The same command goes again to the node it was sent to.
            (
                state.node_id.clone(),
                state.placement.clone(),
                nodes.occupy(&state.node_id),
            )
        } else {
            let requirements = Requirements::of(document, &run.mission_id);
            if !run.input.node_id.is_empty() {
                let node = run.input.node_id.clone();
                if !nodes.belongs_to(&run.organization_id, &node) {
                    return self.fail_node_scope(run, state).await;
                }
                let slot = match nodes.suits(&run.organization_id, &node, &requirements) {
                    Ok(slot) => slot,
                    Err(why) => {
                        return self
                            .wait_for_node(
                                run,
                                &format!("the selected node {why}"),
                                WAIT_NODE_UNAVAILABLE,
                                None,
                            )
                            .await;
                    }
                };
                (node, "selected by the operator".to_string(), slot)
            } else {
                match nodes.place(&run.organization_id, &requirements) {
                    Ok(placement) => (placement.node_id, placement.reason, placement.slot),
                    Err(why) => {
                        return self
                            .wait_for_node(run, &why, WAIT_CAPACITY, Some(requirements))
                            .await;
                    }
                }
            }
        };
        if !nodes.belongs_to(&run.organization_id, &node) {
            return self.fail_node_scope(run, state).await;
        }
        if first_dispatch {
            state = Step {
                kind: "agent".into(),
                status: "dispatching".into(),
                attempt: state.attempt.max(0) + 1,
                node_id: node.clone(),
                placement,
                started_at: Some(now),
                ..Step::default()
            };
            state.command_id = format!("{}:{}:{}", run.run_id, run.step, state.attempt);
        }
        // Reserve this run before awaiting the node. The scheduler may tick
        // while run.start is in flight; without a future run_at it would send
        // the same command concurrently and race the revision commit.
        run.steps.insert(run.step.clone(), state.clone());
        run.status = RUNNING.into();
        run.error.clear();
        run.run_at = Some(now + Duration::seconds(RECONCILE_AFTER));
        run = self
            .commit(
                run,
                if first_dispatch {
                    "mission.run.step_started"
                } else {
                    "mission.run.step_retrying"
                },
                None,
            )
            .await?;
        let mut params = Map::new();
        for (key, value) in [
            ("commandId", state.command_id.clone()),
            ("missionId", run.mission_id.clone()),
            ("runId", run.run_id.clone()),
            ("repository", run.input.repository.clone()),
            ("prompt", run.input.prompt.clone()),
            ("title", run.input.title.clone()),
            // The node keeps it with the run and reports it on its events.
            (
                "definitionVersion",
                format!("definition-{}", run.definition_version),
            ),
        ] {
            params.insert(key.into(), Value::String(value));
        }
        slot.sending();
        match nodes
            .command(&run.organization_id, &node, "run.start", params)
            .await
        {
            Ok(result) => {
                state.status = "waiting".into();
                state.node_id = node;
                state.node_run_id = node_run_id(&result);
                slot.taken(&state.node_run_id);
                run.steps.insert(run.step.clone(), state);
                run.status = RUNNING.into();
                run.error = String::new();
                run.run_at = Some(now + Duration::seconds(RECONCILE_AFTER));
                self.commit(run, "mission.run.dispatched", None).await
            }
            Err(NodeError::Unreachable(why)) => {
                self.wait_for_node(run, &why, WAIT_NODE_UNAVAILABLE, None)
                    .await
            }
            Err(NodeError::Held(why)) => {
                slot.release();
                state.status = "held".into();
                state.node_id = node.clone();
                run.steps.insert(run.step.clone(), state);
                run.status = WAITING.into();
                run.waiting_reason = WAIT_NODE_CONFIRMATION.into();
                run.waiting_requirements = None;
                run.error =
                    format!("waiting for someone at node {node} to confirm the step ({why})");
                run.run_at = None;
                self.commit(run, "mission.run.held", None).await
            }
            Err(NodeError::Refused(why)) => {
                slot.release();
                state.status = "failed".into();
                state.error = format!("node {node} refused the step: {why}");
                state.finished_at = Some(now);
                run.steps.insert(run.step.clone(), state);
                self.commit(run, "mission.run.step_failed", None).await
            }
        }
    }

    async fn fail_node_scope(&self, mut run: Run, mut state: Step) -> Result<Run, Error> {
        let message = "selected node is not available in the run organization";
        state.status = "failed".into();
        state.error = message.into();
        state.finished_at = Some(Utc::now());
        run.error = message.into();
        run.status = FAILED.into();
        run.steps.insert(run.step.clone(), state);
        run.run_at = None;
        self.commit(run, "mission.run.step_failed", None).await
    }

    async fn wait_for_node(
        &self,
        mut run: Run,
        why: &str,
        reason: &str,
        requirements: Option<Requirements>,
    ) -> Result<Run, Error> {
        if run.status == WAITING
            && run.error == why
            && run.waiting_reason == reason
            && run.waiting_requirements == requirements
            && run.run_at.is_some_and(|at| at > Utc::now())
        {
            return Ok(run);
        }
        run.status = WAITING.into();
        run.waiting_reason = reason.into();
        run.waiting_requirements = requirements;
        run.error = why.into();
        run.run_at = Some(Utc::now() + Duration::seconds(RETRY_NODE_AFTER));
        self.commit(run, "mission.run.waiting", None).await
    }

    async fn finish_agent(&self, mut run: Run, how: &str, error: &str) -> Result<Run, Error> {
        let Some(state) = run.steps.get_mut(&run.step) else {
            return Ok(run);
        };
        state.finished_at = Some(Utc::now());
        let event = if how == "run.completed" {
            state.status = "done".into();
            "mission.run.step_completed"
        } else {
            state.status = "failed".into();
            state.error = if error.is_empty() {
                "the node's run failed".into()
            } else {
                error.into()
            };
            "mission.run.step_failed"
        };
        run.run_at = None;
        self.commit(run, event, None).await
    }

    /// A gate step: request its approval once, then wait for the decision.
    async fn gate_step(
        &self,
        mut run: Run,
        state: Step,
        document: &Value,
        spec: &Value,
    ) -> Result<Run, Error> {
        if state.status == "waiting" {
            return if state.recorded {
                Ok(run)
            } else {
                self.record_gate(run, document, spec).await
            };
        }
        // A retried gate asks again, under a new approval.
        let attempt = state.attempt.max(0) + 1;
        let approval_id = format!("{}-{}-{attempt}", run.run_id, run.step);
        run.steps.insert(
            run.step.clone(),
            Step {
                kind: "gate".into(),
                status: "waiting".into(),
                attempt,
                approval_id,
                started_at: Some(Utc::now()),
                ..Step::default()
            },
        );
        run.status = WAITING.into();
        run.waiting_reason = WAIT_HUMAN_GATE.into();
        run.waiting_requirements = None;
        run.run_at = None;
        let run = self.commit(run, "mission.run.gate_waiting", None).await?;
        self.record_gate(run, document, spec).await
    }

    /// Records a waiting gate's approval in the Office, on the run's own
    /// stream, and marks it recorded. When the Office does not take it (the
    /// database went away in between), the run stays unrecorded and the next
    /// tick asks again; the approval's event id makes that idempotent.
    async fn record_gate(&self, run: Run, document: &Value, spec: &Value) -> Result<Run, Error> {
        let Some(state) = run.steps.get(&run.step) else {
            return Ok(run);
        };
        let gate_id = spec["gate_id"].as_str().unwrap_or_default();
        let gate = document["gates"]
            .as_array()
            .and_then(|gs| gs.iter().find(|g| g["id"].as_str() == Some(gate_id)))
            .cloned()
            .unwrap_or(Value::Null);
        let mission = document["missions"]
            .as_array()
            .and_then(|ms| {
                ms.iter()
                    .find(|m| m["id"].as_str() == Some(run.mission_id.as_str()))
            })
            .and_then(|m| m["name"].as_str())
            .unwrap_or(run.mission_id.as_str());
        let event = office::Event {
            event_id: format!("{}-requested", state.approval_id),
            event_type: "approval.requested".into(),
            organization_id: run.organization_id.clone(),
            node_id: format!("command.gate.{}", run.run_id),
            run_id: run.run_id.clone(),
            occurred_at: crate::now_rfc3339(),
            sequence: run.revision,
            correlation_id: run.run_id.clone(),
            actor: Some(engine_actor()),
            definition_version: format!("definition-{}", run.definition_version),
            data: Some(json!({
                "id": state.approval_id,
                "runId": run.run_id,
                "missionId": run.mission_id,
                "gateId": gate_id,
                "action": gate["kind"].as_str().unwrap_or("approval"),
                "title": format!("{mission}: {}", run.step),
                "policy": gate["policy"],
                "requiredPermissions": gate["required_permissions"],
            })),
            ..office::Event::default()
        };
        if let Err(e) = self.office.apply_event(event).await {
            eprintln!(
                "agentux-command: run {}: the approval was not recorded; asking again later: {e}",
                run.run_id
            );
            return Ok(run);
        }
        let mut recorded = run.clone();
        if let Some(state) = recorded.steps.get_mut(&recorded.step) {
            state.recorded = true;
        }
        recorded.revision += 1;
        recorded.updated_at = Utc::now();
        match self.store.save(&recorded).await {
            Ok(()) => Ok(recorded),
            // Recorded, but not saved as such: the next tick records it
            // again (a duplicate the Office ignores) and saves it then.
            Err(e) => {
                eprintln!(
                    "agentux-command: run {}: the recorded approval was not saved: {e}",
                    run.run_id
                );
                Ok(run)
            }
        }
    }

    /// The policy of the gate `approval_id` stands for, if it is one of a
    /// run's gates (`human-required`, ...).
    pub async fn gate_policy(&self, org: &str, approval_id: &str) -> Option<String> {
        let run = self.run_with_approval(org, approval_id).await?;
        let document = self.document(&run).await.ok()?;
        let workflow = Self::workflow(&document, &run)?;
        let gate_id = step_of(workflow, &run.step)?["gate_id"]
            .as_str()?
            .to_string();
        let gates = document["gates"].as_array()?;
        let gate = gates
            .iter()
            .find(|g| g["id"].as_str() == Some(gate_id.as_str()))?;
        Some(gate["policy"].as_str().unwrap_or_default().to_string())
    }

    async fn run_with_approval(&self, org: &str, approval_id: &str) -> Option<Run> {
        self.store
            .active(Some(org))
            .await
            .ok()?
            .into_iter()
            .find(|r| {
                r.steps
                    .get(&r.step)
                    .is_some_and(|s| s.approval_id == approval_id)
            })
    }

    /// An approval was decided: the gate it stands for goes on or fails.
    pub async fn decided(
        &self,
        org: &str,
        approval_id: &str,
        decision: &str,
        actor: Option<Value>,
        nodes: &dyn Nodes,
    ) -> Result<Option<Run>, Error> {
        let Some(mut run) = self.run_with_approval(org, approval_id).await else {
            return Ok(None);
        };
        let step = run.step.clone();
        let Some(state) = run.steps.get_mut(&step) else {
            return Ok(None);
        };
        if state.status != "waiting" {
            return Ok(Some(run));
        }
        state.finished_at = Some(Utc::now());
        state.decided_by = actor.clone();
        if decision == "approved" {
            state.status = "done".into();
        } else {
            state.status = "rejected".into();
            state.error = format!("gate {step} was rejected");
        }
        run.status = RUNNING.into();
        let run = self.commit(run, "mission.run.gate_decided", actor).await?;
        self.advance(run, nodes).await.map(Some)
    }

    /// A node's run event: the agent step waiting on that node run goes on.
    pub async fn node_event(
        &self,
        org: &str,
        node_run_id: &str,
        correlation_id: &str,
        event_type: &str,
        error: &str,
        nodes: &dyn Nodes,
    ) -> Result<Option<Run>, Error> {
        if (node_run_id.is_empty() && correlation_id.is_empty())
            || !matches!(event_type, "run.completed" | "run.failed")
        {
            return Ok(None);
        }
        // The node's run, by its own id, or by the correlation it reports:
        // Command's run id, for a run a node started for a mission.
        let run = self.store.active(Some(org)).await?.into_iter().find(|r| {
            r.steps.get(&r.step).is_some_and(|s| {
                s.status == "waiting"
                    && ((!node_run_id.is_empty() && s.node_run_id == node_run_id)
                        || (!correlation_id.is_empty()
                            && correlation_id == r.run_id
                            && s.kind == "agent"))
            })
        });
        let Some(run) = run else {
            return Ok(None);
        };
        let run = self.finish_agent(run, event_type, error).await?;
        self.advance(run, nodes).await.map(Some)
    }

    /// A command the node held was decided there (`command.completed`): the
    /// held step starts, or fails if it was rejected or did not start.
    pub async fn command_completed(
        &self,
        org: &str,
        command_id: &str,
        ok: bool,
        result: &Value,
        error: &str,
        nodes: &dyn Nodes,
    ) -> Result<Option<Run>, Error> {
        if command_id.is_empty() {
            return Ok(None);
        }
        let run = self.store.active(Some(org)).await?.into_iter().find(|r| {
            r.steps
                .get(&r.step)
                .is_some_and(|s| s.status == "held" && s.command_id == command_id)
        });
        let Some(mut run) = run else {
            return Ok(None);
        };
        let step = run.step.clone();
        let state = run.steps.get_mut(&step).expect("the held step");
        let now = Utc::now();
        let run_id = node_run_id(result);
        if ok && !run_id.is_empty() {
            state.status = "waiting".into();
            state.node_run_id = run_id;
            run.status = RUNNING.into();
            run.error = String::new();
            run.run_at = Some(now + Duration::seconds(RECONCILE_AFTER));
            return self
                .commit(run, "mission.run.dispatched", None)
                .await
                .map(Some);
        }
        state.status = "failed".into();
        state.finished_at = Some(now);
        state.error = if error.is_empty() {
            format!("node {} did not start the step", state.node_id)
        } else {
            format!("node {}: {error}", state.node_id)
        };
        run.status = RUNNING.into();
        let run = self.commit(run, "mission.run.step_failed", None).await?;
        self.advance(run, nodes).await.map(Some)
    }

    /// Pauses, resumes or cancels a run. Resuming a failed run retries its
    /// step.
    pub async fn control(
        &self,
        org: &str,
        run_id: &str,
        control: Control,
        actor: &Actor,
        nodes: &dyn Nodes,
    ) -> Result<Run, Error> {
        let mut run = self.store.get(org, run_id).await?;
        let actor = serde_json::to_value(actor).ok();
        match control {
            Control::Pause => {
                if !matches!(run.status.as_str(), RUNNING | WAITING) {
                    return Err(Error::Invalid(format!(
                        "a {} run cannot be paused",
                        run.status
                    )));
                }
                run.status = PAUSED.into();
                self.commit(run, "mission.run.paused", actor).await
            }
            Control::Resume => {
                match run.status.as_str() {
                    PAUSED => {}
                    FAILED if !run.step.is_empty() => {
                        // Retry the step that failed.
                        let attempt = run.steps.get(&run.step).map_or(0, |s| s.attempt);
                        run.steps.insert(
                            run.step.clone(),
                            Step {
                                attempt,
                                ..Step::default()
                            },
                        );
                        run.error = String::new();
                    }
                    other => {
                        return Err(Error::Invalid(format!("a {other} run cannot be resumed")));
                    }
                }
                run.status = RUNNING.into();
                run.run_at = None;
                let run = self.commit(run, "mission.run.resumed", actor).await?;
                self.advance(run, nodes).await
            }
            Control::Cancel => {
                if run.finished() {
                    return Err(Error::Invalid(format!(
                        "a {} run cannot be cancelled",
                        run.status
                    )));
                }
                if let Some(state) = run.steps.get(&run.step)
                    && state.status == "waiting"
                    && !state.node_run_id.is_empty()
                {
                    let mut params = Map::new();
                    params.insert(
                        "commandId".into(),
                        Value::String(format!("{}:{}:cancel", run.run_id, run.step)),
                    );
                    params.insert("runId".into(), Value::String(state.node_run_id.clone()));
                    // Best effort: the node may be gone; the run ends here either way.
                    let _ = nodes
                        .command(&run.organization_id, &state.node_id, "run.cancel", params)
                        .await;
                }
                run.status = CANCELLED.into();
                run.run_at = None;
                // A delegation out keeps the run's record checked after it ends.
                self.cancel_delegation(&mut run).await;
                self.commit(run, "mission.run.cancelled", actor).await
            }
        }
    }

    /// Moves every run that is due. Returns how many were looked at.
    pub async fn tick(&self, nodes: &dyn Nodes) -> usize {
        let Ok(runs) = self.store.active(None).await else {
            return 0;
        };
        let now = Utc::now();
        let mut moved = 0;
        for run in runs {
            let due = run.run_at.is_none_or(|at| at <= now);
            let idle_gate = run
                .steps
                .get(&run.step)
                // Gates wait for people, held steps for someone at the node.
                .is_some_and(|s| {
                    (s.kind == "gate" && s.status == "waiting" && s.recorded) || s.status == "held"
                });
            if !due || idle_gate {
                continue;
            }
            moved += 1;
            match self.advance(run, nodes).await {
                Ok(_) | Err(Error::Conflict) => {}
                Err(e) => eprintln!("agentux-command: missions: {e}"),
            }
        }
        self.reconcile_cancelled().await;
        moved
    }
}

/// A node run's status in its `run.snapshot` answer: agentux-core answers
/// with its `runs.get` detail, `{"run": {"status", ...}, "attempts", ...}`;
/// a bare `{"status"}` is read too.
fn snapshot_status(snapshot: &Value) -> Option<&str> {
    snapshot["run"]["status"]
        .as_str()
        .or_else(|| snapshot["status"].as_str())
}

fn snapshot_error(snapshot: &Value) -> Option<&str> {
    snapshot["run"]["error"]
        .as_str()
        .or_else(|| snapshot["error"].as_str())
        .filter(|e| !e.is_empty())
}

/// The node's own id for a run it started: `run.start` answers
/// `{"localRunId", "run": {"id", ...}}` (agentux-core's gateway).
fn node_run_id(result: &Value) -> String {
    [
        &result["localRunId"],
        &result["run"]["id"],
        &result["id"],
        &result["runId"],
    ]
    .iter()
    .find_map(|v| v.as_str())
    .unwrap_or_default()
    .to_string()
}

// Delegate steps (command#71, agentux ADR 0029): Command calls an external
// agent the definition declares, keeps what it answers as evidence, and
// never holds a call open across ticks.
impl Engine {
    async fn delegate_step(
        &self,
        mut run: Run,
        mut state: Step,
        document: &Value,
        spec: &Value,
    ) -> Result<Run, Error> {
        let now = Utc::now();
        if run.run_at.is_some_and(|at| at > now) {
            return Ok(run);
        }
        let Some((peers, config)) = self.peers.clone() else {
            return self
                .fail_delegate(run, state, "outbound A2A delegation is off on this server")
                .await;
        };
        let peer_id = spec["peer_id"].as_str().unwrap_or_default();
        let Some(peer) = delegation::peer(document, peer_id) else {
            return self
                .fail_delegate(run, state, &format!("peer {peer_id:?} is not declared"))
                .await;
        };
        match state.status.as_str() {
            "" => {
                let in_flight = self
                    .store
                    .active(Some(&run.organization_id))
                    .await?
                    .iter()
                    .filter(|r| r.run_id != run.run_id && delegating(r))
                    .count();
                if in_flight >= config.max_in_flight {
                    return self
                        .wait_for_node(
                            run,
                            &format!("waiting: {in_flight} delegations are in flight in this organization"),
                            WAIT_DELEGATION,
                            None,
                        )
                        .await;
                }
                let attempt = state.attempt.max(0) + 1;
                let minutes = spec["timeout_minutes"]
                    .as_i64()
                    .unwrap_or(delegation::DEFAULT_TIMEOUT_MINUTES)
                    .clamp(1, delegation::MAX_TIMEOUT_MINUTES);
                state = Step {
                    kind: "delegate".into(),
                    status: "sending".into(),
                    attempt,
                    started_at: Some(now),
                    delegation: Some(Delegation {
                        peer_id: peer.id.clone(),
                        skill_id: spec["skill_id"].as_str().unwrap_or_default().into(),
                        message_id: format!("{}:{}:{attempt}", run.run_id, run.step),
                        deadline: Some(now + Duration::minutes(minutes)),
                        poll_after: POLL_FIRST,
                        ..Delegation::default()
                    }),
                    ..Step::default()
                };
                run.status = RUNNING.into();
                run.error.clear();
                self.send(run, state, &peer, peers.as_ref(), spec, true)
                    .await
            }
            "sending" => {
                self.send(run, state, &peer, peers.as_ref(), spec, false)
                    .await
            }
            "waiting" => {
                let d = state.delegation.clone().unwrap_or_default();
                if d.deadline.is_some_and(|at| now > at) {
                    return self
                        .request_cancel(
                            run,
                            state,
                            &peer,
                            peers.as_ref(),
                            "the step's deadline passed",
                        )
                        .await;
                }
                let path = format!("/tasks/{}", d.remote_task_id);
                match peers.call(&peer, &path, None).await {
                    Ok(answer) => {
                        let task = if answer["task"].is_object() {
                            &answer["task"]
                        } else {
                            &answer
                        };
                        self.on_task(run, state, &peer, peers.as_ref(), task).await
                    }
                    Err(CallError::Retry(why)) => self.later(run, state, &why).await,
                    Err(CallError::Fail(why)) => self.fail_delegate(run, state, &why).await,
                }
            }
            "cancel_pending" => self.reconcile(run, state, &peer, peers.as_ref()).await,
            _ => Ok(run),
        }
    }

    /// Sends the step's message, or sends it again after a failed call.
    async fn send(
        &self,
        mut run: Run,
        mut state: Step,
        peer: &Peer,
        peers: &dyn Peers,
        spec: &Value,
        first: bool,
    ) -> Result<Run, Error> {
        let now = Utc::now();
        let mut d = state.delegation.clone().unwrap_or_default();
        if d.deadline.is_some_and(|at| now > at) {
            return self
                .fail_delegate(
                    run,
                    state,
                    "the peer was not reached before the step's deadline",
                )
                .await;
        }
        d.sends += 1;
        state.delegation = Some(d.clone());
        // Reserve the run before the call, as an agent step does: a tick
        // meanwhile must not send the same message alongside this one.
        run.steps.insert(run.step.clone(), state.clone());
        run.run_at = Some(now + Duration::seconds(d.poll_after.max(POLL_FIRST)));
        run = self
            .commit(
                run,
                if first {
                    "mission.run.step_started"
                } else {
                    "mission.run.step_retrying"
                },
                None,
            )
            .await?;
        self.audit_delegation(
            &run,
            &state,
            "a2a.delegation.sent",
            json!({"send": d.sends}),
        )
        .await;
        let mut parts = vec![json!({"text": spec["instructions"].as_str().unwrap_or_default()})];
        if spec["send_input"].as_bool() == Some(true) && !run.input.prompt.is_empty() {
            parts.push(json!({"text": run.input.prompt}));
        }
        let body = json!({
            "message": {
                "messageId": d.message_id,
                "role": "ROLE_USER",
                "parts": parts,
                "metadata": {"skillId": d.skill_id},
            },
            "configuration": {
                "acceptedOutputModes": ["text/plain"],
                "returnImmediately": true,
            },
        });
        match peers.call(peer, "/message:send", Some(body)).await {
            Ok(answer) if answer["task"].is_object() => {
                self.on_task(run, state, peer, peers, &answer["task"]).await
            }
            Ok(answer) if answer["message"].is_object() => {
                // A direct answer ends the step: there is no remote task.
                let parts = answer["message"]["parts"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                self.complete_delegate(run, state, evidence(&parts)).await
            }
            Ok(_) => {
                self.fail_delegate(
                    run,
                    state,
                    &format!("peer {} answered neither a task nor a message", peer.id),
                )
                .await
            }
            Err(CallError::Retry(why)) => self.later(run, state, &why).await,
            Err(CallError::Fail(why)) => self.fail_delegate(run, state, &why).await,
        }
    }

    /// What the peer says of its task.
    async fn on_task(
        &self,
        run: Run,
        mut state: Step,
        peer: &Peer,
        peers: &dyn Peers,
        task: &Value,
    ) -> Result<Run, Error> {
        let mut d = state.delegation.clone().unwrap_or_default();
        let id = task["id"].as_str().unwrap_or_default();
        if !delegation::safe_remote_id(id) {
            return self
                .fail_delegate(
                    run,
                    state,
                    &format!("peer {} gave an unusable task id", peer.id),
                )
                .await;
        }
        if !d.remote_task_id.is_empty() && d.remote_task_id != id {
            return self
                .fail_delegate(
                    run,
                    state,
                    &format!("peer {} answered for another task", peer.id),
                )
                .await;
        }
        d.remote_task_id = id.into();
        d.remote_context_id = delegation::clip(task["contextId"].as_str().unwrap_or_default(), 256);
        let remote = task["status"]["state"].as_str().unwrap_or_default();
        d.remote_state = delegation::clip(remote, 64);
        state.delegation = Some(d);
        let said = |task: &Value| {
            let text = evidence(
                task["status"]["message"]["parts"]
                    .as_array()
                    .map_or(&[][..], |p| p),
            )
            .text;
            if text.is_empty() {
                String::new()
            } else {
                format!(": {}", delegation::clip(text.trim(), 200))
            }
        };
        match remote {
            "TASK_STATE_COMPLETED" => {
                self.complete_delegate(run, state, task_evidence(task))
                    .await
            }
            "TASK_STATE_FAILED" | "TASK_STATE_REJECTED" | "TASK_STATE_CANCELED" => {
                let what = match remote {
                    "TASK_STATE_FAILED" => "failed",
                    "TASK_STATE_REJECTED" => "rejected",
                    _ => "cancelled",
                };
                let why = format!("peer {} {what} the task{}", peer.id, said(task));
                self.fail_delegate(run, state, &why).await
            }
            "TASK_STATE_INPUT_REQUIRED" | "TASK_STATE_AUTH_REQUIRED" => {
                self.request_cancel(
                    run,
                    state,
                    peer,
                    peers,
                    "the peer asked for an interaction AgentUX does not support",
                )
                .await
            }
            _ => {
                let first = state.status == "sending";
                state.status = "waiting".into();
                state.error.clear();
                self.poll_later(run, state, first).await
            }
        }
    }

    /// Asks the peer to cancel its task, once, then reconciles.
    async fn request_cancel(
        &self,
        mut run: Run,
        mut state: Step,
        peer: &Peer,
        peers: &dyn Peers,
        reason: &str,
    ) -> Result<Run, Error> {
        let now = Utc::now();
        let mut d = state.delegation.clone().unwrap_or_default();
        d.cancel_requested_at = Some(now);
        d.cancel_reason = reason.into();
        d.poll_after = POLL_FIRST;
        state.delegation = Some(d.clone());
        state.status = "cancel_pending".into();
        run.steps.insert(run.step.clone(), state.clone());
        run.run_at = Some(now + Duration::seconds(POLL_FIRST));
        run = self.commit(run, "mission.run.checked", None).await?;
        self.audit_delegation(&run, &state, "a2a.delegation.cancel_requested", json!({}))
            .await;
        let path = format!("/tasks/{}:cancel", d.remote_task_id);
        match peers.call(peer, &path, Some(json!({}))).await {
            Ok(task) => self.settle(run, state, &task).await,
            Err(_) => Ok(run),
        }
    }

    /// A cancel was asked for: has the remote task ended?
    async fn reconcile(
        &self,
        run: Run,
        state: Step,
        peer: &Peer,
        peers: &dyn Peers,
    ) -> Result<Run, Error> {
        let d = state.delegation.clone().unwrap_or_default();
        let path = format!("/tasks/{}", d.remote_task_id);
        match peers.call(peer, &path, None).await {
            Ok(answer) => {
                let task = if answer["task"].is_object() {
                    answer["task"].clone()
                } else {
                    answer
                };
                self.settle(run, state, &task).await
            }
            Err(_) => self.settle(run, state, &Value::Null).await,
        }
    }

    /// Ends a cancelled delegation if the peer confirms its task ended, or
    /// once checking has gone on long enough; otherwise checks again later.
    async fn settle(&self, mut run: Run, mut state: Step, task: &Value) -> Result<Run, Error> {
        let now = Utc::now();
        let mut d = state.delegation.clone().unwrap_or_default();
        let remote = task["status"]["state"].as_str().unwrap_or_default();
        let ended = matches!(
            remote,
            "TASK_STATE_COMPLETED"
                | "TASK_STATE_FAILED"
                | "TASK_STATE_REJECTED"
                | "TASK_STATE_CANCELED"
        );
        if !remote.is_empty() {
            d.remote_state = delegation::clip(remote, 64);
        }
        let expired = d
            .cancel_requested_at
            .is_some_and(|at| now > at + Duration::minutes(RECONCILE_MINUTES));
        if !ended && !expired {
            d.poll_after = (d.poll_after * 2).clamp(POLL_FIRST, POLL_MAX);
            run.run_at = Some(now + Duration::seconds(d.poll_after));
            state.delegation = Some(d);
            run.steps.insert(run.step.clone(), state);
            return self.commit(run, "mission.run.checked", None).await;
        }
        let mut why = d.cancel_reason.clone();
        if !ended {
            d.unresolved = true;
            why.push_str("; the peer has not confirmed that its task ended");
        }
        state.delegation = Some(d.clone());
        state.status = "failed".into();
        state.error = why;
        state.finished_at = Some(now);
        run.steps.insert(run.step.clone(), state.clone());
        run.run_at = None;
        let run = self.commit(run, "mission.run.step_failed", None).await?;
        self.audit_delegation(
            &run,
            &state,
            if d.unresolved {
                "a2a.delegation.unresolved"
            } else {
                "a2a.delegation.failed"
            },
            json!({}),
        )
        .await;
        Ok(run)
    }

    /// Calls again later: the peer was not reached, or its task goes on.
    async fn later(&self, run: Run, mut state: Step, why: &str) -> Result<Run, Error> {
        state.error = delegation::clip(why, 300);
        self.poll_later(run, state, false).await
    }

    async fn poll_later(&self, mut run: Run, mut state: Step, first: bool) -> Result<Run, Error> {
        let now = Utc::now();
        let mut d = state.delegation.clone().unwrap_or_default();
        let wait = if first { POLL_FIRST } else { d.poll_after };
        d.poll_after = (wait * 2).clamp(POLL_FIRST, POLL_MAX);
        state.delegation = Some(d);
        run.steps.insert(run.step.clone(), state);
        run.status = RUNNING.into();
        run.run_at = Some(now + Duration::seconds(wait));
        self.commit(
            run,
            if first {
                "mission.run.dispatched"
            } else {
                "mission.run.checked"
            },
            None,
        )
        .await
    }

    async fn complete_delegate(
        &self,
        mut run: Run,
        mut state: Step,
        evidence: Evidence,
    ) -> Result<Run, Error> {
        let mut d = state.delegation.clone().unwrap_or_default();
        d.evidence = Some(evidence);
        state.delegation = Some(d);
        state.status = "done".into();
        state.error.clear();
        state.finished_at = Some(Utc::now());
        run.steps.insert(run.step.clone(), state.clone());
        run.run_at = None;
        let run = self.commit(run, "mission.run.step_completed", None).await?;
        self.audit_delegation(&run, &state, "a2a.delegation.completed", json!({}))
            .await;
        Ok(run)
    }

    async fn fail_delegate(&self, mut run: Run, mut state: Step, why: &str) -> Result<Run, Error> {
        if state.kind.is_empty() {
            state.kind = "delegate".into();
            state.started_at = Some(Utc::now());
        }
        state.status = "failed".into();
        state.error = delegation::clip(why, 300);
        state.finished_at = Some(Utc::now());
        run.steps.insert(run.step.clone(), state.clone());
        run.run_at = None;
        let run = self.commit(run, "mission.run.step_failed", None).await?;
        if state.delegation.is_some() {
            self.audit_delegation(&run, &state, "a2a.delegation.failed", json!({}))
                .await;
        }
        Ok(run)
    }

    /// The audit trail's record of a delegation: ids only, never what was
    /// sent or answered.
    async fn audit_delegation(&self, run: &Run, state: &Step, event_type: &str, extra: Value) {
        let d = state.delegation.clone().unwrap_or_default();
        let mut data = json!({
            "runId": run.run_id,
            "missionId": run.mission_id,
            "step": run.step,
            "attempt": state.attempt,
            "peerId": d.peer_id,
            "skillId": d.skill_id,
            "remoteTaskId": d.remote_task_id,
        });
        if let (Some(data), Some(extra)) = (data.as_object_mut(), extra.as_object()) {
            data.extend(extra.clone());
        }
        let event_id = format!("audit-{}", crate::random_hex(12));
        let event = office::Event {
            event_id: event_id.clone(),
            event_type: event_type.into(),
            organization_id: run.organization_id.clone(),
            node_id: "command.audit".into(),
            run_id: run.run_id.clone(),
            occurred_at: crate::now_rfc3339(),
            correlation_id: run.run_id.clone(),
            actor: Some(engine_actor()),
            data: Some(data),
            ..office::Event::default()
        };
        if let Err(e) = self.office.apply_event(event).await {
            eprintln!(
                "agentux-command: run {} {event_type}: the Office did not take it: {e}",
                run.run_id
            );
        }
    }

    /// A run is being cancelled while its delegation is out: ask the peer
    /// to cancel too, and keep checking after the run has ended.
    async fn cancel_delegation(&self, run: &mut Run) {
        let Some(state) = run.steps.get(&run.step).cloned() else {
            return;
        };
        if state.kind != "delegate" || !matches!(state.status.as_str(), "sending" | "waiting") {
            return;
        }
        let now = Utc::now();
        let mut state = state;
        let mut d = state.delegation.clone().unwrap_or_default();
        if d.remote_task_id.is_empty() {
            // Nothing the peer acknowledged: nothing to cancel there.
            state.status = "failed".into();
            state.error = "the run was cancelled".into();
            state.finished_at = Some(now);
            run.steps.insert(run.step.clone(), state);
            run.run_at = None;
            return;
        }
        d.cancel_requested_at = Some(now);
        d.cancel_reason = "the run was cancelled".into();
        d.poll_after = POLL_FIRST;
        state.delegation = Some(d.clone());
        state.status = "cancel_pending".into();
        run.steps.insert(run.step.clone(), state.clone());
        run.run_at = Some(now + Duration::seconds(POLL_FIRST));
        self.audit_delegation(run, &state, "a2a.delegation.cancel_requested", json!({}))
            .await;
        let (Some((peers, _)), Ok(document)) = (self.peers.clone(), self.document(run).await)
        else {
            return;
        };
        if let Some(peer) = delegation::peer(&document, &d.peer_id) {
            let path = format!("/tasks/{}:cancel", d.remote_task_id);
            // Best effort: reconciliation goes on from the run's record.
            let _ = peers.call(&peer, &path, Some(json!({}))).await;
        }
    }

    /// Checks the cancelled runs whose delegation is not settled.
    async fn reconcile_cancelled(&self) {
        let Ok(runs) = self.store.reconciling().await else {
            return;
        };
        let now = Utc::now();
        for run in runs {
            if run.run_at.is_some_and(|at| at > now) {
                continue;
            }
            let state = run.steps.get(&run.step).cloned().unwrap_or_default();
            let peer = match (&self.peers, self.document(&run).await) {
                (Some(_), Ok(document)) => delegation::peer(
                    &document,
                    &state.delegation.clone().unwrap_or_default().peer_id,
                ),
                _ => None,
            };
            let result = match (state.status.as_str(), peer, self.peers.clone()) {
                ("cancel_pending", Some(peer), Some((peers, _))) => {
                    self.reconcile(run, state, &peer, peers.as_ref()).await
                }
                // Nothing this server can ask: it is reported unresolved
                // when checking has gone on long enough.
                _ => self.settle(run, state, &Value::Null).await,
            };
            if let Err(e) = result
                && !matches!(e, Error::Conflict)
            {
                eprintln!("agentux-command: missions: {e}");
            }
        }
    }
}

/// Whether a run's current step is a delegation the peer is working on.
fn delegating(run: &Run) -> bool {
    run.steps.get(&run.step).is_some_and(|s| {
        s.kind == "delegate"
            && matches!(s.status.as_str(), "sending" | "waiting" | "cancel_pending")
    })
}

/// The text of `parts`, bounded, and what the other parts are.
fn evidence(parts: &[Value]) -> Evidence {
    let mut out = Evidence::default();
    for part in parts {
        if let Some(text) = part["text"].as_str() {
            if !out.text.is_empty() {
                out.text.push_str("\n\n");
            }
            out.text.push_str(text);
        } else if out.other_parts.len() < 20 {
            out.other_parts.push(json!({
                "mediaType": delegation::clip(part["mediaType"].as_str().unwrap_or_default(), 100),
                "filename": delegation::clip(part["filename"].as_str().unwrap_or_default(), 200),
            }));
        }
    }
    if out.text.len() > EVIDENCE_LIMIT {
        out.text = delegation::clip(&out.text, EVIDENCE_LIMIT);
        out.truncated = true;
    }
    out
}

/// A finished task's evidence: its artifacts, then its final message.
fn task_evidence(task: &Value) -> Evidence {
    let mut parts = Vec::new();
    for artifact in task["artifacts"].as_array().into_iter().flatten() {
        parts.extend(artifact["parts"].as_array().cloned().unwrap_or_default());
    }
    parts.extend(
        task["status"]["message"]["parts"]
            .as_array()
            .cloned()
            .unwrap_or_default(),
    );
    evidence(&parts)
}
