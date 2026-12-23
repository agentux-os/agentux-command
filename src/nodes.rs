//! What Command knows of each node, from its messages. Kept in memory for
//! every request, and, on a production server, written to PostgreSQL behind
//! each change ([`persist`]) and read back at startup, so a restarted Command
//! still knows its nodes, their agents, runs and approvals.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

/// A node heard from within this many seconds is online...
const ONLINE_FOR: i64 = 90;
/// ...within this many, degraded (heartbeats come every 30 seconds).
const DEGRADED_FOR: i64 = 300;

/// What Command knows of one AgentUX node: what it said in node.hello and
/// heartbeats, and the latest of its agent, limit, run and approval events.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Node {
    #[serde(rename = "nodeId")]
    pub id: String,
    pub organization_id: String,
    pub capabilities: Option<Vec<String>>,
    /// Optional protocol extensions Command accepted during the latest hello.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub accepted_capabilities: Vec<String>,
    /// The organization catalog the node holds (`node.hello`
    /// `appliedCatalog`, protocol ADR 0021), as it last reported or
    /// answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_catalog: Option<Value>,
    pub status: String,
    #[serde(rename = "agentuxVersion", skip_serializing_if = "String::is_empty")]
    pub agentux_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_seen_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capacity: Option<Value>,
    /// The node's agent CLIs and usage limits, as its last harness.status
    /// and harness.limits_changed reported them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harnesses: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limits: Option<Value>,
    /// The latest event of each run, and approvals still waiting, by id.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub runs: BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub pending_approvals: BTreeMap<String, Value>,
    pub last_sequence: i64,
    /// The node's clock minus Command's, in seconds, from its latest
    /// heartbeat's `occurredAt` against its arrival (agentux-protocol ADR
    /// 0022): a node refuses signed commands once it is off by too much.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clock_offset_seconds: Option<i64>,
    /// [`clock_status`] of that offset: `ok`, `near_limit` or
    /// `beyond_limit`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub clock_status: String,
    /// What the node answered the latest `node.keys` (agentux-protocol ADR
    /// 0022): `status` (`applied`, `mismatch`, `refused`, `unreachable`),
    /// the `trustAnchor` it uses and whether it is `confirmed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_trust: Option<Value>,
    /// When the node last refused a command as `command_signature_invalid`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub signature_refused_at: String,
    /// How the node authenticated its latest request (agentux ADR 0031):
    /// `certificate`, or `credential` (a bearer credential or token).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub authentication: String,
    /// When the latest certificate it presented expires (RFC 3339).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub certificate_not_after: String,
    /// `workstation` or `autonomous_container`, reported in `node.hello`
    /// (ADR 0032 Phase 2).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub node_kind: String,
    /// Whether the node runs with `--auto-approve-permissions`, reported in
    /// `node.hello` for auditability (ADR 0032 Phase 2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_approve_permissions: Option<bool>,
    /// Whether the node has its command connection open (set by the server).
    pub connected: bool,
    /// `online`, `degraded` or `offline`, from how long ago it was last
    /// heard from (set when listed).
    #[serde(skip_deserializing)]
    pub presence: String,
    /// Runs sent to the node that its reported capacity doesn't count yet.
    #[serde(skip)]
    pub slots: Vec<Taken>,
}

/// A place taken on a node by a run Command sends it, until the node counts
/// that run itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Taken {
    id: u64,
    /// The node's id of the run, once it answered.
    run_id: String,
    /// When the node answered, or Command stopped waiting for it.
    answered: Option<Instant>,
}

/// A heartbeat this soon after the node took a run may have been made
/// before: the run keeps its place until the next one.
const HEARTBEAT_MAY_MISS: Duration = Duration::from_secs(2);

/// Holds a place on a node ([`Registry::reserve`]). Dropped before
/// [`Slot::sending`], it gives the place back; after, the node may have the
/// run, so the place stays until a later heartbeat.
#[derive(Debug, Default)]
pub struct Slot {
    nodes: Option<Arc<Mutex<HashMap<String, Node>>>>,
    node_id: String,
    id: u64,
    sending: bool,
}

impl Slot {
    /// The run is about to be sent.
    pub fn sending(&mut self) {
        self.sending = true;
    }

    /// The node took the run, as its run `run_id`.
    pub fn taken(mut self, run_id: &str) {
        self.settle(Some(run_id));
    }

    /// The node didn't take the run.
    pub fn release(mut self) {
        self.sending = false;
    }

    fn settle(&mut self, run_id: Option<&str>) {
        let Some(nodes) = self.nodes.take() else {
            return;
        };
        let mut nodes = nodes.lock().unwrap_or_else(|e| e.into_inner());
        let Some(node) = nodes.get_mut(&self.node_id) else {
            return;
        };
        let over = run_id.is_some_and(|run| node.runs.get(run).is_some_and(ended));
        if over || !self.sending {
            node.slots.retain(|slot| slot.id != self.id);
        } else if let Some(slot) = node.slots.iter_mut().find(|slot| slot.id == self.id) {
            slot.run_id = run_id.unwrap_or_default().into();
            slot.answered = Some(Instant::now());
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.settle(None);
    }
}

/// Whether a run, as its node's latest event has it, is over.
fn ended(run: &Value) -> bool {
    matches!(
        run.get("state").and_then(Value::as_str),
        Some("done" | "failed" | "cancelled")
    )
}

/// How far a node's clock may be behind Command's: a signed command's
/// `occurredAt` more than the node's 60 s of skew ahead of the node's clock
/// is refused as dated in the future.
pub const CLOCK_BEHIND_LIMIT: i64 = 60;
/// How far it may be ahead: a command expires 5 minutes after `occurredAt`,
/// plus the node's 60 s of skew.
pub const CLOCK_AHEAD_LIMIT: i64 = 360;

/// Whether a node with this clock offset (its clock minus Command's)
/// verifies signed commands: `ok`, `near_limit` (half the limit or more,
/// time to fix its clock) or `beyond_limit` (it refuses them).
pub fn clock_status(offset_seconds: i64) -> &'static str {
    let limit = if offset_seconds < 0 {
        CLOCK_BEHIND_LIMIT
    } else {
        CLOCK_AHEAD_LIMIT
    };
    match offset_seconds.abs() {
        off if off >= limit => "beyond_limit",
        off if off * 2 >= limit => "near_limit",
        _ => "ok",
    }
}

/// Chooses among an organization's online, connected nodes the one to run
/// work needing `harnesses`: the least busy node that meets them, the node
/// id breaking ties. Returns its id and the reason, or a stable explanation
/// of why none can.
pub fn place(connected: Vec<Node>, harnesses: &[String]) -> Result<(String, String), String> {
    place_for(connected, harnesses, None)
}

/// Like [`place`], also filtering by optional `node_kind` (`workstation` or
/// `autonomous_container`) for hybrid fleets (ADR 0032 Phase 2).
pub fn place_for(
    mut connected: Vec<Node>,
    harnesses: &[String],
    node_kind: Option<&str>,
) -> Result<(String, String), String> {
    if connected.is_empty() {
        return Err("no node of the organization is connected".into());
    }
    connected.sort_by(|a, b| {
        a.active_runs()
            .cmp(&b.active_runs())
            .then_with(|| a.id.cmp(&b.id))
    });
    let mut refusals = Vec::new();
    let mut eligible = Vec::new();
    for node in &connected {
        match node.unmet_for(harnesses, node_kind) {
            None => eligible.push(node),
            Some(why) => refusals.push(format!("{} {why}", node.id)),
        }
    }
    let Some(chosen) = eligible.first() else {
        refusals.sort();
        return Err(format!(
            "no connected node of the organization can take the run: {}",
            refusals.join("; ")
        ));
    };
    let mut details = Vec::new();
    if let Some(kind) = node_kind {
        details.push(format!("kind {kind}"));
    }
    if !harnesses.is_empty() {
        details.push(format!("has {}", harnesses.join(", ")));
    }
    let needs = if details.is_empty() {
        String::new()
    } else {
        format!(", {}", details.join(", "))
    };
    Ok((
        chosen.id.clone(),
        format!(
            "least busy eligible node ({} active runs{needs}); {} of {} connected nodes eligible",
            chosen.active_runs(),
            eligible.len(),
            connected.len()
        ),
    ))
}

impl Node {
    /// Runs the node last reported as active (`capacity.activeRuns` in its
    /// heartbeat; 0 when it has not said), and those sent to it since.
    pub fn active_runs(&self) -> i64 {
        let reported = self
            .capacity
            .as_ref()
            .and_then(|capacity| capacity["activeRuns"].as_i64())
            .unwrap_or(0);
        reported + self.slots.len() as i64
    }

    /// Maximum concurrent active runs the node last advertised
    /// (`capacity.maxActiveRuns` in its heartbeat or status event).
    pub fn max_active_runs(&self) -> Option<i64> {
        self.capacity
            .as_ref()
            .and_then(|capacity| capacity["maxActiveRuns"].as_i64())
            .filter(|&max| max >= 1)
    }

    /// Why the node cannot take a run needing `harnesses`, from what it last
    /// reported over AUXP: its heartbeat status (`draining` and `error` take
    /// no new work), its capacity cap, and its `harness.status` inventory
    /// (each harness installed, and not signed out). `None` when it can.
    pub fn unmet(&self, harnesses: &[String]) -> Option<String> {
        self.unmet_for(harnesses, None)
    }

    /// Like [`Node::unmet`], also checking an optional required `node_kind`
    /// (`workstation` or `autonomous_container`).
    pub fn unmet_for(&self, harnesses: &[String], node_kind: Option<&str>) -> Option<String> {
        match self.status.as_str() {
            "draining" => return Some("is draining".into()),
            "error" => return Some("reports an error".into()),
            _ => {}
        }
        if let Some(max) = self.max_active_runs()
            && self.active_runs() >= max
        {
            return Some(format!(
                "is at capacity ({}/{max} active runs)",
                self.active_runs()
            ));
        }
        if let Some(want) = node_kind {
            if self.node_kind.is_empty() {
                return Some(format!("does not report node kind {want}"));
            }
            if self.node_kind != want {
                return Some(format!("has node kind {}, needs {want}", self.node_kind));
            }
        }
        for id in harnesses {
            let reported = self
                .harnesses
                .as_ref()
                .and_then(Value::as_array)
                .and_then(|list| list.iter().find(|h| h["id"].as_str() == Some(id)));
            let Some(harness) = reported else {
                return Some(format!("does not report harness {id}"));
            };
            if harness["installed"].as_bool() != Some(true) {
                return Some(format!("does not have harness {id} installed"));
            }
            if harness["signedIn"].as_bool() == Some(false) {
                return Some(format!("is signed out of harness {id}"));
            }
        }
        None
    }

    /// Online, degraded or offline at `now`, from when it was last heard.
    pub fn presence_at(&self, now: DateTime<Utc>) -> &'static str {
        let Ok(seen) = DateTime::parse_from_rfc3339(&self.last_seen_at) else {
            return "offline";
        };
        match (now - seen.with_timezone(&Utc)).num_seconds() {
            age if age <= ONLINE_FOR => "online",
            age if age <= DEGRADED_FOR => "degraded",
            _ => "offline",
        }
    }
}

/// One node event as the registry applies it.
#[derive(Debug, Clone, Default)]
pub struct Event {
    pub node_id: String,
    pub organization_id: String,
    pub method: String,
    pub sequence: i64,
    pub occurred_at: String,
    pub run_id: String,
    pub request_id: String,
    pub state: String,
    pub harnesses: Option<Value>,
    pub limits: Option<Value>,
    /// The whole params object, kept for runs and approvals.
    pub params: Option<Value>,
}

/// Bounds the runs kept per node; the oldest finished ones go first.
const MAX_RUNS: usize = 200;

#[derive(Default)]
pub struct Registry {
    nodes: Arc<Mutex<HashMap<String, Node>>>,
    next_slot: AtomicU64,
    /// Where changed nodes go to be stored, when they are.
    store: Mutex<Option<mpsc::UnboundedSender<PersistRequest>>>,
}

/// A registry snapshot for the asynchronous PostgreSQL writer.
pub struct PersistRequest {
    node: Node,
    completion: Option<oneshot::Sender<Result<(), String>>>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Node>> {
        self.nodes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sends every change from now on to `store` ([`persist::writer`]).
    pub fn store_to(&self, store: mpsc::UnboundedSender<PersistRequest>) {
        *self.store.lock().unwrap_or_else(|e| e.into_inner()) = Some(store);
    }

    /// Takes nodes stored before a restart, as they were.
    pub fn load(&self, stored: Vec<Node>) {
        let mut nodes = self.lock();
        for mut node in stored {
            node.connected = false;
            nodes.insert(node.id.clone(), node);
        }
    }

    fn stored(&self, node: &Node) {
        if let Some(store) = self
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            let _ = store.send(PersistRequest {
                node: node.clone(),
                completion: None,
            });
        }
    }

    pub fn hello(&self, mut node: Node) {
        let mut nodes = self.lock();
        // A node saying hello again keeps what it reported before.
        if let Some(known) = nodes.get(&node.id) {
            node.harnesses = known.harnesses.clone();
            node.limits = known.limits.clone();
            node.runs = known.runs.clone();
            node.slots = known.slots.clone();
            // Its limit still holds until its next heartbeat.
            if node.capacity.is_none() {
                node.capacity = known.capacity.clone();
            }
            node.pending_approvals = known.pending_approvals.clone();
            node.last_sequence = known.last_sequence;
            node.command_trust = known.command_trust.clone();
            node.signature_refused_at = known.signature_refused_at.clone();
            node.clock_offset_seconds = known.clock_offset_seconds;
            node.clock_status = known.clock_status.clone();
            node.authentication = known.authentication.clone();
            node.certificate_not_after = known.certificate_not_after.clone();
            if node.node_kind.is_empty() {
                node.node_kind = known.node_kind.clone();
            }
            if node.auto_approve_permissions.is_none() {
                node.auto_approve_permissions = known.auto_approve_permissions;
            }
        }
        node.status = "online".into();
        self.stored(&node);
        nodes.insert(node.id.clone(), node);
    }

    /// Records the catalog a node answered it applied (its next hello
    /// reports the same).
    pub fn set_applied_catalog(&self, id: &str, organization_id: &str, applied: Value) {
        let mut nodes = self.lock();
        if let Some(node) = nodes
            .get_mut(id)
            .filter(|node| node.organization_id == organization_id)
        {
            node.applied_catalog = Some(applied);
            let node = node.clone();
            self.stored(&node);
        }
    }

    /// Records what the node answered `node.keys`.
    pub fn set_command_trust(&self, id: &str, organization_id: &str, trust: Value) {
        self.update(id, organization_id, |node| node.command_trust = Some(trust));
    }

    /// Records how the node authenticated a request: with a certificate
    /// that expires at `certificate_not_after`, or with a credential
    /// (`None`). Stored only when it changes.
    pub fn authenticated(&self, id: &str, certificate_not_after: Option<String>) {
        let mut nodes = self.lock();
        let Some(node) = nodes.get_mut(id) else {
            return;
        };
        let authentication = if certificate_not_after.is_some() {
            "certificate"
        } else {
            "credential"
        };
        let not_after = certificate_not_after.unwrap_or_else(|| node.certificate_not_after.clone());
        if node.authentication == authentication && node.certificate_not_after == not_after {
            return;
        }
        node.authentication = authentication.into();
        node.certificate_not_after = not_after;
        let node = node.clone();
        self.stored(&node);
    }

    /// Records that the node refused a command's signature at `at`.
    pub fn signature_refused(&self, id: &str, at: &str) {
        let organization_id = match self.get(id) {
            Some(node) => node.organization_id,
            None => return,
        };
        self.update(id, &organization_id, |node| {
            node.signature_refused_at = at.into()
        });
    }

    fn update(&self, id: &str, organization_id: &str, change: impl FnOnce(&mut Node)) {
        let mut nodes = self.lock();
        if let Some(node) = nodes
            .get_mut(id)
            .filter(|node| node.organization_id == organization_id)
        {
            change(node);
            let node = node.clone();
            self.stored(&node);
        }
    }

    pub fn heartbeat(&self, id: &str, status: &str) {
        self.heartbeat_with(id, status, None, "");
    }

    /// Replaces one run's cached node snapshot after an expired event cursor.
    /// The event timeline remains in the Office log and is not reconstructed
    /// from this current-state summary.
    pub fn snapshot(&self, node_id: &str, organization_id: &str, run_id: &str, value: Value) {
        let mut nodes = self.lock();
        let Some(node) = nodes
            .get_mut(node_id)
            .filter(|node| node.organization_id == organization_id)
        else {
            return;
        };
        node.runs.insert(run_id.to_string(), value);
        if node.runs.len() > MAX_RUNS {
            trim_runs(&mut node.runs);
        }
        self.stored(node);
    }

    /// Removes a node from the in-memory registry (used when revoking
    /// ephemeral worker nodes so autoscaling churn does not accumulate).
    pub fn remove(&self, id: &str) -> Option<Node> {
        self.lock().remove(id)
    }

    /// Replaces a node's cached runs with a snapshot checkpoint's complete
    /// run inventory: runs the node no longer reports go, new ones appear.
    pub fn replace_runs(
        &self,
        node_id: &str,
        organization_id: &str,
        runs: BTreeMap<String, Value>,
    ) {
        let mut nodes = self.lock();
        let Some(node) = nodes
            .get_mut(node_id)
            .filter(|node| node.organization_id == organization_id)
        else {
            return;
        };
        node.runs = runs;
        if node.runs.len() > MAX_RUNS {
            trim_runs(&mut node.runs);
        }
        self.stored(node);
    }

    /// Records a heartbeat with the node's capacity and time.
    pub fn heartbeat_with(&self, id: &str, status: &str, capacity: Option<Value>, at: &str) {
        let mut nodes = self.lock();
        let Some(node) = nodes.get_mut(id) else {
            return;
        };
        node.status = status.into();
        node.slots.retain(|slot| {
            slot.answered
                .is_none_or(|at| at.elapsed() < HEARTBEAT_MAY_MISS)
        });
        if capacity.is_some() {
            node.capacity = capacity;
        }
        if !at.is_empty() {
            node.last_seen_at = at.into();
            if let Ok(sent) = DateTime::parse_from_rfc3339(at) {
                let offset = (sent.with_timezone(&Utc) - Utc::now()).num_seconds();
                let status = clock_status(offset);
                if status != "ok" && node.clock_status != status {
                    eprintln!(
                        "node {id}: its clock is {offset} s off Command's ({status}); signed commands need it within -{CLOCK_BEHIND_LIMIT} s to +{CLOCK_AHEAD_LIMIT} s"
                    );
                }
                node.clock_offset_seconds = Some(offset);
                node.clock_status = status.into();
            }
        }
        self.stored(node);
    }

    /// Records a node event. Events are at least once: one whose sequence is
    /// not above the node's last is a duplicate and changes nothing. Events
    /// from a node Command does not know yet (Command restarted) register
    /// it. Returns whether the event was new.
    pub fn apply(&self, event: Event) -> bool {
        let mut nodes = self.lock();
        let node = nodes.entry(event.node_id.clone()).or_insert_with(|| Node {
            id: event.node_id.clone(),
            organization_id: event.organization_id.clone(),
            status: "online".into(),
            ..Node::default()
        });
        let applied = apply_to_node(node, event);
        if applied {
            self.stored(node);
        }
        applied
    }

    /// Applies a replayable event and waits for the resulting registry state
    /// to be durably written before allowing the caller to acknowledge it.
    pub async fn apply_and_persist(&self, event: Event) -> Result<bool, String> {
        let (applied, completion) = {
            let mut nodes = self.lock();
            let node = nodes.entry(event.node_id.clone()).or_insert_with(|| Node {
                id: event.node_id.clone(),
                organization_id: event.organization_id.clone(),
                status: "online".into(),
                ..Node::default()
            });
            let applied = apply_to_node(node, event);
            let store = self.store.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let Some(store) = store else {
                return Err("node registry persistence writer is not configured".into());
            };
            let (completion_tx, completion_rx) = oneshot::channel();
            store
                .send(PersistRequest {
                    node: node.clone(),
                    completion: Some(completion_tx),
                })
                .map_err(|_| "node registry persistence writer stopped".to_string())?;
            (applied, completion_rx)
        };
        completion
            .await
            .map_err(|_| "node registry persistence writer stopped".to_string())??;
        Ok(applied)
    }

    pub fn get(&self, id: &str) -> Option<Node> {
        self.lock().get(id).cloned()
    }

    /// Takes a place for a run on the node `choose` picks among all, as one
    /// operation: two runs can't take the same last place.
    pub fn reserve<T>(
        &self,
        choose: impl FnOnce(Vec<Node>) -> Result<(String, T), String>,
    ) -> Result<(String, T, Slot), String> {
        let mut nodes = self.lock();
        let (node_id, chosen) = choose(Self::listed(&nodes))?;
        let id = self.next_slot.fetch_add(1, Ordering::Relaxed);
        if let Some(node) = nodes.get_mut(&node_id) {
            node.slots.push(Taken {
                id,
                ..Taken::default()
            });
        }
        let slot = Slot {
            nodes: Some(self.nodes.clone()),
            node_id: node_id.clone(),
            id,
            sending: false,
        };
        Ok((node_id, chosen, slot))
    }

    /// Every node, by id, with its presence now.
    pub fn list(&self) -> Vec<Node> {
        Self::listed(&self.lock())
    }

    fn listed(nodes: &HashMap<String, Node>) -> Vec<Node> {
        let now = Utc::now();
        let mut list: Vec<Node> = nodes.values().cloned().collect();
        for node in &mut list {
            node.presence = node.presence_at(now).to_string();
        }
        list.sort_by(|a, b| a.id.cmp(&b.id));
        list
    }
}

/// The registry in PostgreSQL (migration 005_node_state).
pub mod persist {
    use std::collections::HashMap;

    use tokio::sync::mpsc;
    use tokio_postgres::types::Json;

    use super::{Node, PersistRequest};

    /// Every stored node.
    pub async fn load(pool: &deadpool_postgres::Pool) -> Result<Vec<Node>, String> {
        let client = pool.get().await.map_err(|e| e.to_string())?;
        let rows = client
            .query(
                "SELECT ns.payload, c.accepted_capabilities
                 FROM node_state ns
                 LEFT JOIN command_node_capabilities c
                   ON c.organization_id=ns.organization_id AND c.node_id=ns.node_id
                 ORDER BY ns.node_id",
                &[],
            )
            .await
            .map_err(|e| format!("read node state: {e}"))?;
        Ok(rows
            .iter()
            .map(|row| {
                let mut node = row.get::<_, Json<Node>>(0).0;
                if let Some(Json(capabilities)) = row.get::<_, Option<Json<Vec<String>>>>(1) {
                    node.accepted_capabilities = capabilities;
                }
                node
            })
            .collect())
    }

    /// Persists the negotiated optional protocol capabilities before
    /// `node.hello` acknowledges them to the peer.
    pub async fn store_capabilities(
        pool: &deadpool_postgres::Pool,
        node_id: &str,
        organization_id: &str,
        accepted: &[String],
    ) -> Result<(), String> {
        let client = pool.get().await.map_err(|e| e.to_string())?;
        client
            .execute(
                "INSERT INTO command_node_capabilities (organization_id,node_id,accepted_capabilities)
                 VALUES ($1,$2,$3) ON CONFLICT (organization_id,node_id)
                 DO UPDATE SET accepted_capabilities=EXCLUDED.accepted_capabilities,updated_at=now()",
                &[&organization_id, &node_id, &Json(&accepted)],
            )
            .await
            .map_err(|e| format!("store accepted node capabilities: {e}"))?;
        Ok(())
    }

    /// Starts the task that stores changed nodes; send it each change. A
    /// burst of changes is written once per node, the latest.
    pub fn writer(pool: deadpool_postgres::Pool) -> mpsc::UnboundedSender<PersistRequest> {
        let (tx, mut rx) = mpsc::unbounded_channel::<PersistRequest>();
        tokio::spawn(async move {
            while let Some(first) = rx.recv().await {
                let mut latest = HashMap::from([(
                    first.node.id.clone(),
                    (first.node, first.completion.into_iter().collect::<Vec<_>>()),
                )]);
                while let Ok(more) = rx.try_recv() {
                    let entry = latest
                        .entry(more.node.id.clone())
                        .or_insert_with(|| (more.node.clone(), Vec::new()));
                    entry.0 = more.node;
                    if let Some(completion) = more.completion {
                        entry.1.push(completion);
                    }
                }
                let result = write(&pool, latest.values().map(|(node, _)| node.clone())).await;
                if let Err(e) = &result {
                    eprintln!("agentux-command: cannot store node state: {e}");
                }
                for (_, completions) in latest.into_values() {
                    for completion in completions {
                        let _ = completion.send(result.clone());
                    }
                }
            }
        });
        tx
    }

    async fn write(
        pool: &deadpool_postgres::Pool,
        nodes: impl Iterator<Item = Node>,
    ) -> Result<(), String> {
        let client = pool.get().await.map_err(|e| e.to_string())?;
        for mut node in nodes {
            node.connected = false;
            node.presence = String::new();
            client
                .execute(
                    "INSERT INTO node_state (node_id, organization_id, payload, updated_at) VALUES ($1, $2, $3, now())
                     ON CONFLICT (node_id) DO UPDATE SET organization_id = EXCLUDED.organization_id, payload = EXCLUDED.payload, updated_at = now()",
                    &[&node.id, &node.organization_id, &Json(&node)],
                )
                .await
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn apply_to_node(node: &mut Node, event: Event) -> bool {
    if event.sequence <= node.last_sequence {
        return false;
    }
    node.last_sequence = event.sequence;
    if !event.occurred_at.is_empty() {
        node.last_seen_at = event.occurred_at.clone();
    }
    let params = event.params.unwrap_or(Value::Null);
    match event.method.as_str() {
        "node.status_changed" => {
            if let Some(status) = params
                .pointer("/node/status")
                .and_then(Value::as_str)
                .filter(|s| matches!(*s, "ready" | "draining" | "error"))
            {
                node.status = status.to_string();
            }
            if let Some(capacity) = params
                .pointer("/node/capacity")
                .and_then(Value::as_object)
                .filter(|c| !c.is_empty())
            {
                // It may name the limit alone: the count stays.
                match node.capacity.as_mut().and_then(Value::as_object_mut) {
                    Some(known) => known.extend(capacity.clone()),
                    None => node.capacity = Some(Value::Object(capacity.clone())),
                }
            }
        }
        "harness.status" => node.harnesses = event.harnesses,
        "harness.limits_changed" => node.limits = event.limits,
        "approval.requested" => {
            if !event.request_id.is_empty() {
                node.pending_approvals.insert(event.request_id, params);
            }
        }
        "run.accepted" | "run.started" | "run.updated" | "run.completed" | "run.failed"
            if !event.run_id.is_empty() =>
        {
            if matches!(event.method.as_str(), "run.completed" | "run.failed") || ended(&params) {
                node.slots.retain(|slot| slot.run_id != event.run_id);
            }
            node.runs.insert(event.run_id.clone(), params);
            if node.runs.len() > MAX_RUNS {
                trim_runs(&mut node.runs);
            }
            if event.state != "waiting" {
                node.pending_approvals.retain(|_, approval| {
                    approval.get("runId").and_then(Value::as_str) != Some(&event.run_id)
                });
            }
        }
        _ => {}
    }
    true
}

/// Drops finished runs, oldest started first, down to MAX_RUNS.
fn trim_runs(runs: &mut BTreeMap<String, Value>) {
    let mut done: Vec<(String, String)> = runs
        .iter()
        .filter(|(_, run)| ended(run))
        .map(|(id, run)| {
            let started = run.get("startedAt").and_then(Value::as_str).unwrap_or("");
            (id.clone(), started.to_string())
        })
        .collect();
    done.sort_by(|a, b| a.1.cmp(&b.1));
    for (id, _) in done {
        if runs.len() <= MAX_RUNS {
            return;
        }
        runs.remove(&id);
    }
}

#[cfg(test)]
mod tests {

    fn candidate(id: &str, status: &str, active: i64, harnesses: Value) -> Node {
        Node {
            id: id.into(),
            organization_id: "org-1".into(),
            status: status.into(),
            capacity: Some(serde_json::json!({"activeRuns": active, "waitingForHuman": 0})),
            harnesses: Some(harnesses),
            ..Node::default()
        }
    }

    #[test]
    fn a_node_meets_requirements_only_from_what_it_reported() {
        let codex = |installed: bool, signed_in: Value| serde_json::json!([{"id": "codex", "installed": installed, "signedIn": signed_in}]);
        let needs = ["codex".to_string()];
        let ready = candidate("n", "ready", 0, codex(true, serde_json::json!(true)));
        assert_eq!(ready.unmet(&needs), None);
        // A harness that cannot tell whether it is signed in is not refused.
        let unknown = candidate("n", "ready", 0, codex(true, Value::Null));
        assert_eq!(unknown.unmet(&needs), None);
        let cases = [
            (
                candidate("n", "draining", 0, codex(true, serde_json::json!(true))),
                "is draining",
            ),
            (
                candidate("n", "error", 0, codex(true, serde_json::json!(true))),
                "reports an error",
            ),
            (
                candidate("n", "ready", 0, codex(false, serde_json::json!(true))),
                "does not have harness codex installed",
            ),
            (
                candidate("n", "ready", 0, codex(true, serde_json::json!(false))),
                "is signed out of harness codex",
            ),
            (
                candidate("n", "ready", 0, serde_json::json!([])),
                "does not report harness codex",
            ),
        ];
        for (node, why) in cases {
            assert_eq!(node.unmet(&needs).as_deref(), Some(why));
        }
        let mut silent = ready.clone();
        silent.harnesses = None;
        assert_eq!(
            silent.unmet(&needs).as_deref(),
            Some("does not report harness codex")
        );
        // Without requirements only the operational state matters; a node
        // that has said hello but no heartbeat yet ("online") is ready.
        assert_eq!(silent.unmet(&[]), None);
        let hello = candidate("n", "online", 0, serde_json::json!([]));
        assert_eq!(hello.unmet(&[]), None);
    }

    #[test]
    fn placement_takes_the_least_busy_eligible_node_and_explains_refusals() {
        let codex = serde_json::json!([{"id": "codex", "installed": true, "signedIn": true}]);
        let nodes = vec![
            candidate("node-c", "ready", 0, serde_json::json!([])),
            candidate("node-b", "ready", 2, codex.clone()),
            candidate("node-a", "ready", 2, codex.clone()),
            candidate("node-d", "draining", 0, codex.clone()),
        ];
        let needs = ["codex".to_string()];
        let (chosen, reason) = place(nodes.clone(), &needs).unwrap();
        assert_eq!(chosen, "node-a", "ties go to the lowest id");
        assert_eq!(
            reason,
            "least busy eligible node (2 active runs, has codex); 2 of 4 connected nodes eligible"
        );
        // The order nodes are listed in does not change the choice.
        let mut reversed = nodes.clone();
        reversed.reverse();
        assert_eq!(place(reversed, &needs).unwrap().0, "node-a");
        // Without requirements the idle ready node wins.
        assert_eq!(place(nodes.clone(), &[]).unwrap().0, "node-c");

        let none = place(nodes[2..].to_vec(), &["claude".to_string()]).unwrap_err();
        assert_eq!(
            none,
            "no connected node of the organization can take the run: node-a does not report harness claude; node-d is draining"
        );
        assert_eq!(
            place(Vec::new(), &needs).unwrap_err(),
            "no node of the organization is connected"
        );
    }

    #[test]
    fn a_checkpoint_replaces_the_cached_runs_of_its_own_node_only() {
        let registry = Registry::new();
        registry.hello(Node {
            id: "node-1".into(),
            organization_id: "org-1".into(),
            ..Node::default()
        });
        registry.snapshot(
            "node-1",
            "org-1",
            "gone",
            serde_json::json!({"runId": "gone"}),
        );
        let runs = BTreeMap::from([("kept".to_string(), serde_json::json!({"runId": "kept"}))]);
        registry.replace_runs("node-1", "other-org", runs.clone());
        assert!(registry.get("node-1").unwrap().runs.contains_key("gone"));
        registry.replace_runs("node-1", "org-1", runs.clone());
        assert_eq!(registry.get("node-1").unwrap().runs, runs);
    }

    use super::*;
    use serde_json::json;

    #[test]
    fn a_new_hello_keeps_what_command_learnt_of_the_nodes_trust() {
        let registry = Registry::new();
        let hello = || Node {
            id: "node-1".into(),
            organization_id: "org-1".into(),
            ..Node::default()
        };
        registry.hello(hello());
        let trust = json!({"status": "applied", "trustAnchor": "ab", "confirmed": false});
        registry.set_command_trust("node-1", "other-org", json!({}));
        assert_eq!(registry.get("node-1").unwrap().command_trust, None);
        registry.set_command_trust("node-1", "org-1", trust.clone());
        registry.signature_refused("node-1", "2026-12-14T00:00:00Z");
        registry.hello(hello());
        let node = registry.get("node-1").unwrap();
        assert_eq!(node.command_trust, Some(trust));
        assert_eq!(node.signature_refused_at, "2026-12-14T00:00:00Z");
    }

    #[test]
    fn a_heartbeat_tells_how_far_the_nodes_clock_is() {
        assert_eq!(clock_status(0), "ok");
        assert_eq!(clock_status(-29), "ok");
        assert_eq!(clock_status(-30), "near_limit");
        assert_eq!(clock_status(-60), "beyond_limit");
        assert_eq!(clock_status(179), "ok");
        assert_eq!(clock_status(180), "near_limit");
        assert_eq!(clock_status(360), "beyond_limit");

        let registry = Registry::new();
        registry.hello(Node {
            id: "node-1".into(),
            organization_id: "org-1".into(),
            ..Node::default()
        });
        let behind = (Utc::now() - chrono::Duration::seconds(90))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        registry.heartbeat_with("node-1", "ready", None, &behind);
        let node = registry.get("node-1").unwrap();
        assert!(
            node.clock_offset_seconds
                .is_some_and(|o| (-92..=-89).contains(&o)),
            "{:?}",
            node.clock_offset_seconds
        );
        assert_eq!(node.clock_status, "beyond_limit");
        let listed = serde_json::to_value(&node).unwrap();
        assert_eq!(listed["clockStatus"], "beyond_limit");
    }

    #[test]
    fn presence_follows_the_last_time_a_node_was_heard() {
        let now = Utc::now();
        let seen = |secs: i64| Node {
            last_seen_at: (now - chrono::Duration::seconds(secs)).to_rfc3339(),
            ..Node::default()
        };
        assert_eq!(seen(10).presence_at(now), "online");
        assert_eq!(seen(200).presence_at(now), "degraded");
        assert_eq!(seen(3600).presence_at(now), "offline");
        assert_eq!(
            Node::default().presence_at(now),
            "offline",
            "never heard from"
        );
    }

    #[tokio::test]
    async fn changes_go_to_the_store_and_load_back() {
        let registry = Registry::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        registry.store_to(tx);
        registry.hello(Node {
            id: "node-1".into(),
            organization_id: "org-1".into(),
            ..Node::default()
        });
        registry.heartbeat("node-1", "ready");
        assert_eq!(rx.recv().await.unwrap().node.status, "online");
        let latest = rx.recv().await.unwrap().node;
        assert_eq!(latest.status, "ready");

        let restarted = Registry::new();
        restarted.load(vec![Node {
            connected: true,
            ..latest
        }]);
        let node = restarted.get("node-1").unwrap();
        assert_eq!(node.status, "ready");
        assert!(!node.connected, "no connection survives a restart");
    }

    #[tokio::test]
    async fn replay_event_barrier_waits_for_registry_storage_confirmation() {
        let registry = Registry::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        registry.store_to(tx);

        let applying = tokio::spawn(async move {
            registry
                .apply_and_persist(Event {
                    node_id: "node-1".into(),
                    organization_id: "org-1".into(),
                    method: "harness.status".into(),
                    sequence: 1,
                    harnesses: Some(json!([{"id": "codex"}])),
                    ..Event::default()
                })
                .await
        });

        let request = rx.recv().await.unwrap();
        assert_eq!(request.node.harnesses, Some(json!([{"id": "codex"}])));
        assert!(!applying.is_finished(), "the barrier is still pending");
        request.completion.unwrap().send(Ok(())).unwrap();
        assert!(applying.await.unwrap().unwrap());
    }

    #[tokio::test]
    async fn replay_event_barrier_reports_registry_storage_failure() {
        let registry = Registry::new();
        let (tx, mut rx) = mpsc::unbounded_channel();
        registry.store_to(tx);
        let applying = tokio::spawn(async move {
            registry
                .apply_and_persist(Event {
                    node_id: "node-1".into(),
                    organization_id: "org-1".into(),
                    method: "harness.status".into(),
                    sequence: 1,
                    ..Event::default()
                })
                .await
        });

        let request = rx.recv().await.unwrap();
        request
            .completion
            .unwrap()
            .send(Err("database unavailable".into()))
            .unwrap();
        assert_eq!(applying.await.unwrap().unwrap_err(), "database unavailable");
    }

    #[tokio::test]
    async fn replay_event_barrier_fails_when_no_durable_writer_is_configured() {
        let registry = Registry::new();
        let result = registry
            .apply_and_persist(Event {
                node_id: "node-1".into(),
                organization_id: "org-1".into(),
                method: "harness.status".into(),
                sequence: 1,
                ..Event::default()
            })
            .await;

        assert_eq!(
            result.unwrap_err(),
            "node registry persistence writer is not configured"
        );
    }

    #[test]
    fn tracks_hello_and_heartbeat() {
        let registry = Registry::new();
        registry.hello(Node {
            id: "node-1".into(),
            organization_id: "org-1".into(),
            capabilities: Some(vec!["run.start".into()]),
            ..Node::default()
        });
        registry.heartbeat("node-1", "ready");
        let node = registry.get("node-1").unwrap();
        assert_eq!(node.status, "ready");
        assert_eq!(node.organization_id, "org-1");
    }

    #[test]
    fn ignores_heartbeats_from_unknown_nodes() {
        let registry = Registry::new();
        registry.heartbeat("unknown", "ready");
        assert!(registry.get("unknown").is_none());
    }

    #[test]
    fn applies_node_events_once_and_in_order() {
        let registry = Registry::new();
        assert!(registry.apply(Event {
            node_id: "node-1".into(),
            organization_id: "org-1".into(),
            method: "harness.status".into(),
            sequence: 1,
            harnesses: Some(json!([{"id": "codex"}])),
            ..Event::default()
        }));
        assert!(!registry.apply(Event {
            node_id: "node-1".into(),
            method: "harness.status".into(),
            sequence: 1,
            harnesses: Some(json!([])),
            ..Event::default()
        }));
        registry.apply(Event {
            node_id: "node-1".into(),
            method: "approval.requested".into(),
            sequence: 2,
            request_id: "q1".into(),
            params: Some(json!({"runId": "r1", "requestId": "q1"})),
            ..Event::default()
        });
        registry.apply(Event {
            node_id: "node-1".into(),
            method: "run.updated".into(),
            sequence: 3,
            run_id: "r1".into(),
            state: "waiting".into(),
            params: Some(json!({"runId": "r1", "state": "waiting"})),
            ..Event::default()
        });
        let node = registry.get("node-1").unwrap();
        assert_eq!(node.harnesses, Some(json!([{"id": "codex"}])));
        assert_eq!(node.pending_approvals.len(), 1);
        assert_eq!(node.last_sequence, 3);
        assert_eq!(node.organization_id, "org-1");

        registry.apply(Event {
            node_id: "node-1".into(),
            method: "run.updated".into(),
            sequence: 4,
            run_id: "r1".into(),
            state: "running".into(),
            params: Some(json!({"runId": "r1", "state": "running"})),
            ..Event::default()
        });
        let node = registry.get("node-1").unwrap();
        assert!(
            node.pending_approvals.is_empty(),
            "the approval goes once the run goes on"
        );
        assert_eq!(node.runs.len(), 1);

        // Hello again keeps what the node reported.
        registry.hello(Node {
            id: "node-1".into(),
            organization_id: "org-1".into(),
            ..Node::default()
        });
        let node = registry.get("node-1").unwrap();
        assert_eq!(node.last_sequence, 4);
        assert!(node.harnesses.is_some());
    }

    #[test]
    fn node_status_changed_updates_status_and_preserves_empty_capacity() {
        let registry = Registry::new();
        registry.hello(Node {
            id: "node-1".into(),
            organization_id: "org-1".into(),
            ..Node::default()
        });
        registry.heartbeat_with(
            "node-1",
            "ready",
            Some(json!({"activeRuns": 2, "waitingForHuman": 1})),
            "2026-12-22T12:00:00Z",
        );
        // Empty capacity `{}` must not wipe last heartbeat capacity.
        registry.apply(Event {
            node_id: "node-1".into(),
            organization_id: "org-1".into(),
            method: "node.status_changed".into(),
            sequence: 1,
            occurred_at: "2026-12-22T12:01:00Z".into(),
            params: Some(json!({
                "node": {
                    "nodeId": "node-1",
                    "status": "draining",
                    "capacity": {}
                }
            })),
            ..Event::default()
        });
        let node = registry.get("node-1").unwrap();
        assert_eq!(node.status, "draining");
        assert_eq!(node.active_runs(), 2);

        // Non-empty capacity updates the stored capacity.
        registry.apply(Event {
            node_id: "node-1".into(),
            organization_id: "org-1".into(),
            method: "node.status_changed".into(),
            sequence: 2,
            occurred_at: "2026-12-22T12:02:00Z".into(),
            params: Some(json!({
                "node": {
                    "nodeId": "node-1",
                    "status": "ready",
                    "capacity": {"activeRuns": 0, "waitingForHuman": 0}
                }
            })),
            ..Event::default()
        });
        let node = registry.get("node-1").unwrap();
        assert_eq!(node.status, "ready");
        assert_eq!(node.active_runs(), 0);
    }

    #[test]
    fn enforces_max_active_runs_and_node_kind_in_placement() {
        let mut full = candidate(
            "node-full",
            "ready",
            2,
            json!([{"id": "codex", "installed": true, "signedIn": true}]),
        );
        full.capacity = Some(json!({"activeRuns": 2, "waitingForHuman": 0, "maxActiveRuns": 2}));
        full.node_kind = "autonomous_container".into();

        let mut auto = candidate(
            "node-auto",
            "ready",
            1,
            json!([{"id": "codex", "installed": true, "signedIn": true}]),
        );
        auto.capacity = Some(json!({"activeRuns": 1, "waitingForHuman": 0, "maxActiveRuns": 2}));
        auto.node_kind = "autonomous_container".into();

        let mut ws = candidate(
            "node-ws",
            "ready",
            0,
            json!([{"id": "codex", "installed": true, "signedIn": true}]),
        );
        ws.node_kind = "workstation".into();

        let unknown = candidate(
            "node-unknown",
            "ready",
            0,
            json!([{"id": "codex", "installed": true, "signedIn": true}]),
        );

        let needs = ["codex".to_string()];
        assert_eq!(
            full.unmet_for(&needs, Some("autonomous_container"))
                .as_deref(),
            Some("is at capacity (2/2 active runs)")
        );
        assert_eq!(
            ws.unmet_for(&needs, Some("autonomous_container"))
                .as_deref(),
            Some("has node kind workstation, needs autonomous_container")
        );
        assert_eq!(
            unknown
                .unmet_for(&needs, Some("autonomous_container"))
                .as_deref(),
            Some("does not report node kind autonomous_container")
        );

        let (chosen, reason) = place_for(
            vec![full.clone(), auto.clone(), ws.clone(), unknown.clone()],
            &needs,
            Some("autonomous_container"),
        )
        .unwrap();
        assert_eq!(chosen, "node-auto");
        assert!(reason.contains("kind autonomous_container"), "{reason}");

        let err = place_for(vec![full, ws], &needs, Some("autonomous_container")).unwrap_err();
        assert!(err.contains("is at capacity (2/2 active runs)"), "{err}");
        assert!(err.contains("has node kind workstation"), "{err}");

        // Hello metadata persists across reconnect when omitted.
        let registry = Registry::new();
        registry.hello(Node {
            id: "node-m".into(),
            organization_id: "org-1".into(),
            node_kind: "autonomous_container".into(),
            auto_approve_permissions: Some(false),
            ..Node::default()
        });
        registry.hello(Node {
            id: "node-m".into(),
            organization_id: "org-1".into(),
            ..Node::default()
        });
        let stored = registry.get("node-m").unwrap();
        assert_eq!(stored.node_kind, "autonomous_container");
        assert_eq!(stored.auto_approve_permissions, Some(false));
    }

    #[test]
    fn keeps_at_most_max_runs_dropping_the_oldest_finished() {
        let registry = Registry::new();
        for i in 0..=MAX_RUNS as i64 {
            let state = if i == 0 { "running" } else { "done" };
            registry.apply(Event {
                node_id: "n".into(),
                method: "run.updated".into(),
                sequence: i + 1,
                run_id: format!("r{i}"),
                state: state.into(),
                params: Some(json!({"state": state, "startedAt": format!("2026-10-21T00:{:02}:{:02}Z", i / 60, i % 60)})),
                ..Event::default()
            });
        }
        let node = registry.get("n").unwrap();
        assert_eq!(node.runs.len(), MAX_RUNS);
        assert!(
            node.runs.contains_key("r0"),
            "a running run is never dropped"
        );
        assert!(
            !node.runs.contains_key("r1"),
            "the oldest finished run goes first"
        );
    }

    #[test]
    fn remove_evicts_node_from_registry() {
        let registry = Registry::new();
        registry.hello(Node {
            id: "eph-1".into(),
            organization_id: "acme".into(),
            ..Node::default()
        });
        assert!(registry.get("eph-1").is_some());
        let removed = registry.remove("eph-1");
        assert_eq!(removed.map(|n| n.id), Some("eph-1".into()));
        assert!(registry.get("eph-1").is_none());
        assert!(registry.remove("eph-1").is_none());
    }

    /// A node that reported `active` runs of at most `max`.
    fn limited(active: i64, max: i64) -> Registry {
        let registry = Registry::new();
        registry.hello(Node {
            id: "n1".into(),
            organization_id: "acme".into(),
            ..Node::default()
        });
        beat(&registry, active, max);
        registry
    }

    fn beat(registry: &Registry, active: i64, max: i64) {
        let capacity = json!({"activeRuns": active, "maxActiveRuns": max});
        registry.heartbeat_with("n1", "ready", Some(capacity), "");
    }

    fn reserve(registry: &Registry) -> Result<Slot, String> {
        registry
            .reserve(|nodes| place(nodes, &[]))
            .map(|(_, _, slot)| slot)
    }

    fn active(registry: &Registry) -> i64 {
        registry.get("n1").unwrap().active_runs()
    }

    /// As if the node had answered long enough ago for a heartbeat to count
    /// the run.
    fn age_slots(registry: &Registry) {
        for slot in &mut registry.lock().get_mut("n1").unwrap().slots {
            slot.answered = slot.answered.map(|at| at - HEARTBEAT_MAY_MISS);
        }
    }

    #[test]
    fn runs_sent_since_the_last_heartbeat_count_toward_the_limit() {
        let registry = limited(1, 3);
        let mut first = reserve(&registry).unwrap();
        let second = reserve(&registry).unwrap();
        let full = reserve(&registry).unwrap_err();
        assert!(full.contains("at capacity (3/3 active runs)"), "{full}");

        // Never sent: its place is free again.
        drop(second);
        assert_eq!(active(&registry), 2);

        // Taken: a heartbeat right after may not count it yet, a later one
        // does.
        first.sending();
        first.taken("r1");
        beat(&registry, 1, 3);
        assert_eq!(active(&registry), 2);
        age_slots(&registry);
        beat(&registry, 2, 3);
        assert_eq!(active(&registry), 2, "not counted twice");
    }

    #[test]
    fn a_place_is_kept_while_the_node_may_have_the_run() {
        let registry = limited(0, 2);
        // Refused, or held for someone there: the node has no run.
        let mut slot = reserve(&registry).unwrap();
        slot.sending();
        slot.release();
        assert_eq!(active(&registry), 0);

        // No answer, or the request that sent it went away.
        let mut slot = reserve(&registry).unwrap();
        slot.sending();
        beat(&registry, 0, 2);
        drop(slot);
        assert_eq!(active(&registry), 1);
        age_slots(&registry);
        beat(&registry, 0, 2);
        assert_eq!(active(&registry), 0);
    }

    #[test]
    fn a_run_that_ends_gives_its_place_back_before_the_next_heartbeat() {
        let registry = limited(0, 1);
        let end = |run: &str, sequence: i64| {
            registry.apply(Event {
                node_id: "n1".into(),
                organization_id: "acme".into(),
                method: "run.completed".into(),
                run_id: run.into(),
                sequence,
                state: "done".into(),
                params: Some(json!({"runId": run, "state": "done"})),
                ..Event::default()
            })
        };
        let mut slot = reserve(&registry).unwrap();
        slot.sending();
        slot.taken("r1");
        assert!(reserve(&registry).is_err());
        assert!(end("r1", 1));
        // The event may even come before the answer.
        let mut slot = reserve(&registry).unwrap();
        slot.sending();
        assert!(end("r2", 2));
        slot.taken("r2");
        assert_eq!(active(&registry), 0);
    }

    #[test]
    fn reconnecting_or_changing_status_keeps_the_limit_and_the_count() {
        let registry = limited(2, 2);
        registry.hello(Node {
            id: "n1".into(),
            organization_id: "acme".into(),
            ..Node::default()
        });
        assert!(reserve(&registry).is_err(), "after node.hello");
        registry.apply(Event {
            node_id: "n1".into(),
            organization_id: "acme".into(),
            method: "node.status_changed".into(),
            sequence: 1,
            params: Some(json!({"node": {"status": "ready", "capacity": {"maxActiveRuns": 2}}})),
            ..Event::default()
        });
        assert!(reserve(&registry).is_err(), "after node.status_changed");
    }
}
