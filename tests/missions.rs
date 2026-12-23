//! Missions run as workflows: the engine against a scripted node, and a
//! whole mission through the API with a node on the command channel.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentux_command::definitions::{self, Actor, Store as _};
use agentux_command::missions::{
    self, Control, Engine, Input, NodeError, Nodes, Placement, Requirements,
};
use agentux_command::nodes::Slot;
use agentux_command::office::{self, OfficeRepository};
use agentux_command::server::Handler;
use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Map, Value, json};
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};

use common::{call, hello};

/// An organization whose mission is: an agent implements, a human approves,
/// then it ships.
fn definition(org: &str) -> Value {
    json!({
        "schema_version": "1.0",
        "organization": { "id": org, "name": "Acme Robotics" },
        "areas": [{ "id": "engineering", "name": "Engineering", "owner_role_id": "cto" }],
        "roles": [
            { "id": "cto", "name": "CTO", "principal_kind": "human", "permissions": ["organization.read", "approval.decide"] },
            { "id": "dev", "name": "Developer", "principal_kind": "agent", "permissions": ["run.read"] }
        ],
        "missions": [{ "id": "ship", "area_id": "engineering", "name": "Ship a release", "owner_role_id": "cto" }],
        "workflows": [{ "id": "ship-v1", "mission_id": "ship", "steps": [
            { "id": "implement", "kind": "agent", "role_id": "dev", "next": ["review"] },
            { "id": "review", "kind": "gate", "gate_id": "release", "next": ["publish"] },
            { "id": "publish", "kind": "action", "next": [] }
        ]}],
        "gates": [{ "id": "release", "kind": "approval", "required_permissions": ["approval.decide"], "policy": "human-required" }],
        "agents": [{ "id": "dev-1", "role_id": "dev" }],
        "nodes": []
    })
}

/// A node that answers as told.
#[derive(Default)]
struct Scripted {
    online: Mutex<bool>,
    foreign: Mutex<bool>,
    pick_calls: Mutex<usize>,
    /// Why node-1 does not meet a run's requirements, when it does not.
    unmet: Mutex<Option<String>>,
    /// The requirements placement was asked for.
    requirements: Mutex<Vec<Requirements>>,
    /// The node's policy holds run.start for someone there.
    hold: Mutex<bool>,
    refuse: Mutex<Option<String>>,
    snapshot: Mutex<Value>,
    sent: Mutex<Vec<(String, Map<String, Value>)>>,
    block_first_start: Mutex<bool>,
    start_blocked: tokio::sync::Notify,
    release_start: tokio::sync::Notify,
}

impl Scripted {
    fn online() -> Self {
        let node = Self::default();
        *node.online.lock().unwrap() = true;
        node
    }

    fn sent(&self, method: &str) -> Vec<Map<String, Value>> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == method)
            .map(|(_, p)| p.clone())
            .collect()
    }
}

#[async_trait]
impl Nodes for Scripted {
    fn belongs_to(&self, organization_id: &str, node_id: &str) -> bool {
        !*self.foreign.lock().unwrap() && organization_id == "acme" && node_id == "node-1"
    }

    fn place(&self, _: &str, requirements: &Requirements) -> Result<Placement, String> {
        *self.pick_calls.lock().unwrap() += 1;
        self.requirements.lock().unwrap().push(requirements.clone());
        if !*self.online.lock().unwrap() {
            return Err("no node of the organization is connected".into());
        }
        if let Some(why) = self.unmet.lock().unwrap().clone() {
            return Err(format!(
                "no connected node of the organization can take the run: node-1 {why}"
            ));
        }
        Ok(Placement {
            node_id: "node-1".into(),
            reason: "least busy eligible node".into(),
            slot: Slot::default(),
        })
    }

    fn suits(&self, _: &str, _: &str, requirements: &Requirements) -> Result<Slot, String> {
        self.requirements.lock().unwrap().push(requirements.clone());
        match self.unmet.lock().unwrap().clone() {
            Some(why) => Err(why),
            None => Ok(Slot::default()),
        }
    }

    async fn command(
        &self,
        _: &str,
        _: &str,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<Value, NodeError> {
        if !*self.online.lock().unwrap() {
            return Err(NodeError::Unreachable("the node is not connected".into()));
        }
        self.sent
            .lock()
            .unwrap()
            .push((method.to_string(), params.clone()));
        let wait_for_start = if method == "run.start" {
            let mut block = self.block_first_start.lock().unwrap();
            std::mem::take(&mut *block)
        } else {
            false
        };
        if wait_for_start {
            self.start_blocked.notify_one();
            self.release_start.notified().await;
        }
        if let Some(why) = self.refuse.lock().unwrap().clone() {
            return Err(NodeError::Refused(why));
        }
        if method == "run.start" && *self.hold.lock().unwrap() {
            return Err(NodeError::Held("awaiting_local_confirmation".into()));
        }
        Ok(match method {
            "run.start" => json!({"id": format!("node-{}", params["commandId"].as_str().unwrap())}),
            "run.snapshot" => self.snapshot.lock().unwrap().clone(),
            _ => Value::Null,
        })
    }
}

struct World {
    engine: Engine,
    office: Arc<office::Store>,
    runs: Arc<dyn missions::Store>,
}

async fn world() -> World {
    world_of(definition("acme")).await
}

async fn world_of(document: Value) -> World {
    let defs = Arc::new(definitions::Memory::default());
    let ana = Actor::of("oidc:ana");
    defs.draft("acme", document, &ana, Utc::now())
        .await
        .unwrap();
    defs.publish("acme", 1, &ana, Utc::now()).await.unwrap();
    let office = Arc::new(office::Store::new());
    let runs: Arc<dyn missions::Store> = Arc::new(missions::Memory::default());
    World {
        engine: Engine::new(runs.clone(), defs, office.clone()),
        office,
        runs,
    }
}

fn input() -> Input {
    Input {
        mission_id: "ship".into(),
        repository: "https://github.com/acme/app".into(),
        prompt: "Ship it".into(),
        ..Input::default()
    }
}

fn ana() -> Actor {
    Actor::of("oidc:ana")
}

#[tokio::test]
async fn a_mission_runs_its_agent_step_its_human_gate_and_its_action() {
    let w = world().await;
    let node = Scripted::online();
    let run = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    assert_eq!(run.definition_version, 1, "pinned to the published version");
    assert_eq!(
        (run.status.as_str(), run.step.as_str()),
        ("running", "implement")
    );
    let step = &run.steps["implement"];
    assert_eq!(step.status, "waiting");
    let starts = node.sent("run.start");
    assert_eq!(starts.len(), 1);
    assert_eq!(
        starts[0]["commandId"],
        format!("{}:implement:1", run.run_id)
    );
    assert_eq!(starts[0]["repository"], "https://github.com/acme/app");

    // The node's run ends: the gate asks a human.
    let run = w
        .engine
        .node_event("acme", &step.node_run_id, "", "run.completed", "", &node)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (run.status.as_str(), run.step.as_str()),
        ("waiting", "review")
    );
    let approval = run.steps["review"].approval_id.clone();
    assert_eq!(
        w.engine.gate_policy("acme", &approval).await.as_deref(),
        Some("human-required")
    );
    let projection = w.office.get_projection("acme").await.unwrap().unwrap();
    let pending = projection
        .approvals
        .iter()
        .find(|a| a["id"] == approval.as_str())
        .unwrap();
    assert_eq!(pending["status"], "pending");
    assert_eq!(pending["gateId"], "release");

    // Approved: the action, and done.
    let run = w
        .engine
        .decided(
            "acme",
            &approval,
            "approved",
            Some(json!({"kind": "user", "id": "oidc:ana"})),
            &node,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.status, "completed");
    assert_eq!(
        run.steps["review"].decided_by.as_ref().unwrap()["id"],
        "oidc:ana"
    );
    assert_eq!(run.steps["publish"].status, "done");

    // The Office shows the run, and every transition is in the log.
    let projection = w.office.get_projection("acme").await.unwrap().unwrap();
    let shown = projection
        .runs
        .iter()
        .find(|r| r["id"] == run.run_id.as_str())
        .unwrap();
    assert_eq!(shown["status"], "completed");
    assert_eq!(shown["definitionVersion"], "definition-1");
    let log = w
        .office
        .events(
            "acme",
            &office::Replay {
                limit: 1000,
                ..office::Replay::default()
            },
        )
        .await
        .unwrap();
    let types: Vec<&str> = log
        .iter()
        .filter(|l| l.event.run_id == run.run_id)
        .map(|l| l.event.event_type.as_str())
        .collect();
    assert_eq!(types.first(), Some(&"mission.run.started"));
    assert_eq!(types.last(), Some(&"mission.run.completed"));
    assert!(types.contains(&"mission.run.gate_decided"));
    let started = log
        .iter()
        .find(|l| l.event.event_type == "mission.run.started")
        .unwrap();
    assert_eq!(started.event.actor.as_ref().unwrap()["id"], "oidc:ana");
}

#[tokio::test]
async fn a_pending_run_start_is_reserved_from_concurrent_scheduler_ticks() {
    let w = world().await;
    let engine = Arc::new(w.engine);
    let node = Arc::new(Scripted::online());
    *node.block_first_start.lock().unwrap() = true;
    let start_engine = engine.clone();
    let start_node = node.clone();
    let starting = tokio::spawn(async move {
        start_engine
            .start("acme", input(), &ana(), &*start_node)
            .await
    });
    node.start_blocked.notified().await;

    let advanced = engine.tick(&*node).await;
    node.release_start.notify_one();
    let run = starting.await.unwrap().unwrap();

    assert_eq!(advanced, 0, "the in-flight start owns a future retry time");
    assert_eq!(
        node.sent("run.start").len(),
        1,
        "do not race duplicate dispatches"
    );
    assert_eq!(run.steps["implement"].status, "waiting");
}

/// Runs in memory, where another writer saves each run once just before the
/// engine's first save of it: a scheduler tick that advanced the new run first.
struct TickedFirst {
    inner: missions::Memory,
    raced: Mutex<bool>,
}

#[async_trait]
impl missions::Store for TickedFirst {
    async fn insert(&self, run: &missions::Run) -> Result<bool, missions::Error> {
        self.inner.insert(run).await
    }
    async fn get(&self, org: &str, run_id: &str) -> Result<missions::Run, missions::Error> {
        self.inner.get(org, run_id).await
    }
    async fn list(&self, org: &str) -> Result<Vec<missions::Run>, missions::Error> {
        self.inner.list(org).await
    }
    async fn save(&self, run: &missions::Run) -> Result<(), missions::Error> {
        if !std::mem::replace(&mut *self.raced.lock().unwrap(), true) {
            let mut theirs = self.inner.get(&run.organization_id, &run.run_id).await?;
            theirs.revision += 1;
            theirs.run_at = Some(Utc::now() + chrono::Duration::seconds(60));
            self.inner.save(&theirs).await?;
        }
        self.inner.save(run).await
    }
    async fn active(&self, org: Option<&str>) -> Result<Vec<missions::Run>, missions::Error> {
        self.inner.active(org).await
    }
}

#[tokio::test]
async fn a_start_that_loses_its_first_save_to_a_tick_answers_with_the_created_run() {
    let defs = Arc::new(definitions::Memory::default());
    defs.draft("acme", definition("acme"), &ana(), Utc::now())
        .await
        .unwrap();
    defs.publish("acme", 1, &ana(), Utc::now()).await.unwrap();
    let runs = Arc::new(TickedFirst {
        inner: missions::Memory::default(),
        raced: Mutex::new(false),
    });
    let engine = Engine::new(runs.clone(), defs, Arc::new(office::Store::new()));
    let node = Scripted::online();

    let run = engine
        .start("acme", input(), &ana(), &node)
        .await
        .expect("the run was created, so starting it succeeded");

    let stored = missions::Store::list(&*runs, "acme").await.unwrap();
    assert_eq!(stored.len(), 1, "one run, nothing for a caller to retry");
    assert_eq!(stored[0].run_id, run.run_id);
    assert_eq!(run.revision, stored[0].revision, "answered as stored");
    assert!(
        node.sent("run.start").is_empty(),
        "the loser dispatches nothing"
    );
}

/// The Office, refusing the first `refuse` approval requests as a database
/// that went away would.
struct FlakyOffice {
    inner: Arc<office::Store>,
    refuse: Mutex<usize>,
    requests: Mutex<usize>,
}

#[async_trait]
impl OfficeRepository for FlakyOffice {
    async fn ping(&self) -> Result<(), office::Error> {
        self.inner.ping().await
    }
    async fn get_projection(&self, org: &str) -> Result<Option<office::Projection>, office::Error> {
        self.inner.get_projection(org).await
    }
    async fn apply_event(&self, event: office::Event) -> Result<(), office::Error> {
        if event.event_type == "approval.requested" {
            *self.requests.lock().unwrap() += 1;
            let mut refuse = self.refuse.lock().unwrap();
            if *refuse > 0 {
                *refuse -= 1;
                return Err(office::Error::Storage(
                    "begin event transaction: db error".into(),
                ));
            }
        }
        self.inner.apply_event(event).await
    }
    async fn events(
        &self,
        org: &str,
        replay: &office::Replay,
    ) -> Result<Vec<office::Logged>, office::Error> {
        self.inner.events(org, replay).await
    }
    async fn aggregate_facts(
        &self,
        org: &str,
        query: &office::aggregates::Query,
    ) -> Result<office::aggregates::Facts, office::Error> {
        self.inner.aggregate_facts(org, query).await
    }
    async fn resolve_approval(
        &self,
        approval_id: &str,
        request: office::ResolutionRequest,
    ) -> Result<office::ResolutionResponse, office::Error> {
        self.inner.resolve_approval(approval_id, request).await
    }
}

#[tokio::test]
async fn a_gate_whose_approval_the_office_missed_is_requested_again() {
    let defs = Arc::new(definitions::Memory::default());
    defs.draft("acme", definition("acme"), &ana(), Utc::now())
        .await
        .unwrap();
    defs.publish("acme", 1, &ana(), Utc::now()).await.unwrap();
    let store = Arc::new(office::Store::new());
    let office = Arc::new(FlakyOffice {
        inner: store.clone(),
        refuse: Mutex::new(2),
        requests: Mutex::new(0),
    });
    let runs: Arc<dyn missions::Store> = Arc::new(missions::Memory::default());
    let engine = Engine::new(runs.clone(), defs, office.clone());
    let node = Scripted::online();
    let pending = |approval: String| {
        let store = store.clone();
        async move {
            store
                .get_projection("acme")
                .await
                .unwrap()
                .unwrap()
                .approvals
                .iter()
                .any(|a| a["id"] == approval.as_str() && a["status"] == "pending")
        }
    };

    let run = engine.start("acme", input(), &ana(), &node).await.unwrap();
    let node_run = run.steps["implement"].node_run_id.clone();
    // The node finishes while the Office cannot take the gate's approval.
    let run = engine
        .node_event("acme", &node_run, "", "run.completed", "", &node)
        .await
        .unwrap()
        .unwrap();
    let gate = run.steps["review"].clone();
    assert_eq!(
        (run.status.as_str(), gate.status.as_str()),
        ("waiting", "waiting")
    );
    assert!(!gate.recorded);
    assert!(
        !pending(gate.approval_id.clone()).await,
        "nobody can see it yet"
    );

    // Each tick asks again until the Office has it, then stops asking.
    engine.tick(&node).await;
    assert!(
        !pending(gate.approval_id.clone()).await,
        "refused once more"
    );
    engine.tick(&node).await;
    assert!(pending(gate.approval_id.clone()).await);
    let run = runs.get("acme", &run.run_id).await.unwrap();
    assert!(run.steps["review"].recorded);
    assert_eq!(
        run.steps["review"].approval_id, gate.approval_id,
        "the same approval"
    );
    engine.tick(&node).await;
    assert_eq!(
        *office.requests.lock().unwrap(),
        3,
        "no request once recorded"
    );

    // And the decision on it finishes the run.
    let run = engine
        .decided(
            "acme",
            &gate.approval_id,
            "approved",
            Some(json!({"kind": "user", "id": "oidc:ana"})),
            &node,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.status, "completed");
}

#[tokio::test]
async fn a_run_waits_for_a_node_and_retries_a_refused_step() {
    let w = world().await;
    let node = Scripted::default();
    let run = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    assert_eq!(run.status, "waiting", "no node: waiting, not failed");
    assert!(run.error.contains("no node"), "{}", run.error);
    assert!(run.run_at.is_some(), "it looks again later");

    // The node is there, but refuses (its policy).
    *node.online.lock().unwrap() = true;
    *node.refuse.lock().unwrap() = Some("denied_by_policy".into());
    let run = w
        .engine
        .advance(w.runs.get("acme", &run.run_id).await.unwrap(), &node)
        .await
        .unwrap();
    assert_eq!(run.status, "failed");
    assert!(run.error.contains("denied_by_policy"), "{}", run.error);

    // Resuming a failed run retries its step, as a new attempt.
    *node.refuse.lock().unwrap() = None;
    let run = w
        .engine
        .control("acme", &run.run_id, Control::Resume, &ana(), &node)
        .await
        .unwrap();
    assert_eq!(run.status, "running");
    assert_eq!(run.steps["implement"].attempt, 2);
    assert_eq!(run.steps["implement"].status, "waiting");
    let last = node.sent("run.start").pop().unwrap();
    assert_eq!(last["commandId"], format!("{}:implement:2", run.run_id));
}

#[tokio::test]
async fn a_missed_node_event_is_caught_by_asking_the_node() {
    let w = world().await;
    let node = Scripted::online();
    let run = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    // A restart lost the node's event; the step is due for a check.
    let mut due = w.runs.get("acme", &run.run_id).await.unwrap();
    due.run_at = Some(Utc::now() - chrono::Duration::seconds(1));
    due.revision += 1;
    w.runs.save(&due).await.unwrap();
    // agentux-core answers run.snapshot with its runs.get detail.
    *node.snapshot.lock().unwrap() =
        json!({"run": {"id": "local-1", "status": "running"}, "attempts": [], "requests": []});
    assert_eq!(w.engine.tick(&node).await, 1);
    assert_eq!(
        w.runs.get("acme", &run.run_id).await.unwrap().step,
        "implement",
        "still running at the node"
    );
    let mut due = w.runs.get("acme", &run.run_id).await.unwrap();
    due.run_at = Some(Utc::now() - chrono::Duration::seconds(1));
    due.revision += 1;
    w.runs.save(&due).await.unwrap();
    *node.snapshot.lock().unwrap() =
        json!({"run": {"id": "local-1", "status": "done"}, "attempts": [], "requests": []});
    w.engine.tick(&node).await;
    let run = w.runs.get("acme", &run.run_id).await.unwrap();
    assert_eq!(
        (run.status.as_str(), run.step.as_str()),
        ("waiting", "review")
    );
    assert_eq!(node.sent("run.snapshot").len(), 2);
}

#[tokio::test]
async fn a_missed_node_failure_is_caught_with_the_node_runs_error() {
    let w = world().await;
    let node = Scripted::online();
    let run = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    let mut due = w.runs.get("acme", &run.run_id).await.unwrap();
    due.run_at = Some(Utc::now() - chrono::Duration::seconds(1));
    due.revision += 1;
    w.runs.save(&due).await.unwrap();
    *node.snapshot.lock().unwrap() = json!({
        "run": {"id": "local-1", "status": "failed", "error": "the agent gave up"},
        "attempts": [],
        "requests": []
    });
    w.engine.tick(&node).await;
    let run = w.runs.get("acme", &run.run_id).await.unwrap();
    assert_eq!(run.steps["implement"].status, "failed");
    assert_eq!(run.steps["implement"].error, "the agent gave up");
}

#[tokio::test]
async fn runs_pause_resume_and_cancel_and_a_rejected_gate_fails_the_run() {
    let w = world().await;
    let node = Scripted::online();
    let run = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    let paused = w
        .engine
        .control("acme", &run.run_id, Control::Pause, &ana(), &node)
        .await
        .unwrap();
    assert_eq!(paused.status, "paused");
    assert!(
        w.engine
            .node_event(
                "acme",
                &run.steps["implement"].node_run_id,
                "",
                "run.completed",
                "",
                &node
            )
            .await
            .unwrap()
            .is_none(),
        "a paused run does not move"
    );
    assert!(matches!(
        w.engine
            .control("acme", &run.run_id, Control::Pause, &ana(), &node)
            .await,
        Err(missions::Error::Invalid(_))
    ));
    let resumed = w
        .engine
        .control("acme", &run.run_id, Control::Resume, &ana(), &node)
        .await
        .unwrap();
    assert_eq!(resumed.status, "running");
    let cancelled = w
        .engine
        .control("acme", &run.run_id, Control::Cancel, &ana(), &node)
        .await
        .unwrap();
    assert_eq!(cancelled.status, "cancelled");
    assert_eq!(
        node.sent("run.cancel").len(),
        1,
        "the node's run is cancelled too"
    );
    assert!(matches!(
        w.engine
            .control("acme", &run.run_id, Control::Resume, &ana(), &node)
            .await,
        Err(missions::Error::Invalid(_))
    ));

    let run = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    let run = w
        .engine
        .node_event(
            "acme",
            &run.steps["implement"].node_run_id,
            "",
            "run.completed",
            "",
            &node,
        )
        .await
        .unwrap()
        .unwrap();
    let run = w
        .engine
        .decided(
            "acme",
            &run.steps["review"].approval_id,
            "rejected",
            None,
            &node,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.status, "failed");
    assert!(run.error.contains("rejected"), "{}", run.error);
    // Resumed, the gate asks again under a new approval.
    let run = w
        .engine
        .control("acme", &run.run_id, Control::Resume, &ana(), &node)
        .await
        .unwrap();
    assert_eq!(run.status, "waiting");
    assert!(run.steps["review"].approval_id.ends_with("-2"));
}

#[tokio::test]
async fn without_a_published_definition_nothing_starts() {
    let w = world().await;
    let node = Scripted::online();
    for (org, mission) in [("other", "ship"), ("acme", "unknown")] {
        let input = Input {
            mission_id: mission.into(),
            ..input()
        };
        assert!(matches!(
            w.engine.start(org, input, &ana(), &node).await,
            Err(missions::Error::Invalid(_))
        ));
    }
}

#[tokio::test]
async fn an_explicit_node_outside_the_run_organization_is_rejected_before_persistence() {
    let w = world().await;
    let node = Scripted::online();
    let selected = Input {
        node_id: "node-from-another-org".into(),
        ..input()
    };

    let result = w.engine.start("acme", selected, &ana(), &node).await;

    assert!(matches!(result, Err(missions::Error::Invalid(_))));
    assert!(w.runs.active(Some("acme")).await.unwrap().is_empty());
    assert!(node.sent.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_explicit_disconnected_node_stays_pinned_without_auto_fallback() {
    let w = world().await;
    let node = Scripted::default();
    let selected = Input {
        node_id: "node-1".into(),
        ..input()
    };

    let run = w
        .engine
        .start("acme", selected, &ana(), &node)
        .await
        .unwrap();

    assert_eq!(run.status, "waiting");
    assert_eq!(run.steps["implement"].node_id, "node-1");
    assert_eq!(*node.pick_calls.lock().unwrap(), 0);
}

#[tokio::test]
async fn a_pinned_node_reassigned_to_another_org_is_never_reconciled() {
    let w = world().await;
    let node = Scripted::online();
    let run = w
        .engine
        .start(
            "acme",
            Input {
                node_id: "node-1".into(),
                ..input()
            },
            &ana(),
            &node,
        )
        .await
        .unwrap();
    *node.foreign.lock().unwrap() = true;
    let mut due = run;
    due.run_at = Some(Utc::now() - chrono::Duration::seconds(1));
    due.revision += 1;
    w.runs.save(&due).await.unwrap();

    assert_eq!(w.engine.tick(&node).await, 1);
    let failed = w.runs.get("acme", &due.run_id).await.unwrap();
    assert_eq!(failed.status, "failed");
    assert!(
        failed
            .error
            .contains("not available in the run organization")
    );
    assert!(node.sent("run.snapshot").is_empty());
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn dial(address: &str, node: &str) -> Socket {
    let mut request = format!("ws://{address}/v1/protocol/connect?nodeId={node}")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("authorization", "Bearer any".parse().unwrap());
    tokio_tungstenite::connect_async(request).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mission_completes_through_the_api_with_a_node_and_a_human() {
    let handler = Handler::new();
    let robot = handler
        .service_tokens()
        .issue(
            agentux_command::auth::TokenRequest {
                name: "robot".into(),
                organization_id: "acme".into(),
                capabilities: vec!["approval.decide".into(), "organization.read".into()],
                ..Default::default()
            },
            Utc::now(),
        )
        .await
        .unwrap()
        .secret;
    let app = handler.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(axum::serve(listener, app.clone()).into_future());

    // The organization's definition, published.
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/definitions",
        "demo-leader",
        Some(definition("acme")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/definitions/1/publish",
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // A node: it says hello, connects, and starts what it is told to.
    let mut greeting = hello("acme", "node-1");
    greeting["params"]["occurredAt"] = json!(Utc::now().to_rfc3339());
    call(&app, "POST", "/v1/protocol/messages", "", Some(greeting)).await;
    let (mut sink, mut stream) = dial(&address, "node-1").await.split();
    let started = Arc::new(Mutex::new(Vec::<Value>::new()));
    let seen = started.clone();
    tokio::spawn(async move {
        while let Some(Ok(tungstenite::Message::Text(text))) = stream.next().await {
            let request: Value = serde_json::from_str(&text).unwrap();
            seen.lock().unwrap().push(request.clone());
            let answer = json!({"jsonrpc": "2.0", "id": request["id"], "result": {"id": "node-run-1", "status": "running"}});
            if sink
                .send(tungstenite::Message::Text(answer.to_string().into()))
                .await
                .is_err()
            {
                return;
            }
        }
    });
    for _ in 0..200 {
        let (_, nodes) = call(&app, "GET", "/v1/nodes", "demo-observer", None).await;
        if nodes[0]["connected"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let start = json!({"missionId": "ship", "repository": "https://github.com/acme/app", "prompt": "Ship it"});
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs",
        "demo-observer",
        Some(start.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "starting needs node.command");
    let (status, run) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs",
        "demo-leader",
        Some(start),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{run}");
    let run_id = run["runId"].as_str().unwrap().to_string();
    assert_eq!(run["steps"]["implement"]["status"], "waiting");
    assert_eq!(started.lock().unwrap()[0]["method"], "run.start");

    // The node reports its run done.
    let done = json!({"jsonrpc": "2.0", "method": "run.completed", "params": common::params("acme", "node-1", json!({
        "eventId": "node-1-1", "sequence": 1, "runId": "node-run-1", "state": "done",
    }))});
    let (status, _) = call(&app, "POST", "/v1/protocol/messages", "", Some(done)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (_, run) = call(
        &app,
        "GET",
        &format!("/v1/organizations/acme/runs/{run_id}"),
        "demo-observer",
        None,
    )
    .await;
    assert_eq!(
        (run["status"].as_str(), run["step"].as_str()),
        (Some("waiting"), Some("review")),
        "{run}"
    );
    let approval = run["steps"]["review"]["approvalId"]
        .as_str()
        .unwrap()
        .to_string();

    // A human-required gate: a service token cannot pass it, a person can.
    let decide = json!({"organizationId": "acme", "decision": "approved", "idempotencyKey": "k1"});
    let path = format!("/v1/approvals/{approval}/resolve");
    let (status, _) = call(&app, "POST", &path, &robot, Some(decide.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = call(&app, "POST", &path, "demo-leader", Some(decide)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, run) = call(
        &app,
        "GET",
        &format!("/v1/organizations/acme/runs/{run_id}"),
        "demo-observer",
        None,
    )
    .await;
    assert_eq!(run["status"], "completed", "{run}");

    let (_, listed) = call(
        &app,
        "GET",
        "/v1/organizations/acme/runs",
        "demo-observer",
        None,
    )
    .await;
    assert_eq!(listed["runs"][0]["runId"], run_id.as_str());
    let (_, projection) = call(
        &app,
        "GET",
        "/v1/office/projection?organizationId=acme",
        "demo-observer",
        None,
    )
    .await;
    let shown = projection["runs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == run_id.as_str())
        .cloned()
        .unwrap();
    assert_eq!(shown["status"], "completed");
}

#[tokio::test]
async fn mission_start_does_not_disclose_or_dispatch_a_foreign_node_id() {
    let app = Handler::new().router();
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/definitions",
        "demo-leader",
        Some(definition("acme")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/definitions/1/publish",
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let foreign_hello = json!({
        "jsonrpc": "2.0", "id": "foreign-node", "method": "node.hello",
        "params": common::params("other-org", "node-foreign", json!({
            "capabilities": ["run.start"],
            "agentuxVersion": "0.5.0",
            "supportedProtocolVersions": ["v1"]
        }))
    });
    let (status, _) = call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "",
        Some(foreign_hello),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);

    let start = |node_id: &str| {
        json!({
            "missionId": "ship",
            "repository": "https://github.com/acme/app",
            "prompt": "Ship it",
            "nodeId": node_id,
        })
    };
    let (foreign_status, foreign_body) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs",
        "demo-leader",
        Some(start("node-foreign")),
    )
    .await;
    let (unknown_status, unknown_body) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs",
        "demo-leader",
        Some(start("node-unknown")),
    )
    .await;

    assert_eq!(foreign_status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(unknown_status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        foreign_body, unknown_body,
        "do not reveal whether a node exists in another organization"
    );
}

#[tokio::test]
async fn a_step_the_node_holds_waits_for_someone_there() {
    let w = world().await;
    let node = Scripted::online();
    *node.hold.lock().unwrap() = true;
    let run = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    assert_eq!(run.status, "waiting");
    assert_eq!(run.steps["implement"].status, "held");
    assert!(run.error.contains("to confirm"), "{}", run.error);
    let command = run.steps["implement"].command_id.clone();
    assert_eq!(
        w.engine.tick(&node).await,
        0,
        "nothing to do until the node answers"
    );

    // Someone at the node accepted: the gateway's answer names its run.
    let run = w
        .engine
        .command_completed(
            "acme",
            &command,
            true,
            &json!({"localRunId": "local-7", "run": {"id": "local-7"}}),
            "",
            &node,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.status, "running");
    assert_eq!(run.steps["implement"].node_run_id, "local-7");
    let run = w
        .engine
        .node_event("acme", "local-7", "", "run.completed", "", &node)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.step, "review");

    // Rejected at the node: the step fails, and resuming asks again.
    let held = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    let command = held.steps["implement"].command_id.clone();
    let run = w
        .engine
        .command_completed(
            "acme",
            &command,
            false,
            &Value::Null,
            "rejected at the node",
            &node,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(run.status, "failed");
    assert!(run.error.contains("rejected at the node"), "{}", run.error);
    assert!(
        w.engine
            .command_completed("acme", "someone-else", true, &Value::Null, "", &node)
            .await
            .unwrap()
            .is_none()
    );
}

/// The mission requires the codex agent CLI on its node.
fn requiring_codex() -> Value {
    let mut document = definition("acme");
    document["missions"][0]["node_requirements"] = json!({"harnesses": ["codex"]});
    document
}

#[tokio::test]
async fn a_run_waits_with_a_reason_until_a_node_meets_the_mission_requirements() {
    let w = world_of(requiring_codex()).await;
    let node = Scripted::online();
    *node.unmet.lock().unwrap() = Some("does not report harness codex".into());
    let run = w
        .engine
        .start("acme", input(), &ana(), &node)
        .await
        .unwrap();
    assert_eq!(run.status, "waiting");
    assert_eq!(run.waiting_reason, missions::WAIT_CAPACITY);
    assert_eq!(
        run.waiting_requirements,
        Some(Requirements {
            harnesses: vec!["codex".into()],
            node_kind: None,
        })
    );
    assert_eq!(
        run.error,
        "no connected node of the organization can take the run: node-1 does not report harness codex"
    );
    assert!(
        node.sent("run.start").is_empty(),
        "never sent to an unsuitable node"
    );
    assert_eq!(
        node.requirements.lock().unwrap()[0],
        Requirements {
            harnesses: vec!["codex".into()],
            node_kind: None,
        }
    );

    // Once the node reports codex, the retry dispatches and records why.
    *node.unmet.lock().unwrap() = None;
    let mut waiting = w.runs.get("acme", &run.run_id).await.unwrap();
    waiting.run_at = Some(Utc::now());
    let run = w.engine.advance(waiting, &node).await.unwrap();
    assert_eq!(run.status, "running");
    assert_eq!(run.waiting_reason, "");
    assert_eq!(run.waiting_requirements, None);
    assert_eq!(run.steps["implement"].node_id, "node-1");
    assert_eq!(run.steps["implement"].placement, "least busy eligible node");
    assert_eq!(node.sent("run.start").len(), 1);
}

#[tokio::test]
async fn an_explicit_node_that_misses_the_requirements_is_waited_for_not_replaced() {
    let w = world_of(requiring_codex()).await;
    let node = Scripted::online();
    *node.unmet.lock().unwrap() = Some("is signed out of harness codex".into());
    let selected = Input {
        node_id: "node-1".into(),
        ..input()
    };
    let run = w
        .engine
        .start("acme", selected, &ana(), &node)
        .await
        .unwrap();
    assert_eq!(run.status, "waiting");
    assert_eq!(run.waiting_reason, missions::WAIT_NODE_UNAVAILABLE);
    assert_eq!(run.waiting_requirements, None);
    assert_eq!(
        run.error,
        "the selected node is signed out of harness codex"
    );
    assert_eq!(
        *node.pick_calls.lock().unwrap(),
        0,
        "no other node is chosen"
    );
    assert!(node.sent("run.start").is_empty());

    *node.unmet.lock().unwrap() = None;
    let mut waiting = w.runs.get("acme", &run.run_id).await.unwrap();
    waiting.run_at = Some(Utc::now());
    let run = w.engine.advance(waiting, &node).await.unwrap();
    assert_eq!(run.status, "running");
    assert_eq!(run.steps["implement"].placement, "selected by the operator");
}

#[tokio::test]
async fn capacity_queue_api_and_metrics_separate_capacity_from_other_waits() {
    let metrics_token = "0123456789abcdef0123456789abcdef";
    let handler = Handler::new().with_metrics_token(metrics_token).unwrap();
    let scaler_token = handler
        .service_tokens()
        .issue(
            agentux_command::auth::TokenRequest {
                name: "scaler".into(),
                organization_id: "acme".into(),
                capabilities: vec!["node.enroll".into()],
                ..Default::default()
            },
            Utc::now(),
        )
        .await
        .unwrap()
        .secret;
    let app = handler.router();

    let mut doc = definition("acme");
    doc["missions"][0]["node_requirements"] = json!({
        "harnesses": ["codex"],
        "node_kind": "autonomous_container"
    });
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/definitions",
        "demo-leader",
        Some(doc),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/definitions/1/publish",
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // No connected node -> waiting with reason "capacity".
    let (status, started) = call(
        &app,
        "POST",
        "/v1/organizations/acme/runs",
        "demo-leader",
        Some(json!({
            "missionId": "ship",
            "repository": "https://github.com/acme/repo",
            "prompt": "do work"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(started["status"], "waiting");
    assert_eq!(started["waitingReason"], "capacity");

    // Scaler token with node.enroll can query its org's queue.
    let (status, body) = call(
        &app,
        "GET",
        "/v1/organizations/acme/capacity-queue",
        &scaler_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["organizationId"], "acme");
    assert_eq!(body["waitingCapacityRuns"], 1);
    assert_eq!(body["byRequirement"][0]["nodeKind"], "autonomous_container");
    assert_eq!(body["byRequirement"][0]["harnesses"], json!(["codex"]));
    assert_eq!(body["byRequirement"][0]["waitingRuns"], 1);
    assert_eq!(body["autonomousNodes"], json!([]));

    // Same scaler token is forbidden on another organization.
    let (status, _) = call(
        &app,
        "GET",
        "/v1/organizations/other/capacity-queue",
        &scaler_token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // /metrics exposes fixed-label waiting reason counts.
    let response = tower::ServiceExt::oneshot(
        app,
        axum::http::Request::builder()
            .uri("/metrics")
            .header("authorization", format!("Bearer {metrics_token}"))
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(text.contains("command_mission_runs_waiting{reason=\"capacity\"} 1"));
    assert!(text.contains("command_mission_runs_waiting{reason=\"human_gate\"} 0"));
    assert!(!text.contains("acme"));
}

#[tokio::test]
async fn ephemeral_node_revoke_evicts_and_archives_until_include_archived() {
    let handler = Handler::new();
    let app = handler.router();

    let (status, issued) = call(
        &app,
        "POST",
        "/v1/enrollment-tokens",
        "demo-leader",
        Some(json!({
            "organizationId": "acme",
            "nodeName": "auto-1",
            "count": 1,
            "ttlMinutes": 10,
            "ephemeral": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let token = issued["tokens"][0]["token"].as_str().unwrap().to_string();

    let (status, enrolled) = call(
        &app,
        "POST",
        "/v1/enroll",
        "",
        Some(json!({
            "token": token,
            "nodeName": "auto-1",
            "hostname": "container-1"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(enrolled["nodeId"], "auto-1");

    // Visible in enrollments before revocation.
    let (status, list) = call(&app, "GET", "/v1/enrollments", "demo-leader", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        list["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["nodeId"] == "auto-1" && n["ephemeral"] == true)
    );

    // Revoke the ephemeral node.
    let (status, _) = call(&app, "POST", "/v1/nodes/auto-1/revoke", "demo-leader", None).await;
    assert_eq!(status, StatusCode::OK);

    // Hidden from default listings, still visible with includeArchived=true.
    let (status, default_list) = call(&app, "GET", "/v1/enrollments", "demo-leader", None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !default_list["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["nodeId"] == "auto-1")
    );

    let (status, archived_list) = call(
        &app,
        "GET",
        "/v1/enrollments?includeArchived=true",
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        archived_list["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["nodeId"] == "auto-1")
    );
}

/// Connects node `id`, which reported `max` as its limit and no runs, and
/// takes every run it is sent.
async fn connect_limited(app: &axum::Router, address: &str, id: &str, max: i64) {
    let now = Utc::now().to_rfc3339();
    let mut greeting = hello("acme", id);
    greeting["params"]["occurredAt"] = json!(now);
    call(app, "POST", "/v1/protocol/messages", "", Some(greeting)).await;
    let beat = json!({"jsonrpc": "2.0", "method": "node.heartbeat", "params": common::params("acme", id, json!({
        "status": "ready", "occurredAt": now,
        "capacity": {"activeRuns": 0, "waitingForHuman": 0, "maxActiveRuns": max},
    }))});
    let (status, body) = call(app, "POST", "/v1/protocol/messages", "", Some(beat)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let (mut sink, mut stream) = dial(address, id).await.split();
    let node = id.to_string();
    tokio::spawn(async move {
        let mut runs = 0;
        while let Some(Ok(tungstenite::Message::Text(text))) = stream.next().await {
            let request: Value = serde_json::from_str(&text).unwrap();
            runs += 1;
            let answer = json!({"jsonrpc": "2.0", "id": request["id"], "result": {"id": format!("{node}-run-{runs}"), "status": "running"}});
            let _ = sink
                .send(tungstenite::Message::Text(answer.to_string().into()))
                .await;
        }
    });
    for _ in 0..200 {
        let (_, nodes) = call(app, "GET", "/v1/nodes", "demo-observer", None).await;
        let connected = |n: &Value| n["nodeId"] == id && n["connected"] == true;
        if nodes.as_array().unwrap().iter().any(connected) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{id} did not connect");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burst_of_runs_spreads_over_the_nodes_and_stays_within_their_limits() {
    let app = Handler::new().router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(axum::serve(listener, app.clone()).into_future());
    let definitions = "/v1/organizations/acme/definitions";
    call(
        &app,
        "POST",
        definitions,
        "demo-leader",
        Some(definition("acme")),
    )
    .await;
    let publish = format!("{definitions}/1/publish");
    call(&app, "POST", &publish, "demo-leader", None).await;
    connect_limited(&app, &address, "node-1", 2).await;
    connect_limited(&app, &address, "node-2", 2).await;

    let start = |node: &str| {
        let body = json!({"missionId": "ship", "repository": "https://github.com/acme/app", "prompt": "Ship it", "nodeId": node});
        let app = app.clone();
        async move {
            let path = "/v1/organizations/acme/runs";
            let (status, run) = call(&app, "POST", path, "demo-leader", Some(body)).await;
            assert_eq!(status, StatusCode::CREATED, "{run}");
            run
        }
    };
    // Six at once for four places, with no heartbeat in between.
    let runs = futures_util::future::join_all((0..6).map(|_| start(""))).await;
    let on = |node: &str| {
        runs.iter()
            .filter(|r| r["steps"]["implement"]["nodeId"] == node)
            .count()
    };
    assert_eq!((on("node-1"), on("node-2")), (2, 2), "{runs:?}");
    let waiting: Vec<&Value> = runs.iter().filter(|r| r["status"] == "waiting").collect();
    assert_eq!(waiting.len(), 2);
    for run in waiting {
        assert_eq!(run["waitingReason"], "capacity");
        let error = run["error"].as_str().unwrap();
        assert!(error.contains("at capacity (2/2 active runs)"), "{error}");
    }
    let picked = start("node-1").await;
    assert_eq!(
        picked["status"], "waiting",
        "a chosen node has its limit too"
    );

    // One ends: its place is free without waiting for a heartbeat.
    let done = json!({"jsonrpc": "2.0", "method": "run.completed", "params": common::params("acme", "node-2", json!({
        "eventId": "node-2-1", "sequence": 1, "runId": "node-2-run-1", "state": "done",
        "occurredAt": Utc::now().to_rfc3339(),
    }))});
    let (status, _) = call(&app, "POST", "/v1/protocol/messages", "", Some(done)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let next = start("").await;
    assert_eq!(next["steps"]["implement"]["nodeId"], "node-2", "{next}");
}
