//! Delegate steps (command#71, agentux ADR 0029): the engine against a
//! scripted external agent. What is sent, retries with the same message,
//! direct answers, remote tasks followed to their end, interactions AgentUX
//! does not support, deadlines, cancelled runs, unresolved cancellations,
//! limits, and an audit trail without text.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use agentux_command::definitions::{self, Actor, Store as _};
use agentux_command::delegation::{CallError, Config, Peer, Peers};
use agentux_command::missions::{
    self, Control, Engine, Input, NodeError, Nodes, Placement, Requirements, Run,
};
use agentux_command::office::{self, OfficeRepository, Replay};
use async_trait::async_trait;
use chrono::{Duration, Utc};
use serde_json::{Map, Value, json};

/// No nodes: delegate steps never need one.
struct NoNodes;

#[async_trait]
impl Nodes for NoNodes {
    fn belongs_to(&self, _: &str, _: &str) -> bool {
        false
    }
    fn place(&self, _: &str, _: &Requirements) -> Result<Placement, String> {
        Err("no nodes".into())
    }
    fn suits(
        &self,
        _: &str,
        _: &str,
        _: &Requirements,
    ) -> Result<agentux_command::nodes::Slot, String> {
        Err("no nodes".into())
    }
    async fn command(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Map<String, Value>,
    ) -> Result<Value, NodeError> {
        Err(NodeError::Unreachable("no nodes".into()))
    }
}

/// An external agent that answers as told, in order.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<Result<Value, CallError>>>,
    calls: Mutex<Vec<(String, Option<Value>)>>,
}

impl Scripted {
    fn answer(&self, answer: Result<Value, CallError>) {
        self.answers.lock().unwrap().push_back(answer);
    }
    fn calls(&self) -> Vec<(String, Option<Value>)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl Peers for Scripted {
    async fn call(&self, peer: &Peer, path: &str, body: Option<Value>) -> Result<Value, CallError> {
        assert_eq!(peer.url, "https://agents.example.org/a2a");
        self.calls.lock().unwrap().push((path.to_string(), body));
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Err(CallError::Retry("nothing scripted".into())))
    }
}

fn task(state: &str) -> Value {
    json!({"id": "remote-1", "contextId": "rctx", "status": {"state": state}})
}

fn definition() -> Value {
    json!({
        "schema_version": "1.0",
        "organization": { "id": "acme", "name": "Acme Robotics" },
        "areas": [{ "id": "support", "name": "Support", "owner_role_id": "lead" }],
        "roles": [{ "id": "lead", "name": "Lead", "principal_kind": "human", "permissions": ["organization.read"] }],
        "missions": [{ "id": "triage", "area_id": "support", "name": "Triage a ticket", "owner_role_id": "lead" }],
        "workflows": [{ "id": "triage-v1", "mission_id": "triage", "steps": [
            { "id": "ask", "kind": "delegate", "peer_id": "vendor", "skill_id": "classify",
              "instructions": "Classify the reported problem.", "send_input": true,
              "timeout_minutes": 60, "next": [] }
        ]}],
        "gates": [], "agents": [], "nodes": [],
        "a2a": {"peers": [{
            "id": "vendor", "url": "https://agents.example.org/a2a/",
            "skills": ["classify"], "secret": "vendor-token"
        }]}
    })
}

struct World {
    engine: Engine,
    office: Arc<office::Store>,
    runs: Arc<dyn missions::Store>,
    peer: Arc<Scripted>,
}

async fn world(max_in_flight: usize, outbound: bool) -> World {
    let defs = Arc::new(definitions::Memory::default());
    let ana = Actor::of("oidc:ana");
    defs.draft("acme", definition(), &ana, Utc::now())
        .await
        .unwrap();
    defs.publish("acme", 1, &ana, Utc::now()).await.unwrap();
    let office = Arc::new(office::Store::new());
    let runs: Arc<dyn missions::Store> = Arc::new(missions::Memory::default());
    let peer = Arc::new(Scripted::default());
    let mut engine = Engine::new(runs.clone(), defs, office.clone());
    if outbound {
        engine = engine.with_peers(peer.clone(), Config { max_in_flight });
    }
    World {
        engine,
        office,
        runs,
        peer,
    }
}

fn input() -> Input {
    Input {
        mission_id: "triage".into(),
        repository: "https://git.example.org/acme/private-app.git".into(),
        prompt: "Customer 4411 cannot sign in".into(),
        ..Input::default()
    }
}

impl World {
    async fn start(&self) -> Run {
        self.engine
            .start("acme", input(), &Actor::of("oidc:ana"), &NoNodes)
            .await
            .unwrap()
    }

    async fn run(&self, id: &str) -> Run {
        self.runs.get("acme", id).await.unwrap()
    }

    /// Changes the stored run, as time passing would.
    async fn edit(&self, id: &str, change: impl FnOnce(&mut Run)) {
        let mut run = self.run(id).await;
        change(&mut run);
        run.revision += 1;
        self.runs.save(&run).await.unwrap();
    }

    /// Makes the run due now and lets the engine move it.
    async fn next(&self, id: &str) -> Run {
        self.edit(id, |r| r.run_at = Some(Utc::now() - Duration::seconds(1)))
            .await;
        self.engine.tick(&NoNodes).await;
        self.run(id).await
    }

    async fn audit(&self) -> Vec<Value> {
        self.office
            .events(
                "acme",
                &Replay {
                    limit: 1000,
                    ..Replay::default()
                },
            )
            .await
            .unwrap()
            .into_iter()
            .filter(|l| l.event.event_type.starts_with("a2a.delegation."))
            .map(|l| json!({"type": l.event.event_type, "data": l.event.data}))
            .collect()
    }
}

fn step(run: &Run) -> &missions::Step {
    run.steps.get("ask").unwrap()
}

fn kinds(audit: &[Value]) -> Vec<String> {
    audit
        .iter()
        .map(|e| e["type"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn a_delegation_sends_only_its_instructions_and_follows_the_remote_task_to_its_end() {
    let w = world(10, true).await;
    w.peer
        .answer(Ok(json!({"task": task("TASK_STATE_SUBMITTED")})));
    let run = w.start().await;
    let state = step(&run);
    assert_eq!(state.status, "waiting");
    let d = state.delegation.as_ref().unwrap();
    assert_eq!(d.remote_task_id, "remote-1");
    assert_eq!(d.message_id, format!("{}:ask:1", run.run_id));
    assert!(run.run_at.is_some(), "polled later, not held open");

    let (path, body) = w.peer.calls()[0].clone();
    assert_eq!(path, "/message:send");
    let body = body.unwrap();
    assert_eq!(body["message"]["role"], "ROLE_USER");
    assert_eq!(body["message"]["metadata"]["skillId"], "classify");
    assert_eq!(body["configuration"]["returnImmediately"], true);
    let texts: Vec<&str> = body["message"]["parts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["text"].as_str().unwrap())
        .collect();
    assert_eq!(
        texts,
        [
            "Classify the reported problem.",
            "Customer 4411 cannot sign in"
        ]
    );
    assert!(
        !body.to_string().contains("private-app"),
        "the repository stays inside"
    );

    w.peer.answer(Ok(task("TASK_STATE_WORKING")));
    let run = w.next(&run.run_id).await;
    assert_eq!(step(&run).status, "waiting");
    assert_eq!(w.peer.calls()[1].0, "/tasks/remote-1");

    let mut done = task("TASK_STATE_COMPLETED");
    done["artifacts"] = json!([{"parts": [
        {"text": "Category: authentication"},
        {"url": "https://agents.example.org/report.pdf", "mediaType": "application/pdf", "filename": "report.pdf"}
    ]}]);
    w.peer.answer(Ok(done));
    let run = w.next(&run.run_id).await;
    assert_eq!(run.status, missions::COMPLETED, "{run:?}");
    let evidence = step(&run)
        .delegation
        .as_ref()
        .unwrap()
        .evidence
        .clone()
        .unwrap();
    assert_eq!(evidence.text, "Category: authentication");
    assert_eq!(evidence.other_parts[0]["filename"], "report.pdf");
    assert_eq!(w.peer.calls().len(), 3, "the PDF was not fetched");

    let audit = w.audit().await;
    assert_eq!(
        kinds(&audit),
        ["a2a.delegation.sent", "a2a.delegation.completed"]
    );
    assert_eq!(audit[1]["data"]["remoteTaskId"], "remote-1");
    let logged = format!("{audit:?}");
    assert!(!logged.contains("4411") && !logged.contains("authentication"));
}

#[tokio::test]
async fn a_failed_send_goes_again_with_the_same_message_and_a_direct_answer_ends_the_step() {
    let w = world(10, true).await;
    w.peer
        .answer(Err(CallError::Retry("peer vendor: timed out".into())));
    let run = w.start().await;
    assert_eq!(step(&run).status, "sending");
    assert_eq!(run.status, missions::RUNNING);
    assert!(step(&run).error.contains("timed out"));

    w.peer.answer(Ok(
        json!({"message": {"messageId": "m", "role": "ROLE_AGENT",
        "parts": [{"text": "Looks like an expired password."}]}}),
    ));
    let run = w.next(&run.run_id).await;
    assert_eq!(run.status, missions::COMPLETED);
    let calls = w.peer.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].1.as_ref().unwrap()["message"]["messageId"],
        calls[1].1.as_ref().unwrap()["message"]["messageId"],
        "a resend is the same message"
    );
    let d = step(&run).delegation.clone().unwrap();
    assert_eq!(d.sends, 2);
    assert!(d.remote_task_id.is_empty(), "a direct answer has no task");
    assert_eq!(d.evidence.unwrap().text, "Looks like an expired password.");
    assert_eq!(
        kinds(&w.audit().await),
        [
            "a2a.delegation.sent",
            "a2a.delegation.sent",
            "a2a.delegation.completed"
        ]
    );
}

#[tokio::test]
async fn a_refusal_fails_the_step_and_a_resume_sends_a_new_message() {
    let w = world(10, true).await;
    w.peer.answer(Err(CallError::Fail(
        "peer vendor answered 403 PERMISSION_DENIED".into(),
    )));
    let run = w.start().await;
    assert_eq!(run.status, missions::FAILED);
    assert!(step(&run).error.contains("403"));
    assert_eq!(w.peer.calls().len(), 1, "no retry after a refusal");

    w.peer.answer(Ok(json!({"task": {"id": "remote-2",
        "status": {"state": "TASK_STATE_REJECTED", "message": {"parts": [{"text": "out of scope"}]}}}})));
    let run = w
        .engine
        .control(
            "acme",
            &run.run_id,
            Control::Resume,
            &Actor::of("oidc:ana"),
            &NoNodes,
        )
        .await
        .unwrap();
    let calls = w.peer.calls();
    assert_eq!(
        calls[1].1.as_ref().unwrap()["message"]["messageId"],
        format!("{}:ask:2", run.run_id)
    );
    assert_eq!(run.status, missions::FAILED);
    assert!(
        step(&run).error.contains("rejected the task: out of scope"),
        "{}",
        step(&run).error
    );
}

#[tokio::test]
async fn an_interaction_agentux_does_not_support_is_cancelled_and_reconciled() {
    let w = world(10, true).await;
    w.peer
        .answer(Ok(json!({"task": task("TASK_STATE_INPUT_REQUIRED")})));
    // The cancel is acknowledged, but the task has not ended yet.
    w.peer.answer(Ok(task("TASK_STATE_INPUT_REQUIRED")));
    let run = w.start().await;
    assert_eq!(step(&run).status, "cancel_pending");
    assert_eq!(w.peer.calls()[1].0, "/tasks/remote-1:cancel");

    w.peer.answer(Ok(task("TASK_STATE_CANCELED")));
    let run = w.next(&run.run_id).await;
    assert_eq!(run.status, missions::FAILED);
    assert!(
        step(&run)
            .error
            .contains("interaction AgentUX does not support")
    );
    assert!(!step(&run).delegation.as_ref().unwrap().unresolved);
    assert_eq!(
        kinds(&w.audit().await),
        [
            "a2a.delegation.sent",
            "a2a.delegation.cancel_requested",
            "a2a.delegation.failed"
        ]
    );
}

#[tokio::test]
async fn a_deadline_cancels_the_remote_task_and_an_unconfirmed_end_is_reported() {
    let w = world(10, true).await;
    w.peer
        .answer(Ok(json!({"task": task("TASK_STATE_WORKING")})));
    let run = w.start().await;
    w.edit(&run.run_id, |r| {
        let d = r.steps.get_mut("ask").unwrap().delegation.as_mut().unwrap();
        d.deadline = Some(Utc::now() - Duration::minutes(1));
    })
    .await;
    w.peer
        .answer(Err(CallError::Retry("peer vendor: timed out".into())));
    let run = w.next(&run.run_id).await;
    assert_eq!(step(&run).status, "cancel_pending");
    assert_eq!(w.peer.calls()[1].0, "/tasks/remote-1:cancel");

    // Still no answer: checked again, not given up yet.
    let run = w.next(&run.run_id).await;
    assert_eq!(step(&run).status, "cancel_pending");
    // An hour of silence later, it is reported, not assumed ended.
    w.edit(&run.run_id, |r| {
        let d = r.steps.get_mut("ask").unwrap().delegation.as_mut().unwrap();
        d.cancel_requested_at = Some(Utc::now() - Duration::hours(2));
    })
    .await;
    let run = w.next(&run.run_id).await;
    assert_eq!(run.status, missions::FAILED);
    let d = step(&run).delegation.clone().unwrap();
    assert!(d.unresolved);
    assert_eq!(
        d.remote_state, "TASK_STATE_WORKING",
        "not marked ended locally"
    );
    assert!(step(&run).error.contains("deadline passed"));
    assert!(step(&run).error.contains("not confirmed"));
    assert_eq!(
        kinds(&w.audit().await).last().unwrap(),
        "a2a.delegation.unresolved"
    );
}

#[tokio::test]
async fn cancelling_a_run_cancels_its_delegation_and_keeps_checking_after_the_run_ends() {
    let w = world(10, true).await;
    w.peer
        .answer(Ok(json!({"task": task("TASK_STATE_WORKING")})));
    let run = w.start().await;
    w.peer.answer(Ok(task("TASK_STATE_WORKING")));
    let run = w
        .engine
        .control(
            "acme",
            &run.run_id,
            Control::Cancel,
            &Actor::of("oidc:ana"),
            &NoNodes,
        )
        .await
        .unwrap();
    assert_eq!(run.status, missions::CANCELLED);
    assert_eq!(step(&run).status, "cancel_pending");
    assert!(run.run_at.is_some());
    assert_eq!(w.peer.calls()[1].0, "/tasks/remote-1:cancel");

    w.peer.answer(Ok(task("TASK_STATE_CANCELED")));
    let run = w.next(&run.run_id).await;
    assert_eq!(run.status, missions::CANCELLED, "the run stays cancelled");
    assert_eq!(step(&run).status, "failed");
    assert!(run.run_at.is_none(), "nothing left to check");
    assert_eq!(w.peer.calls()[2].0, "/tasks/remote-1");
}

#[tokio::test]
async fn delegations_in_flight_are_bounded_per_organization() {
    let w = world(1, true).await;
    w.peer
        .answer(Ok(json!({"task": task("TASK_STATE_WORKING")})));
    let first = w.start().await;
    assert_eq!(step(&first).status, "waiting");
    let second = w.start().await;
    assert_eq!(second.status, missions::WAITING);
    assert!(second.error.contains("in flight"), "{}", second.error);
    assert!(!second.steps.contains_key("ask"));
    assert_eq!(w.peer.calls().len(), 1, "the second did not call the peer");
}

#[tokio::test]
async fn a_server_without_outbound_a2a_fails_the_step_instead_of_skipping_it() {
    let w = world(10, false).await;
    let run = w.start().await;
    assert_eq!(run.status, missions::FAILED);
    assert!(step(&run).error.contains("off on this server"));
    assert!(w.peer.calls().is_empty());
}
