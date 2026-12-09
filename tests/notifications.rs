//! Notification channels and approval action links (command#59), against
//! PostgreSQL; skipped without AGENTUX_COMMAND_TEST_DATABASE_URL.

mod common;

use std::sync::{Arc, Mutex};

use agentux_command::auth::{
    APPROVAL_DECIDE, ORGANIZATION_READ, PostgresSessions, Principal, Sessions,
};
use agentux_command::definitions::{self, Actor, Store as _};
use agentux_command::notify::channels::Sender;
use agentux_command::notify::worker::{Presence, Worker};
use agentux_command::notify::{Channel, Notice, links};
use agentux_command::office::{self, Event, OfficeRepository, PostgresStore};
use agentux_command::server::Handler;
use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{DateTime, Duration, Utc};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const PUBLIC: &str = "https://command.example.com";

/// Records what each channel was sent; a channel can be made to fail.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<(String, String, Vec<Notice>)>>,
    failing: Mutex<Vec<String>>,
}

#[async_trait]
impl Sender for Recorder {
    async fn send(
        &self,
        channel: &Channel,
        delivery_id: &str,
        notices: &[Notice],
    ) -> Result<(), String> {
        if self.failing.lock().unwrap().contains(&channel.id) {
            return Err(format!("channel {}: webhook answered 503", channel.id));
        }
        self.sent.lock().unwrap().push((
            channel.id.clone(),
            delivery_id.to_string(),
            notices.to_vec(),
        ));
        Ok(())
    }
}

impl Recorder {
    fn take(&self) -> Vec<(String, String, Vec<Notice>)> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }
}

fn definition() -> Value {
    json!({
        "schema_version": "1.0",
        "organization": { "id": "acme", "name": "Acme Robotics" },
        "roles": [{ "id": "cto", "name": "CTO", "principal_kind": "human", "permissions": ["organization.read", "approval.decide"] }],
        "notifications": {
            "channels": [
                {"id": "ops-slack", "kind": "slack", "secret": "ops-slack"},
                {"id": "ops-teams", "kind": "teams", "secret": "ops-teams"},
                {"id": "leads", "kind": "email", "secret": "smtp", "to": ["lead@example.com"]},
                {"id": "pager", "kind": "webhook", "secret": "pager"}
            ],
            "routes": [
                {"id": "approvals", "events": ["approval.requested"], "channels": ["ops-slack", "leads"]},
                {"id": "failures", "events": ["mission.run.failed", "node.offline"], "channels": ["ops-teams"], "digest": "hourly"},
                {"id": "alerts", "events": ["node.alert"], "channels": ["pager"]}
            ]
        }
    })
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

async fn page(
    app: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    cross_site: bool,
) -> (StatusCode, String) {
    let mut request = Request::builder().method(method).uri(path);
    if !cookie.is_empty() {
        request = request.header("cookie", format!("agentux_session={cookie}"));
    }
    if method == "POST" {
        let origin = if cross_site {
            "https://evil.example"
        } else {
            PUBLIC
        };
        request = request.header("origin", origin);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

fn path_of(url: &str) -> String {
    url.strip_prefix(PUBLIC).unwrap().to_string()
}

async fn published(pool: &deadpool_postgres::Pool) -> Arc<definitions::Postgres> {
    let defs = Arc::new(definitions::Postgres::new(pool.clone()));
    let ana = Actor::of("oidc:ana");
    defs.draft("acme", definition(), &ana, Utc::now())
        .await
        .unwrap();
    defs.publish("acme", 1, &ana, Utc::now()).await.unwrap();
    defs
}

fn worker(
    pool: &deadpool_postgres::Pool,
    defs: Arc<definitions::Postgres>,
    recorder: Arc<Recorder>,
    presence: Arc<Mutex<Vec<Presence>>>,
) -> Worker {
    Worker::new(
        pool.clone(),
        defs,
        recorder,
        PUBLIC,
        Arc::new(move |_| presence.lock().unwrap().clone()),
    )
}

#[tokio::test]
async fn channels_carry_approvals_and_decide_them_exactly_once() {
    let Some((config, schema)) = common::schema("notify_test").await else {
        return;
    };
    let pool = office::pool(config);
    office::migrate(&mut pool.get().await.unwrap())
        .await
        .unwrap();
    let url = {
        let url = common::database_url().unwrap();
        let separator = if url.contains('?') { '&' } else { '?' };
        format!("{url}{separator}options=-c%20search_path%3D{schema}")
    };
    let app = Handler::postgres(&url)
        .await
        .unwrap()
        .with_public_url(PUBLIC)
        .router();
    let store = PostgresStore::new(pool.clone());
    let defs = published(&pool).await;

    let sessions = PostgresSessions::new(pool.clone());
    let lead = sessions
        .start(
            &Principal::new("oidc:lead").grant("acme", [APPROVAL_DECIDE, ORGANIZATION_READ]),
            Utc::now(),
        )
        .await
        .unwrap();
    let viewer = sessions
        .start(
            &Principal::new("oidc:viewer").grant("acme", [ORGANIZATION_READ]),
            Utc::now(),
        )
        .await
        .unwrap();
    let outsider = sessions
        .start(
            &Principal::new("oidc:outsider").grant("beta", [APPROVAL_DECIDE]),
            Utc::now(),
        )
        .await
        .unwrap();

    // A mission's gate asks for an approval; its detail stays out of messages.
    let now = Utc::now();
    store
        .apply_event(Event {
            event_id: "gate-1-requested".into(),
            event_type: "approval.requested".into(),
            organization_id: "acme".into(),
            node_id: "command.gate.r1".into(),
            run_id: "r1".into(),
            sequence: 1,
            occurred_at: (now - chrono::Duration::seconds(5)).to_rfc3339(),
            data: Some(json!({
                "id": "gate-1", "runId": "r1", "missionId": "ship", "action": "approval",
                "title": "Ship a release: review", "detail": "token=hunter2"
            })),
            ..Event::default()
        })
        .await
        .unwrap();
    let recorder = Arc::new(Recorder::default());
    let worker = worker(&pool, defs, recorder.clone(), Arc::default());
    worker.tick(now).await.unwrap();
    let sent = recorder.take();
    let mut sent = sent;
    sent.sort_by(|a, b| b.0.cmp(&a.0));
    let channels: Vec<&str> = sent.iter().map(|(c, _, _)| c.as_str()).collect();
    assert_eq!(channels, ["ops-slack", "leads"], "the approvals route");
    for (_, _, notices) in &sent {
        let text = serde_json::to_string(notices).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        assert_eq!(notices[0].title, "Approval needed: Ship a release: review");
        assert_eq!(notices[0].actions.len(), 2);
    }
    // Another pass sends nothing again.
    worker.tick(now).await.unwrap();
    assert!(recorder.take().is_empty());

    let slack = &sent[0].2[0].actions;
    let (approve, reject) = (path_of(&slack[0].url), path_of(&slack[1].url));
    let email_approve = path_of(&sent[1].2[0].actions[0].url);
    assert!(approve.starts_with("/v1/approval-links/axl_"), "{approve}");

    // Forged, unauthenticated, not allowed, another organization, cross-site.
    let forged = format!("/v1/approval-links/{}", links::mint().token);
    assert_eq!(
        page(&app, "GET", &forged, &lead, false).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        page(&app, "POST", "/v1/approval-links/axl_x", &lead, false)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, body) = page(&app, "GET", &approve, "", false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert!(!body.contains("Ship a release"), "nothing before sign-in");
    let (status, body) = page(&app, "POST", &approve, &viewer, false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(
        page(&app, "GET", &approve, &outsider, false).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        page(&app, "POST", &approve, &lead, true).await.0,
        StatusCode::FORBIDDEN
    );

    // Opening the link only asks; posting decides, as the signed-in lead.
    let (status, body) = page(&app, "GET", &approve, &lead, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains("Approve?") && body.contains("Ship a release: review"),
        "{body}"
    );
    let projection = store.get_projection("acme").await.unwrap().unwrap();
    assert_ne!(
        projection.approvals[0]["status"], "approved",
        "a GET decides nothing"
    );
    let (status, body) = page(&app, "POST", &approve, &lead, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Approved"), "{body}");
    let projection = store.get_projection("acme").await.unwrap().unwrap();
    assert_eq!(projection.approvals[0]["status"], "approved");
    assert_eq!(
        projection.approvals[0]["decidedThrough"],
        json!({"kind": "slack", "id": "ops-slack"}),
        "Office shows the channel"
    );
    let resolved: Vec<office::Logged> = store
        .events(
            "acme",
            &office::Replay {
                limit: 100,
                ..office::Replay::default()
            },
        )
        .await
        .unwrap()
        .into_iter()
        .filter(|l| l.event.event_type == "approval.resolved")
        .collect();
    assert_eq!(resolved.len(), 1, "exactly once");
    assert_eq!(resolved[0].event.actor.as_ref().unwrap()["id"], "oidc:lead");

    // Reused, its sibling, the same approval's link in another channel.
    for spent in [&approve, &reject, &email_approve] {
        let (status, body) = page(&app, "POST", spent, &lead, false).await;
        assert_eq!(status, StatusCode::GONE, "{spent}: {body}");
    }

    // An expired link.
    let old = links::mint();
    links::store(
        &pool.get().await.unwrap(),
        &old,
        "acme",
        "gate-2",
        "approved",
        "ops-slack",
        "slack",
        "d-old",
        Utc::now() - Duration::hours(links::LIFETIME_HOURS + 1),
    )
    .await
    .unwrap();
    let (status, body) = page(
        &app,
        "POST",
        &format!("/v1/approval-links/{}", old.token),
        &lead,
        false,
    )
    .await;
    assert_eq!(status, StatusCode::GONE);
    assert!(body.contains("expired"), "{body}");
}

#[tokio::test]
async fn digests_retries_and_offline_nodes() {
    let Some((config, _schema)) = common::schema("notify_digest").await else {
        return;
    };
    let pool = office::pool(config);
    office::migrate(&mut pool.get().await.unwrap())
        .await
        .unwrap();
    let store = PostgresStore::new(pool.clone());
    let defs = published(&pool).await;
    let recorder = Arc::new(Recorder::default());
    let presence: Arc<Mutex<Vec<Presence>>> = Arc::default();
    let worker = worker(&pool, defs, recorder.clone(), presence.clone());
    let node = |state: &str| Presence {
        organization_id: "acme".into(),
        node_id: "node-1".into(),
        presence: state.into(),
        last_seen_at: "2026-12-08T11:58:00Z".into(),
    };

    for (i, run) in ["r1", "r2"].into_iter().enumerate() {
        store
            .apply_event(Event {
                event_id: format!("{run}-failed"),
                event_type: "mission.run.failed".into(),
                organization_id: "acme".into(),
                node_id: "command.missions".into(),
                run_id: run.into(),
                sequence: i as i64 + 1,
                data: Some(json!({"missionId": "ship"})),
                ..Event::default()
            })
            .await
            .unwrap();
    }
    *presence.lock().unwrap() = vec![node("online")];
    let now = at("2026-12-08T12:10:00Z");
    worker.tick(now).await.unwrap();
    *presence.lock().unwrap() = vec![node("offline")];
    worker.tick(now).await.unwrap();
    assert!(
        recorder.take().is_empty(),
        "the failures route waits for its hourly digest"
    );
    worker.tick(at("2026-12-08T13:00:01Z")).await.unwrap();
    let sent = recorder.take();
    assert_eq!(sent.len(), 1, "one digest: {sent:?}");
    let (channel, _, notices) = &sent[0];
    assert_eq!(channel, "ops-teams");
    let kinds: Vec<&str> = notices.iter().map(|n| n.event_type.as_str()).collect();
    assert_eq!(
        kinds,
        ["mission.run.failed", "mission.run.failed", "node.offline"]
    );

    // A failing channel is retried after a backoff, then delivered.
    *recorder.failing.lock().unwrap() = vec!["pager".into()];
    store
        .apply_event(Event {
            event_id: "alert-1".into(),
            event_type: "node.alert".into(),
            organization_id: "acme".into(),
            node_id: "node-1".into(),
            sequence: 1,
            data: Some(json!({"alert": {"kind": "state", "alert": {
                "alertId": "disk", "producer": "disk-monitor", "code": "disk_low", "conditionKey": "disk:/",
                "summary": "disk almost full", "firstObservedAt": "2026-12-08T13:00:00Z",
                "lastObservedAt": "2026-12-08T13:00:00Z", "status": "active"
            }}})),
            ..Event::default()
        })
        .await
        .unwrap();
    let now = at("2026-12-08T13:01:00Z");
    worker.tick(now).await.unwrap();
    assert!(recorder.take().is_empty());
    let client = pool.get().await.unwrap();
    let row = client
        .query_one(
            "SELECT attempts, last_error FROM notification_deliveries WHERE channel_id='pager'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i32>(0), 1);
    assert!(row.get::<_, String>(1).contains("503"));
    recorder.failing.lock().unwrap().clear();
    worker.tick(now + Duration::seconds(3)).await.unwrap();
    assert!(recorder.take().is_empty(), "not before the backoff");
    worker.tick(now + Duration::seconds(11)).await.unwrap();
    let sent = recorder.take();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].2[0].title, "Node alert: disk almost full");
}
