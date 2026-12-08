//! Cost and incident aggregates over a deterministic event fixture: two
//! organizations, several nodes, a replayed event, runs without a reported
//! cost, late events and alerts that resolve or are removed. The PostgreSQL
//! half is skipped without AGENTUX_COMMAND_TEST_DATABASE_URL.

mod common;

use std::sync::Arc;

use agentux_command::auth::{ORGANIZATION_READ, TokenRequest};
use agentux_command::office::{self, Event, OfficeRepository, PostgresStore, aggregates};
use agentux_command::server::Handler;
use axum::http::StatusCode;
use chrono::Utc;
use serde_json::{Value, json};

use common::call;

const WINDOW: &str = "from=2026-12-01T00:00:00Z&to=2026-12-03T00:00:00Z";

fn fixture() -> Vec<Event> {
    serde_json::from_str(include_str!("fixtures/aggregates-events.json")).unwrap()
}

async fn load(store: &dyn OfficeRepository) {
    for event in fixture() {
        store.apply_event(event).await.unwrap();
    }
}

fn window(group_by: Option<&str>, daily: bool) -> aggregates::Query {
    aggregates::Query::new(
        Some("2026-12-01T00:00:00Z"),
        Some("2026-12-03T00:00:00Z"),
        group_by,
        daily.then_some("day"),
        Utc::now(),
    )
    .unwrap()
}

fn report(facts: aggregates::Facts, group_by: Option<&str>, daily: bool) -> Value {
    let query = window(group_by, daily);
    serde_json::to_value(aggregates::report("acme", &query, facts, Utc::now())).unwrap()
}

/// What the fixture must add up to for acme over 1–3 December.
fn check_totals(body: &Value) {
    assert_eq!(body["schemaVersion"], "office-aggregates.v1");
    assert_eq!(
        body["cost"],
        json!({
            "currency": "USD", "basis": "reported", "reportedUsd": 2.5,
            "runs": 4, "runsWithReportedCost": 3, "runsWithoutReportedCost": 1
        }),
        "r1 1.25 (its replayed update counted once), r2 0.5, r5 0.75 (late), r3 unreported; r4 started before the window, beta is not acme: {body:#}"
    );
    assert_eq!(
        body["outcomes"],
        json!({"cancelled": 1, "completed": 1, "failed": 1, "running": 1})
    );
    assert_eq!(
        body["incidents"],
        json!({
            "opened": 3, "resolved": 1, "openAtEnd": 2,
            "openedByCode": {"node_alert:disk_low": 1, "node_alert:harness_signed_out": 1, "run_failed": 1}
        }),
        "r2 failed once though reported twice; the disk alert was removed after the window: {body:#}"
    );
}

fn check_by_harness(body: &Value) {
    assert_eq!(body["groupBy"], "harness");
    let groups = body["groups"].as_array().unwrap();
    let group = |key: Value| {
        groups
            .iter()
            .find(|g| g["key"] == key)
            .unwrap_or_else(|| panic!("no group {key}: {body:#}"))
            .clone()
    };
    let claude = group(json!("claude-code"));
    assert_eq!(claude["cost"]["reportedUsd"], 1.25);
    assert_eq!(claude["cost"]["runsWithoutReportedCost"], 1);
    assert_eq!(claude["outcomes"], json!({"completed": 1, "running": 1}));
    let codex = group(json!("codex"));
    assert_eq!(codex["cost"]["reportedUsd"], 1.75);
    assert_eq!(codex["incidentsOpened"], 1, "r2's failure");
    let none = group(Value::Null);
    assert_eq!(none["cost"]["reportedUsd"], 0.75);
    assert_eq!(none["outcomes"], json!({"cancelled": 1}));
    assert_eq!(groups.len(), 3);
}

fn check_daily(body: &Value) {
    let days = body["daily"].as_array().unwrap();
    assert_eq!(days.len(), 2);
    assert_eq!(days[0]["start"], "2026-12-01T00:00:00.000Z");
    assert_eq!(days[0]["cost"]["reportedUsd"], 2.0);
    assert_eq!(days[0]["incidentsOpened"], 1);
    assert_eq!(days[1]["cost"]["reportedUsd"], 0.5);
    assert_eq!(days[1]["cost"]["runsWithoutReportedCost"], 1);
    assert_eq!(days[1]["incidentsOpened"], 2);
}

#[tokio::test]
async fn aggregates_add_up_the_fixture_for_the_callers_organization_only() {
    let store = Arc::new(office::Store::new());
    load(store.as_ref()).await;
    let handler = Handler::with_office(store);
    let reader = handler
        .service_tokens()
        .issue(
            TokenRequest {
                name: "reader".into(),
                organization_id: "acme".into(),
                capabilities: vec![ORGANIZATION_READ.into()],
                ..TokenRequest::default()
            },
            Utc::now(),
        )
        .await
        .unwrap()
        .secret;
    let app = handler.router();
    let path = |query: &str| format!("/v1/organizations/acme/aggregates?{WINDOW}{query}");

    let (status, body) = call(&app, "GET", &path(""), &reader, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    check_totals(&body);
    assert_eq!(body["window"]["from"], "2026-12-01T00:00:00.000Z");
    assert!(body["freshness"]["lastEventReceivedAt"].is_string());
    assert_eq!(body["freshness"]["nodesWithHistoryGaps"], json!([]));

    let (_, body) = call(&app, "GET", &path("&groupBy=harness"), &reader, None).await;
    check_by_harness(&body);
    let (_, body) = call(&app, "GET", &path("&groupBy=node"), &reader, None).await;
    let nodes: Vec<&str> = body["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["key"].as_str().unwrap())
        .collect();
    assert_eq!(nodes, ["node-1", "node-2", "node-3"]);
    let (_, body) = call(&app, "GET", &path("&bucket=day"), &reader, None).await;
    check_daily(&body);

    for bad in [
        "/v1/organizations/acme/aggregates?from=yesterday",
        "/v1/organizations/acme/aggregates?from=2026-12-03T00:00:00Z&to=2026-12-01T00:00:00Z",
        "/v1/organizations/acme/aggregates?from=2026-01-01T00:00:00Z&to=2026-12-01T00:00:00Z",
        "/v1/organizations/acme/aggregates?groupBy=prompt",
        "/v1/organizations/acme/aggregates?bucket=hour",
    ] {
        let (status, body) = call(&app, "GET", bad, &reader, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    // Another organization, real or not, is refused alike: no totals, and
    // nothing that tells whether it exists.
    let (beta, beta_body) = call(
        &app,
        "GET",
        "/v1/organizations/beta/aggregates",
        &reader,
        None,
    )
    .await;
    let (ghost, ghost_body) = call(
        &app,
        "GET",
        "/v1/organizations/ghost/aggregates",
        &reader,
        None,
    )
    .await;
    assert_eq!(beta, StatusCode::FORBIDDEN);
    assert_eq!(ghost, beta);
    assert_eq!(
        beta_body.to_string().replace("beta", "ORG"),
        ghost_body.to_string().replace("ghost", "ORG")
    );
    assert!(!beta_body.to_string().contains("100"));
    let (status, _) = call(&app, "GET", "/v1/organizations/acme/aggregates", "", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn postgres_folds_the_same_aggregates_live_and_on_backfill() {
    let Some((config, _schema)) = common::schema("aggregates_test").await else {
        return;
    };
    let pool = office::pool(config);
    office::migrate(&mut pool.get().await.unwrap())
        .await
        .unwrap();
    let store = PostgresStore::new(pool.clone());
    load(&store).await;
    // Replaying the whole fixture changes nothing: every event is a duplicate.
    load(&store).await;
    let query = window(None, false);
    let live = store.aggregate_facts("acme", &query).await.unwrap();
    check_totals(&report(live.clone(), None, false));
    check_by_harness(&report(live.clone(), Some("harness"), false));
    check_daily(&report(live, None, true));

    // Facts missing when migration 017 runs are rebuilt from the log.
    let client = pool.get().await.unwrap();
    client
        .batch_execute(
            "DELETE FROM office_run_facts; DELETE FROM office_incidents;
             DELETE FROM command_schema_migrations WHERE version = 17;",
        )
        .await
        .unwrap();
    drop(client);
    office::migrate(&mut pool.get().await.unwrap())
        .await
        .unwrap();
    let rebuilt = store.aggregate_facts("acme", &query).await.unwrap();
    check_totals(&report(rebuilt.clone(), None, false));
    check_by_harness(&report(rebuilt, Some("harness"), false));
    let beta = store.aggregate_facts("beta", &query).await.unwrap();
    assert_eq!(report(beta, None, false)["cost"]["reportedUsd"], 100.0);
}

/// Query cost over a representative volume: 50 000 runs across 20
/// organizations, read for one organization's 7-day window. Run with
/// `--ignored --nocapture` against a test database; docs/aggregates.md
/// records the result.
#[tokio::test]
#[ignore = "measurement"]
async fn measure_a_report_over_fifty_thousand_runs() {
    let Some((config, _schema)) = common::schema("aggregates_volume").await else {
        return;
    };
    let pool = office::pool(config);
    office::migrate(&mut pool.get().await.unwrap())
        .await
        .unwrap();
    let client = pool.get().await.unwrap();
    client
        .batch_execute(
            "INSERT INTO office_run_facts (organization_id,node_id,run_id,started_at,fact)
             SELECT 'org-' || (i % 20), 'node-' || (i % 40), 'run-' || i, t,
                    jsonb_build_object('runId','run-' || i,'nodeId','node-' || (i % 40),'outcome','completed',
                      'startedAt', to_char(t AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                      'lastEventAt', to_char(t AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                      'harnesses', jsonb_build_array('codex'), 'reportedCostUsd', (i % 7) * 0.25)
             FROM generate_series(1, 50000) AS i,
                  LATERAL (SELECT timestamptz '2026-09-01 00:00:00+00' + i * interval '4 minutes' AS t) AS at;
             ANALYZE office_run_facts;",
        )
        .await
        .unwrap();
    let plan: Vec<String> = client
        .query(
            "EXPLAIN SELECT fact FROM office_run_facts WHERE organization_id='org-3' AND started_at >= '2026-10-01' AND started_at < '2026-10-08'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    drop(client);
    let store = PostgresStore::new(pool);
    let query = aggregates::Query::new(
        Some("2026-10-01T00:00:00Z"),
        Some("2026-10-08T00:00:00Z"),
        Some("node"),
        Some("day"),
        Utc::now(),
    )
    .unwrap();
    let rounds = 20;
    let started = std::time::Instant::now();
    let mut runs = 0;
    for _ in 0..rounds {
        let facts = store.aggregate_facts("org-3", &query).await.unwrap();
        runs = facts.runs.len();
        let _ = aggregates::report("org-3", &query, facts, Utc::now());
    }
    println!("{}", plan.join("\n"));
    println!(
        "{runs} runs in the window; {:?} per report",
        started.elapsed() / rounds
    );
}
