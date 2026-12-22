//! The PostgreSQL read model and storage report; skipped without
//! AGENTUX_COMMAND_TEST_DATABASE_URL.

mod common;

use agentux_command::nodes::{self, Node};
use agentux_command::office::{
    self, CheckpointEntry, CheckpointProjection, Event, NodeCheckpoint, NodeEvent,
    OfficeRepository, PostgresStore, ResolutionRequest,
};
use agentux_command::server::{Handler, parse_node_tokens};
use axum::http::StatusCode;
use futures_util::{SinkExt, StreamExt};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};

async fn store() -> Option<(
    PostgresStore,
    deadpool_postgres::Pool,
    tokio_postgres::Config,
    String,
)> {
    let (config, schema) = common::schema("office_test").await?;
    let pool = office::pool(config.clone());
    office::migrate(&mut pool.get().await.unwrap())
        .await
        .unwrap();
    Some((PostgresStore::new(pool.clone()), pool, config, schema))
}

fn event(id: &str, org: &str, sequence: i64) -> Event {
    Event {
        event_id: id.into(),
        event_type: "run.started".into(),
        organization_id: org.into(),
        node_id: "node-01".into(),
        sequence,
        ..Event::default()
    }
}

fn checkpoint(org: &str, id: &str, after: i64, high: i64, status: &str) -> NodeCheckpoint {
    NodeCheckpoint::from_validated_pages(
        org.into(),
        "node-01".into(),
        id.into(),
        format!("snapshot-{id}"),
        after,
        high,
        vec![CheckpointEntry {
            projection: CheckpointProjection::Node,
            entry_id: "node:node-01".into(),
            state: Some(json!({
                "nodeId": "node-01",
                "currentState": {"status": status}
            })),
            removed_at_sequence: None,
            run_id: None,
        }],
    )
    .unwrap()
}

#[tokio::test]
async fn recovers_and_deduplicates_events_across_connections() {
    let Some((store, _, config, _)) = store().await else {
        return;
    };
    let e = event("evt-restart", "org-a", 11);
    store.apply_event(e.clone()).await.unwrap();
    let restarted = PostgresStore::new(office::pool(config));
    restarted
        .apply_event(e)
        .await
        .expect("a duplicate replay is idempotent");
    let loaded = restarted.get_projection("org-a").await.unwrap().unwrap();
    assert_eq!(loaded.last_event_id, "evt-restart");
    assert_eq!(loaded.last_sequence, 11);
    assert_eq!(loaded.events.len(), 1);
    restarted.verify_projection("org-a").await.unwrap();
}

#[tokio::test]
async fn typed_activity_replays_by_tenant_run_and_cursor_after_store_restart() {
    let Some((store, _, config, _)) = store().await else {
        return;
    };
    let mut activity = event("activity-1", "org-a", 7);
    activity.event_type = "execution.activity".into();
    activity.run_id = "run-1".into();
    activity.data = Some(json!({
        "activity": {
            "schemaVersion": "v1",
            "activityId": "activity-1",
            "missionId": "mission-1",
            "runId": "run-1",
            "agentId": "agent-1",
            "roleId": "worker",
            "type": "delegated",
            "delegationId": "delegation-1",
            "toAgentId": "agent-2",
            "toRoleId": "reviewer",
            "summary": "Review delegated.",
        }
    }));
    store.apply_event(activity.clone()).await.unwrap();
    store.apply_event(activity).await.unwrap();

    let restarted = PostgresStore::new(office::pool(config));
    let filter = office::Replay {
        run_id: Some("run-1".into()),
        event_type: Some("execution.activity".into()),
        limit: 10,
        ..office::Replay::default()
    };
    let page = restarted.events("org-a", &filter).await.unwrap();
    assert_eq!(page.len(), 1, "replayed event ID is idempotent");
    assert_eq!(page[0].event.sequence, 7, "forward gaps are retained");
    assert_eq!(
        page[0].event.data.as_ref().unwrap()["activity"]["delegationId"],
        "delegation-1"
    );
    assert!(restarted.events("org-b", &filter).await.unwrap().is_empty());
    let after = office::Replay {
        after: page[0].cursor,
        ..filter
    };
    assert!(restarted.events("org-a", &after).await.unwrap().is_empty());
    restarted.verify_projection("org-a").await.unwrap();
}

#[tokio::test]
async fn run_activity_replay_uses_the_partial_index_even_with_a_generic_plan() {
    let Some((store, pool, _, _)) = store().await else {
        return;
    };
    // A log where most events are not activity, over several runs.
    for i in 1..=300_i64 {
        let mut logged = event(&format!("plan-{i}"), "plan-org", i);
        logged.run_id = format!("run-{}", i % 10);
        if i % 3 == 0 {
            logged.event_type = "execution.activity".into();
            logged.data = Some(
                json!({"activity": {"schemaVersion": "v1", "activityId": format!("a{i}"), "missionId": "m", "runId": logged.run_id, "agentId": "a", "roleId": "r", "type": "plan_created", "summary": "plan"}}),
            );
        }
        store.apply_event(logged).await.unwrap();
    }
    let client = pool.get().await.unwrap();
    client
        .batch_execute("ANALYZE office_events; SET plan_cache_mode = force_generic_plan")
        .await
        .unwrap();
    client
        .batch_execute(&format!(
            "PREPARE run_activity(text, text, bigint, bigint) AS {}",
            office::RUN_ACTIVITY_SQL
        ))
        .await
        .unwrap();
    let plan: Vec<String> = client
        .query(
            "EXPLAIN (COSTS OFF) EXECUTE run_activity('plan-org', 'run-3', 0, 100)",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| row.get(0))
        .collect();
    let plan = plan.join("\n");
    assert!(
        plan.contains("_expr_ingest_id_idx"),
        "a generic plan of the run activity query must use office_events_activity_run_idx:\n{plan}"
    );

    // And the store answers through it: only run-3's activity, in order.
    let page = store
        .events(
            "plan-org",
            &office::Replay {
                run_id: Some("run-3".into()),
                event_type: Some("execution.activity".into()),
                limit: 100,
                ..office::Replay::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.len(), 10);
    assert!(page.windows(2).all(|w| w[0].cursor < w[1].cursor));
    assert!(
        page.iter()
            .all(|l| l.event.event_type == "execution.activity" && l.event.run_id == "run-3")
    );
}

#[tokio::test]
async fn node_event_ledger_survives_restart_and_rejects_sequence_gaps_and_identity_reuse() {
    let Some((store, _, config, _)) = store().await else {
        return;
    };
    let node_event = |sequence, event_id: &str| NodeEvent {
        organization_id: "ledger-org".into(),
        node_id: "ledger-node".into(),
        method: "run.updated".into(),
        event_id: event_id.into(),
        sequence,
        payload_digest: hex::encode(Sha256::digest(format!("{sequence}-{event_id}").as_bytes())),
    };
    let first = node_event(1, "ledger-1");
    assert_eq!(
        store
            .record_node_event(first.clone(), None, true)
            .await
            .unwrap()
            .contiguous_sequence,
        1
    );
    let restarted = PostgresStore::new(office::pool(config));
    let duplicate = restarted
        .record_node_event(first, None, true)
        .await
        .unwrap();
    assert!(duplicate.duplicate);
    assert_eq!(duplicate.contiguous_sequence, 1);
    assert!(
        restarted
            .record_node_event(node_event(3, "ledger-3"), None, true)
            .await
            .is_err()
    );
    assert!(
        restarted
            .record_node_event(node_event(1, "conflicting-id"), None, true)
            .await
            .is_err()
    );
    assert!(
        restarted
            .record_node_event(node_event(2, "ledger-1"), None, true)
            .await
            .is_err()
    );
    assert_eq!(
        restarted
            .node_event_cursor("ledger-org", "ledger-node")
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn legacy_cursor_migration_preserves_resume_cursor_and_records_verified_prefix() {
    let Some((store, pool, _, _)) = store().await else {
        return;
    };
    let client = pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO command_node_event_cursors (organization_id,node_id,contiguous_sequence) VALUES ('case-a','node',19),('case-b','node',19),('case-c','node',19),('case-d','node',19),('case-e','node',19),('case-f','node',19)",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO command_node_events (organization_id,node_id,sequence,event_id,method,payload_sha256) VALUES ('case-a','node',1,'a-1','run.updated',repeat('a',64)),('case-a','node',2,'a-2','run.updated',repeat('b',64)),('case-b','node',1,'b-1','run.updated',repeat('c',64)),('case-b','node',3,'b-3','run.updated',repeat('d',64)),('case-c','node',3,'c-3','run.updated',repeat('e',64)),('case-e','node',20,'e-20','run.updated',repeat('f',64)),('case-e','node',21,'e-21','run.updated',repeat('a',64)),('case-e','node',22,'e-22','run.updated',repeat('b',64)),('case-e','node',23,'e-23','run.updated',repeat('c',64)),('case-e','node',24,'e-24','run.updated',repeat('d',64)),('case-e','node',25,'e-25','run.updated',repeat('e',64))",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO command_node_capabilities (organization_id,node_id,accepted_capabilities) VALUES ('case-e','node','[\"node.event_replay.v1\"]')",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO command_node_events (organization_id,node_id,sequence,event_id,method,payload_sha256) SELECT 'case-f','node',sequence,'f-'||sequence,'run.updated',repeat('f',64) FROM generate_series(1,19) sequence",
            &[],
        )
        .await
        .unwrap();
    client
        .batch_execute(include_str!(
            "../migrations/014_safe_legacy_node_event_cursor.sql"
        ))
        .await
        .unwrap();
    let cursors = client
        .query(
            "SELECT organization_id,contiguous_sequence,verified_sequence,history_gap_through_sequence FROM command_node_event_cursors WHERE organization_id LIKE 'case-%' ORDER BY organization_id",
            &[],
        )
        .await
        .unwrap();
    let actual = cursors
        .iter()
        .map(|row| {
            (
                row.get::<_, String>(0),
                row.get::<_, i64>(1),
                row.get::<_, i64>(2),
                row.get::<_, Option<i64>>(3),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        [
            ("case-a".into(), 19, 2, Some(19)),
            ("case-b".into(), 19, 1, Some(19)),
            ("case-c".into(), 19, 0, Some(19)),
            ("case-d".into(), 19, 0, Some(19)),
            ("case-e".into(), 19, 0, Some(19)),
            ("case-f".into(), 19, 19, None),
        ]
    );
    assert_eq!(
        store
            .node_event_history_gap("case-e", "node")
            .await
            .unwrap(),
        Some(19)
    );
    assert_eq!(
        store.node_event_cursor("case-e", "node").await.unwrap(),
        19,
        "migration must retain the resume cursor Core may already have received"
    );
}

#[tokio::test]
async fn accepted_node_capabilities_survive_a_command_restart() {
    let Some((_, pool, config, _)) = store().await else {
        return;
    };
    let node = Node {
        id: "capability-node".into(),
        organization_id: "capability-org".into(),
        ..Node::default()
    };
    pool.get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO node_state (node_id, organization_id, payload) VALUES ($1,$2,$3)",
            &[
                &node.id,
                &node.organization_id,
                &tokio_postgres::types::Json(&node),
            ],
        )
        .await
        .unwrap();
    nodes::persist::store_capabilities(
        &pool,
        &node.id,
        &node.organization_id,
        &["node.event_replay.v1".into()],
    )
    .await
    .unwrap();
    let loaded = nodes::persist::load(&office::pool(config)).await.unwrap();
    assert_eq!(loaded[0].accepted_capabilities, ["node.event_replay.v1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_registry_barrier_waits_until_postgres_commits_node_state() {
    let Some((_, pool, _, _)) = store().await else {
        return;
    };
    let mut locker = pool.get().await.unwrap();
    let transaction = locker.transaction().await.unwrap();
    transaction
        .batch_execute("LOCK TABLE node_state IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();

    let registry = std::sync::Arc::new(nodes::Registry::new());
    registry.store_to(nodes::persist::writer(pool.clone()));
    let mut applying = {
        let registry = registry.clone();
        tokio::spawn(async move {
            registry
                .apply_and_persist(nodes::Event {
                    node_id: "barrier-node".into(),
                    organization_id: "barrier-org".into(),
                    method: "harness.status".into(),
                    sequence: 1,
                    harnesses: Some(json!([{"id": "codex", "signedIn": true}])),
                    ..nodes::Event::default()
                })
                .await
        })
    };

    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut applying)
            .await
            .is_err(),
        "writer must not release the barrier while its node_state write is blocked"
    );
    transaction.commit().await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), applying)
        .await
        .expect("registry writer should finish after the lock is released")
        .unwrap()
        .unwrap();

    let persisted = nodes::persist::load(&pool).await.unwrap();
    assert_eq!(persisted[0].id, "barrier-node");
    assert_eq!(
        persisted[0].harnesses.as_ref().unwrap()[0]["signedIn"],
        true
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_ack_waits_until_registry_projection_is_durable() {
    let Some((_, pool, _, schema)) = store().await else {
        return;
    };
    let database_url = format!(
        "{}&application_name=command-ack-barrier-test",
        url_with_schema(&schema)
    );
    let handler = Handler::postgres(&database_url)
        .await
        .unwrap()
        .with_node_tokens(parse_node_tokens("ack-barrier-node=s3cret"));
    let app = handler.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(axum::serve(listener, app.clone()).into_future());

    let hello = json!({
        "jsonrpc": "2.0", "id": "hello", "method": "node.hello",
        "params": common::params("ack-barrier-org", "ack-barrier-node", json!({
            "capabilities": ["node.event_replay.v1"],
            "agentuxVersion": "test", "supportedProtocolVersions": ["v1"]
        }))
    });
    let (status, response) =
        common::call(&app, "POST", "/v1/protocol/messages", "s3cret", Some(hello)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(
        response["result"]["acceptedCapabilities"],
        json!(["node.event_replay.v1"])
    );

    let mut request = format!("ws://{address}/v1/protocol/connect?nodeId=ack-barrier-node")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("authorization", "Bearer s3cret".parse().unwrap());
    let (mut socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
    let resume: serde_json::Value =
        match tokio::time::timeout(std::time::Duration::from_secs(3), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            tungstenite::Message::Text(text) => serde_json::from_str(&text).unwrap(),
            other => panic!("expected node.resume, got {other:?}"),
        };
    socket
        .send(tungstenite::Message::Text(
            json!({"jsonrpc":"2.0", "id":resume["id"], "result":{
                "status":"replay", "nodeId":"ack-barrier-node", "requestedAfterSequence":0,
                "oldestAvailableSequence":0, "highWaterSequence":0,
                "eventsReplayed":0, "snapshotRequired":false
            }})
            .to_string()
            .into(),
        ))
        .await
        .unwrap();

    let mut locker = pool.get().await.unwrap();
    let transaction = locker.transaction().await.unwrap();
    transaction
        .batch_execute("LOCK TABLE node_state IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let event = json!({
        "jsonrpc":"2.0", "method":"harness.status",
        "params":common::params("ack-barrier-org", "ack-barrier-node", json!({
            "eventId":"ack-barrier-event", "sequence":1,
            "harnesses":[{"id":"codex", "signedIn":true}]
        }))
    });
    socket
        .send(tungstenite::Message::Text(event.to_string().into()))
        .await
        .unwrap();

    let writer_blocked = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let blocked = pool
                .get()
                .await
                .unwrap()
                .query_one(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                        WHERE datname = current_database()
                          AND application_name = 'command-ack-barrier-test'
                          AND wait_event_type = 'Lock'
                          AND query LIKE 'INSERT INTO node_state%'
                    )",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, bool>(0);
            if blocked {
                break true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        writer_blocked,
        "the test event must reach the blocked registry writer"
    );

    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(150), socket.next())
            .await
            .is_err(),
        "Command must not ACK while the registry projection write is blocked"
    );
    transaction.commit().await.unwrap();

    let ack: serde_json::Value =
        match tokio::time::timeout(std::time::Duration::from_secs(5), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            tungstenite::Message::Text(text) => serde_json::from_str(&text).unwrap(),
            other => panic!("expected node.events.ack, got {other:?}"),
        };
    assert_eq!(ack["method"], "node.events.ack");
    assert_eq!(ack["params"]["throughSequence"], 1);
    let persisted = nodes::persist::load(&pool).await.unwrap();
    assert_eq!(
        persisted[0].harnesses.as_ref().unwrap()[0]["signedIn"],
        true
    );
    socket.close(None).await.unwrap();
}

#[tokio::test]
async fn refuses_out_of_order_node_events() {
    let Some((store, ..)) = store().await else {
        return;
    };
    store
        .apply_event(event("evt-12", "org-a", 12))
        .await
        .unwrap();
    match store.apply_event(event("evt-10", "org-a", 10)).await {
        Err(office::Error::Conflict(c)) => assert_eq!(c.code, "stale_version"),
        other => panic!("expected a stale cursor conflict, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn scopes_approval_idempotency_and_serializes_concurrent_retries() {
    let Some((store, ..)) = store().await else {
        return;
    };
    let store = std::sync::Arc::new(store);
    for org in ["org-a", "org-b"] {
        store
            .apply_event(Event {
                event_type: "approval.requested".into(),
                data: Some(json!({"id": "approval-1", "action": "publish", "expiresAt": "2099-01-01T00:00:00Z"})),
                ..event(&format!("requested-{org}"), org, 1)
            })
            .await
            .unwrap();
    }
    let request = ResolutionRequest {
        organization_id: "org-a".into(),
        decision: "approved".into(),
        idempotency_key: "shared-key".into(),
        ..ResolutionRequest::default()
    };
    let retries: Vec<_> = (0..8)
        .map(|_| {
            let (store, request) = (store.clone(), request.clone());
            tokio::spawn(async move { store.resolve_approval("approval-1", request).await })
        })
        .collect();
    for retry in retries {
        let response = retry.await.unwrap().unwrap();
        assert_eq!(response.decision, "approved");
        assert_eq!(response.organization_id, "org-a");
    }
    let other = store
        .resolve_approval(
            "approval-1",
            ResolutionRequest {
                organization_id: "org-b".into(),
                decision: "rejected".into(),
                ..request
            },
        )
        .await
        .unwrap();
    assert!(
        !other.idempotent_replay,
        "the same key in another organization is independent"
    );
    assert_eq!(other.decision, "rejected");
    store.verify_projection("org-a").await.unwrap();
}

#[tokio::test]
async fn replay_verification_detects_projection_drift() {
    let Some((store, pool, ..)) = store().await else {
        return;
    };
    store
        .apply_event(event("evt-drift", "org-a", 1))
        .await
        .unwrap();
    pool.get()
        .await
        .unwrap()
        .execute(
            "UPDATE office_projections SET payload = jsonb_set(payload, '{freshness}', '\"stale\"') WHERE organization_id = $1",
            &[&"org-a"],
        )
        .await
        .unwrap();
    assert!(store.verify_projection("org-a").await.is_err());
}

#[tokio::test]
async fn migrations_apply_twice_safely() {
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    office::migrate(&mut pool.get().await.unwrap())
        .await
        .unwrap();
}

#[tokio::test]
async fn the_growth_report_summarizes_partitions_and_optionally_organizations() {
    let Some((store, pool, ..)) = store().await else {
        return;
    };
    for (i, org) in ["org-growth-a", "org-growth-b"].iter().enumerate() {
        store
            .apply_event(event(&format!("growth-{org}"), org, i as i64 + 1))
            .await
            .unwrap();
    }
    let mut client = pool.get().await.unwrap();
    let summary = office::collect_growth_report(&mut client, false)
        .await
        .unwrap();
    assert!(!summary.database.is_empty() && summary.total_event_bytes > 0);
    assert_eq!(summary.partitions.len(), 8);
    assert!(summary.detailed.is_none());
    let detailed = office::collect_growth_report(&mut client, true)
        .await
        .unwrap();
    let organizations = detailed.detailed.unwrap().organizations;
    assert_eq!(organizations.len(), 2);
    for organization in organizations {
        assert_eq!(organization.event_count, 1);
        assert!(
            organization.oldest_received_at.is_some() && organization.newest_received_at.is_some()
        );
    }
}

#[tokio::test]
async fn the_growth_report_handles_an_empty_log() {
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let report = office::collect_growth_report(&mut pool.get().await.unwrap(), true)
        .await
        .unwrap();
    let detailed = report.detailed.unwrap();
    assert!(detailed.oldest_received_at.is_none() && detailed.newest_received_at.is_none());
    assert!(detailed.organizations.is_empty());
}

/// The test database's URL with `options` setting the search path.
fn url_with_schema(schema: &str) -> String {
    let url = common::database_url().unwrap();
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}options=-c%20search_path%3D{schema}")
}

#[tokio::test]
async fn the_storage_report_writes_summary_and_detailed_json() {
    let Some((store, _, _, schema)) = store().await else {
        return;
    };
    store
        .apply_event(event("report-event", "org-report", 1))
        .await
        .unwrap();
    let url = url_with_schema(&schema);
    for (args, detailed) in [(vec![], false), (vec!["--detailed".to_string()], true)] {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = agentux_command::report::run(&args, &url, &mut out, &mut err).await;
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
        let report: serde_json::Value = serde_json::from_slice(&out).expect("one JSON report");
        assert_eq!(report.get("detailed").is_some(), detailed);
        assert!(report.get("partitions").is_some());
    }
}

#[tokio::test]
async fn a_failed_storage_report_writes_nothing_to_stdout() {
    if common::database_url().is_none() {
        return;
    }
    let url = url_with_schema("report_missing_schema");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = agentux_command::report::run(&[], &url, &mut out, &mut err).await;
    assert_ne!(code, 0);
    assert!(out.is_empty() && !err.is_empty());
}

#[tokio::test]
async fn service_tokens_live_in_the_database() {
    use agentux_command::auth::{
        Authenticator, NODE_COMMAND, PostgresTokens, ServiceTokens, TokenRequest,
    };
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let tokens = PostgresTokens::new(pool);
    let issued = tokens
        .issue(
            TokenRequest {
                name: "ci".into(),
                organization_id: "acme".into(),
                capabilities: vec![NODE_COMMAND.into()],
                days: Some(7),
                ..TokenRequest::default()
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap();
    let principal = tokens
        .authenticate(&issued.secret)
        .await
        .expect("the token authenticates");
    assert!(principal.can("acme", NODE_COMMAND) && !principal.can("other", NODE_COMMAND));
    let listed = tokens.list("acme").await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].capabilities, [NODE_COMMAND]);
    tokens
        .revoke(&issued.token.id, chrono::Utc::now())
        .await
        .unwrap();
    assert!(
        tokens.authenticate(&issued.secret).await.is_none(),
        "revoked"
    );
    assert!(
        tokens
            .get(&issued.token.id)
            .await
            .unwrap()
            .revoked_at
            .is_some()
    );
}

#[tokio::test]
async fn sessions_live_in_the_database() {
    use agentux_command::auth::{NODE_COMMAND, PostgresSessions, Principal, Sessions};
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let sessions = PostgresSessions::new(pool);
    let principal = Principal::new("oidc:ana").grant("acme", [NODE_COMMAND]);
    let now = chrono::Utc::now();
    let secret = sessions.start(&principal, now).await.unwrap();
    assert_eq!(sessions.resolve(&secret, now).await, Some(principal));
    assert!(
        sessions
            .resolve(&secret, now + chrono::Duration::hours(9))
            .await
            .is_none(),
        "expired"
    );
    assert!(sessions.resolve("auxo1_wrong", now).await.is_none());
    sessions.end(&secret).await.unwrap();
    assert!(sessions.resolve(&secret, now).await.is_none(), "ended");
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_are_known_after_a_restart() {
    use agentux_command::auth::{ORGANIZATION_READ, TokenRequest};
    use agentux_command::server::{Handler, parse_node_tokens};
    use axum::http::StatusCode;
    let Some((_, pool, _, schema)) = store().await else {
        return;
    };
    let url = url_with_schema(&schema);
    let handler = Handler::postgres(&url)
        .await
        .unwrap()
        .with_node_tokens(parse_node_tokens("node-1=s3cret"));
    let reader = handler
        .service_tokens()
        .issue(
            TokenRequest {
                name: "reader".into(),
                organization_id: "org-1".into(),
                capabilities: vec![ORGANIZATION_READ.into()],
                ..TokenRequest::default()
            },
            chrono::Utc::now(),
        )
        .await
        .unwrap()
        .secret;
    let app = handler.router();
    let mut hello = common::hello("org-1", "node-1");
    hello["params"]["occurredAt"] = json!(chrono::Utc::now().to_rfc3339());
    let (status, _) =
        common::call(&app, "POST", "/v1/protocol/messages", "s3cret", Some(hello)).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let harnesses = json!({"jsonrpc": "2.0", "method": "harness.status", "params": common::params("org-1", "node-1", json!({
        "eventId": "node-1-1", "sequence": 1, "harnesses": [{"id": "codex", "installed": true}],
    }))});
    let mut harnesses = harnesses;
    harnesses["params"]["occurredAt"] = json!(chrono::Utc::now().to_rfc3339());
    let (status, _) = common::call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "s3cret",
        Some(harnesses),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);

    // The writer stores behind the request; wait for it.
    let client = pool.get().await.unwrap();
    for _ in 0..200 {
        let stored = client
            .query_opt(
                "SELECT payload FROM node_state WHERE node_id = 'node-1'",
                &[],
            )
            .await
            .unwrap();
        if stored.is_some_and(|row| row.get::<_, serde_json::Value>(0)["lastSequence"] == 1) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let restarted = Handler::postgres(&url).await.unwrap().router();
    let (status, list) = common::call(&restarted, "GET", "/v1/nodes", &reader, None).await;
    assert_eq!(status, StatusCode::OK);
    let node = &list[0];
    assert_eq!(node["nodeId"], "node-1");
    assert_eq!(
        node["harnesses"][0]["id"], "codex",
        "what it reported survives"
    );
    assert_eq!(
        node["lastSequence"], 1,
        "so its next event is not taken for a duplicate"
    );
    assert_eq!(node["connected"], false);
    assert_eq!(node["presence"], "online");
}

#[tokio::test]
async fn definitions_live_in_the_database() {
    use agentux_command::definitions::{self, Actor, Store};
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let store = definitions::Postgres::new(pool.clone());
    let ana = Actor::of("oidc:ana");
    let now = chrono::Utc::now();
    let mut doc = json!({"schema_version": "1.0", "organization": {"id": "acme", "name": "Acme"}, "areas": [], "roles": [], "missions": [], "workflows": [], "gates": [], "agents": [], "nodes": []});
    let first = store.draft("acme", json!({}), &ana, now).await.unwrap();
    assert_eq!(first.definition_version, 1);
    assert!(matches!(
        store.publish("acme", 1, &ana, now).await,
        Err(definitions::Error::Invalid(_))
    ));
    store
        .replace("acme", 1, doc.clone(), &ana, now)
        .await
        .unwrap();
    let published = store.publish("acme", 1, &ana, now).await.unwrap();
    assert_eq!(published.published_by, Some(ana.clone()));
    doc["organization"]["name"] = json!("Changed");
    assert!(matches!(
        store.replace("acme", 1, doc.clone(), &ana, now).await,
        Err(definitions::Error::Published)
    ));
    assert_eq!(
        store.get("acme", 1).await.unwrap().document["organization"]["name"],
        "Acme",
        "published stays as published"
    );
    assert_eq!(
        store
            .draft("acme", doc, &ana, now)
            .await
            .unwrap()
            .definition_version,
        2
    );
    assert_eq!(store.list("acme").await.unwrap().len(), 2);
    assert_eq!(store.audit("acme", 10).await.unwrap().len(), 4);
    // The publication took its Office event in the same transaction.
    let office = PostgresStore::new(pool.clone());
    let projection = office.get_projection("acme").await.unwrap().unwrap();
    assert_eq!(projection.definition_version, "definition-1");
    assert_eq!(projection.organization["name"], "Acme");
    let queued: i64 = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT count(*) FROM office_outbox WHERE event_id = 'definition-acme-1'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(queued, 1);
    assert!(matches!(
        store.get("other", 1).await,
        Err(definitions::Error::NotFound)
    ));
    // Version 2: a stale edit is refused; reviews by others count.
    let bob = Actor::of("oidc:bob");
    let mut reviewed = store.get("acme", 2).await.unwrap().document;
    reviewed["organization"]["publication_policy"] = json!("review-required");
    let draft = store
        .replace_at("acme", 2, reviewed.clone(), &ana, now, Some(1))
        .await
        .unwrap();
    assert_eq!(draft.revision, 2);
    assert!(matches!(
        store
            .replace_at("acme", 2, reviewed, &bob, now, Some(1))
            .await,
        Err(definitions::Error::Stale { current: 2 })
    ));
    assert!(matches!(
        store.publish("acme", 2, &ana, now).await,
        Err(definitions::Error::ReviewRequired)
    ));
    let review = |reviewer: &Actor| definitions::Review {
        reviewer: reviewer.clone(),
        decision: "approved".into(),
        comment: String::new(),
        revision: 0,
        reviewed_at: now,
    };
    assert!(matches!(
        store.review("acme", 2, review(&ana), None).await,
        Err(definitions::Error::OwnReview)
    ));
    let approved = store
        .review("acme", 2, review(&bob), Some(2))
        .await
        .unwrap();
    assert!(approved.approved());
    let published = store
        .publish_at("acme", 2, &ana, now, Some(2))
        .await
        .unwrap();
    assert_eq!(
        (published.status.as_str(), published.reviews.len()),
        ("published", 1)
    );
}

#[tokio::test]
async fn events_are_queued_with_their_state_and_replayed_by_organization() {
    use office::Replay;
    let Some((store, pool, ..)) = store().await else {
        return;
    };
    for (id, org, sequence) in [("a1", "org-a", 1), ("b1", "org-b", 1), ("a2", "org-a", 2)] {
        store.apply_event(event(id, org, sequence)).await.unwrap();
    }
    store.apply_event(event("a1", "org-a", 1)).await.unwrap();
    let client = pool.get().await.unwrap();
    let queued: Vec<String> = client
        .query("SELECT event_id FROM office_outbox ORDER BY outbox_id", &[])
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(queued, ["a1", "b1", "a2"], "once per event, in order");

    let all = |after| Replay {
        after,
        limit: 100,
        ..Replay::default()
    };
    let replayed = store.events("org-a", &all(0)).await.unwrap();
    let ids: Vec<&str> = replayed.iter().map(|l| l.event.event_id.as_str()).collect();
    assert_eq!(ids, ["a1", "a2"], "only the organization's events");
    assert_eq!(
        replayed[0].event.actor,
        Some(json!({"kind": "node", "id": "node-01"})),
        "a node's events are the node's"
    );
    let rest = store
        .events("org-a", &all(replayed[0].cursor))
        .await
        .unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].event.event_id, "a2");
    let one = Replay { limit: 1, ..all(0) };
    assert_eq!(store.events("org-a", &one).await.unwrap().len(), 1);
    let future = Replay {
        since: Some(chrono::Utc::now() + chrono::Duration::hours(1)),
        ..all(0)
    };
    assert!(store.events("org-a", &future).await.unwrap().is_empty());
    let past = Replay {
        until: Some(chrono::Utc::now() - chrono::Duration::hours(1)),
        ..all(0)
    };
    assert!(store.events("org-a", &past).await.unwrap().is_empty());
}

#[tokio::test]
async fn an_approval_decision_is_queued_with_its_actor() {
    let Some((store, pool, ..)) = store().await else {
        return;
    };
    store
        .apply_event(Event {
            event_type: "approval.requested".into(),
            data: Some(json!({"id": "approval-1", "runId": "run-7", "correlationId": "corr-7"})),
            ..event("requested", "org-a", 1)
        })
        .await
        .unwrap();
    store
        .resolve_approval(
            "approval-1",
            ResolutionRequest {
                organization_id: "org-a".into(),
                decision: "approved".into(),
                idempotency_key: "k".into(),
                actor: Some(json!({"kind": "user", "id": "oidc:ana"})),
                ..ResolutionRequest::default()
            },
        )
        .await
        .unwrap();
    let row = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT payload FROM office_outbox WHERE payload->>'eventType' = 'approval.resolved'",
            &[],
        )
        .await
        .unwrap();
    let tokio_postgres::types::Json(event): tokio_postgres::types::Json<serde_json::Value> =
        row.get(0);
    assert_eq!(event["actor"]["id"], "oidc:ana");
    assert_eq!(event["runId"], "run-7");
    assert_eq!(event["correlationId"], "corr-7");
}

/// A sink that records what it takes and refuses the events named in `fail`.
#[derive(Default)]
struct Recorder {
    taken: std::sync::Mutex<Vec<String>>,
    fail: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl agentux_command::outbox::Sink for Recorder {
    async fn deliver(&self, event: &serde_json::Value) -> Result<(), String> {
        let id = event["eventId"].as_str().unwrap_or_default().to_string();
        if self.fail.lock().unwrap().contains(&id) {
            return Err(format!("{id} refused"));
        }
        self.taken.lock().unwrap().push(id);
        Ok(())
    }
}

#[tokio::test]
async fn delivery_is_ordered_per_organization_retried_and_survives_a_restart() {
    use agentux_command::outbox::{Delivery, Pass};
    use std::sync::Arc;
    let Some((store, pool, config, _)) = store().await else {
        return;
    };
    for (id, org, sequence) in [
        ("a1", "org-a", 1),
        ("a2", "org-a", 2),
        ("b1", "org-b", 1),
        ("a3", "org-a", 3),
    ] {
        store.apply_event(event(id, org, sequence)).await.unwrap();
    }
    let sink = Arc::new(Recorder::default());
    sink.fail.lock().unwrap().push("a2".into());
    let delivery = Delivery::new(pool.clone(), Some(sink.clone()));
    assert_eq!(
        delivery.run_once().await.unwrap(),
        Pass {
            delivered: 2,
            failed: 1
        }
    );
    assert_eq!(
        *sink.taken.lock().unwrap(),
        ["a1", "b1"],
        "org-a stops at a2; org-b goes on"
    );
    let client = pool.get().await.unwrap();
    let row = client
        .query_one(
            "SELECT attempts, last_error, next_attempt_at > now() FROM office_outbox WHERE event_id = 'a2'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i32>(0), 1);
    assert_eq!(
        row.get::<_, Option<String>>(1).as_deref(),
        Some("a2 refused")
    );
    assert!(row.get::<_, bool>(2), "retried later");
    assert_eq!(
        delivery.run_once().await.unwrap(),
        Pass::default(),
        "a3 waits behind a2"
    );

    // A restart: a new pool and delivery, and the sink takes a2 now.
    drop(delivery);
    let restarted = Delivery::new(office::pool(config), Some(sink.clone()));
    sink.fail.lock().unwrap().clear();
    client
        .execute(
            "UPDATE office_outbox SET next_attempt_at = now() WHERE event_id = 'a2'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        restarted.run_once().await.unwrap(),
        Pass {
            delivered: 2,
            failed: 0
        }
    );
    assert_eq!(*sink.taken.lock().unwrap(), ["a1", "b1", "a2", "a3"]);
    assert_eq!(
        restarted.run_once().await.unwrap(),
        Pass::default(),
        "each once"
    );

    // Without a sink nothing is sent.
    store.apply_event(event("a4", "org-a", 4)).await.unwrap();
    assert_eq!(
        Delivery::new(pool.clone(), None).run_once().await.unwrap(),
        Pass::default()
    );
}

#[tokio::test]
async fn mission_runs_live_in_the_database_and_refuse_stale_writes() {
    use agentux_command::missions::{self, Input, Run, Store};
    let Some((_, pool, config, _)) = store().await else {
        return;
    };
    let runs = missions::Postgres::new(pool);
    let now = chrono::Utc::now();
    let mut run = Run {
        run_id: "run-1".into(),
        organization_id: "acme".into(),
        definition_version: 3,
        mission_id: "ship".into(),
        workflow_id: "ship-v1".into(),
        status: missions::RUNNING.into(),
        step: "implement".into(),
        input: Input::default(),
        schedule_id: None,
        scheduled_for: None,
        steps: Default::default(),
        error: String::new(),
        waiting_reason: String::new(),
        waiting_requirements: None,
        run_at: None,
        created_by: agentux_command::definitions::Actor::of("oidc:ana"),
        created_at: now,
        updated_at: now,
        revision: 1,
    };
    runs.insert(&run).await.unwrap();
    run.revision = 2;
    run.status = missions::WAITING.into();
    runs.save(&run).await.unwrap();
    assert!(
        matches!(runs.save(&run).await, Err(missions::Error::Conflict)),
        "a second writer of revision 2 loses"
    );

    // After a restart: the same run, still driven.
    let restarted = missions::Postgres::new(office::pool(config));
    let loaded = restarted.get("acme", "run-1").await.unwrap();
    assert_eq!((loaded.revision, loaded.status.as_str()), (2, "waiting"));
    assert_eq!(restarted.active(None).await.unwrap().len(), 1);
    assert!(matches!(
        restarted.get("beta", "run-1").await,
        Err(missions::Error::NotFound)
    ));
    run.revision = 3;
    run.status = missions::COMPLETED.into();
    restarted.save(&run).await.unwrap();
    assert!(restarted.active(Some("acme")).await.unwrap().is_empty());
    assert_eq!(restarted.list("acme").await.unwrap().len(), 1);
}

#[tokio::test]
async fn concurrent_workers_claim_a_scheduled_occurrence_once() {
    use agentux_command::missions::Input;
    use agentux_command::schedules::{self, ConcurrencyPolicy, MissedPolicy, Schedule, Store};
    let Some((_, pool, _, _)) = store().await else {
        return;
    };
    let schedules = schedules::Postgres::new(pool.clone());
    let now = chrono::Utc::now();
    let schedule = Schedule {
        schedule_id: format!("schedule-{}", now.timestamp_nanos_opt().unwrap()),
        organization_id: "scheduled-claim-test".into(),
        name: "once".into(),
        input: Input {
            mission_id: "review".into(),
            repository: "org/repo".into(),
            prompt: "Review".into(),
            ..Input::default()
        },
        cron: None,
        timezone: None,
        run_at: Some(now),
        missed_policy: MissedPolicy::RunOnce,
        concurrency_policy: ConcurrencyPolicy::Allow,
        status: schedules::ACTIVE.into(),
        next_run_at: Some(now),
        last_run_at: None,
        last_run_id: None,
        created_by: "test".into(),
        created_at: now,
        updated_at: now,
        revision: 1,
    };
    schedules.create(&schedule).await.unwrap();
    let second_worker = schedules::Postgres::new(pool);
    let (first, second) = tokio::join!(
        schedules.claim_due(now + chrono::Duration::seconds(1), 10),
        second_worker.claim_due(now + chrono::Duration::seconds(1), 10),
    );
    let firings = first.unwrap().len() + second.unwrap().len();
    assert_eq!(
        firings, 1,
        "row locks and the unique firing key elect one worker"
    );

    let (first, second) = tokio::join!(
        schedules.claim_pending(now, 10),
        second_worker.claim_pending(now, 10),
    );
    assert_eq!(first.unwrap().len() + second.unwrap().len(), 1);
}

#[tokio::test]
async fn old_events_are_archived_then_pruned_and_the_projection_still_verifies() {
    use agentux_command::office::retention;
    let Some((store, pool, ..)) = store().await else {
        return;
    };
    for (id, org, sequence) in [
        ("a1", "org-a", 1),
        ("a2", "org-a", 2),
        ("a3", "org-a", 3),
        ("b1", "org-b", 1),
    ] {
        store.apply_event(event(id, org, sequence)).await.unwrap();
    }
    let client = pool.get().await.unwrap();
    // Taken two months ago; a4 is recent.
    client
        .execute(
            "UPDATE office_events SET received_at = now() - interval '60 days'",
            &[],
        )
        .await
        .unwrap();
    store.apply_event(event("a4", "org-a", 4)).await.unwrap();
    let count = |org: &'static str| {
        let client = &client;
        async move {
            client
                .query_one(
                    "SELECT count(*) FROM office_events WHERE organization_id = $1",
                    &[&org],
                )
                .await
                .unwrap()
                .get::<_, i64>(0)
        }
    };
    let dir = tempfile::tempdir().unwrap();
    let cutoff = chrono::Utc::now() - chrono::Duration::days(31);

    // Too recent a cutoff is refused; a dry run only counts.
    assert!(matches!(
        retention::prune(
            &pool,
            chrono::Utc::now() - chrono::Duration::days(5),
            dir.path(),
            false
        )
        .await,
        Err(office::Error::Invalid(_))
    ));
    let dry = retention::prune(&pool, cutoff, dir.path(), true)
        .await
        .unwrap();
    assert_eq!(dry.iter().map(|p| p.events).sum::<u64>(), 4);
    assert_eq!((count("org-a").await, count("org-b").await), (4, 1));

    // An archive that cannot be written: nothing is deleted.
    let blocked = dir.path().join("not-a-directory");
    std::fs::write(&blocked, "x").unwrap();
    assert!(
        retention::prune(&pool, cutoff, &blocked, false)
            .await
            .is_err()
    );
    assert_eq!((count("org-a").await, count("org-b").await), (4, 1));

    // Pruned: archived, checkpointed, deleted; the recent one stays.
    let report = retention::prune(&pool, cutoff, dir.path(), false)
        .await
        .unwrap();
    let a = report
        .iter()
        .find(|p| p.organization_id == "org-a")
        .unwrap();
    assert_eq!(a.events, 3);
    assert_eq!((count("org-a").await, count("org-b").await), (1, 0));
    store.verify_projection("org-a").await.unwrap();
    store.verify_projection("org-b").await.unwrap();
    let projection = store.get_projection("org-a").await.unwrap().unwrap();
    assert_eq!(projection.last_event_id, "a4");

    // The archive is complete and its chain holds.
    let text = std::fs::read_to_string(a.archive.as_ref().unwrap()).unwrap();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 4, "three events and the summary");
    let mut prev = String::new();
    for line in &lines[..3] {
        let mut record = line.clone();
        let hash = record.as_object_mut().unwrap().remove("hash").unwrap();
        assert_eq!(
            hash,
            agentux_command::server::chain_hash(&prev, &record).as_str()
        );
        prev = hash.as_str().unwrap().to_string();
    }
    assert_eq!(lines[3]["digest"], prev.as_str());
    assert_eq!(a.digest.as_deref(), Some(prev.as_str()));
    let archived: i64 = client
        .query_one("SELECT sum(events)::bigint FROM office_event_archives", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(archived, 4);

    // A node resending a pruned event is still refused by its cursor.
    match store.apply_event(event("a2", "org-a", 2)).await {
        Err(office::Error::Conflict(c)) => assert_eq!(c.code, "stale_version"),
        other => panic!("expected a stale cursor, got {other:?}"),
    }
    // Pruning again finds nothing more to do.
    let again = retention::prune(&pool, cutoff, dir.path(), false)
        .await
        .unwrap();
    assert_eq!(again.iter().map(|p| p.events).sum::<u64>(), 0);
}

#[tokio::test]
async fn node_event_history_gap_includes_durable_checkpoint_intervals_and_legacy_cursor() {
    let Some((store, pool, _, _)) = store().await else {
        return;
    };
    let client = pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO command_node_event_cursors (organization_id,node_id,history_gap_through_sequence) VALUES ('gap-org','node',14),('legacy-org','node',30),('other-org','node',90)",
            &[],
        )
        .await
        .unwrap();
    client
        .execute(
            "INSERT INTO command_node_history_gaps (organization_id,node_id,checkpoint_id,from_sequence,through_sequence) VALUES ('gap-org','node','cp-1',3,7),('gap-org','node','cp-2',11,19),('legacy-org','node','legacy-cp',2,20),('other-org','node','other-cp',1,90)",
            &[],
        )
        .await
        .unwrap();

    assert_eq!(
        store
            .node_event_history_gap("gap-org", "node")
            .await
            .unwrap(),
        Some(19),
        "the highest durable checkpoint gap must be combined with a legacy cursor gap"
    );
    assert_eq!(
        store
            .node_event_history_gap("unrelated-org", "node")
            .await
            .unwrap(),
        None,
        "gaps must remain organization scoped"
    );
    assert_eq!(
        store
            .node_event_history_gap("legacy-org", "node")
            .await
            .unwrap(),
        Some(30),
        "a higher legacy cursor gap must be retained alongside checkpoint intervals"
    );
}

#[tokio::test]
async fn postgres_checkpoint_applies_projection_gap_and_cursor_atomically() {
    let Some((store, pool, _, _)) = store().await else {
        return;
    };
    let receipt = store
        .apply_node_checkpoint(checkpoint("checkpoint-org", "cp-1", 0, 5, "ready"))
        .await
        .unwrap();
    assert!(!receipt.duplicate);
    assert_eq!(receipt.contiguous_sequence, 5);
    assert_eq!(
        store
            .node_event_cursor("checkpoint-org", "node-01")
            .await
            .unwrap(),
        5
    );
    assert_eq!(
        store
            .node_event_history_gap("checkpoint-org", "node-01")
            .await
            .unwrap(),
        Some(5)
    );
    let row = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT state->'currentState'->>'status' FROM command_node_checkpoint_projections WHERE organization_id='checkpoint-org' AND node_id='node-01' AND entry_id='node:node-01'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, String>(0), "ready");
}

#[tokio::test]
async fn postgres_checkpoint_duplicate_retry_is_idempotent() {
    let Some((store, pool, _, _)) = store().await else {
        return;
    };
    let cp = checkpoint("retry-org", "cp-retry", 0, 5, "ready");
    store.apply_node_checkpoint(cp.clone()).await.unwrap();
    let retry = store.apply_node_checkpoint(cp).await.unwrap();
    assert!(retry.duplicate);
    assert_eq!(retry.contiguous_sequence, 5);
    let client = pool.get().await.unwrap();
    assert_eq!(
        client
            .query_one("SELECT count(*)::bigint FROM command_node_checkpoints", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    assert_eq!(
        client
            .query_one(
                "SELECT count(*)::bigint FROM command_node_history_gaps",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
}

#[tokio::test]
async fn postgres_checkpoint_rejects_stale_cursor_and_conflicting_identity() {
    let Some((store, _, _, _)) = store().await else {
        return;
    };
    let original = checkpoint("conflict-org", "cp-original", 0, 5, "ready");
    store.apply_node_checkpoint(original.clone()).await.unwrap();
    assert!(matches!(
        store
            .apply_node_checkpoint(checkpoint("conflict-org", "cp-stale", 0, 8, "new"))
            .await,
        Err(office::Error::Conflict(_))
    ));
    assert!(matches!(
        store
            .apply_node_checkpoint(checkpoint("conflict-org", "cp-original", 0, 5, "changed"))
            .await,
        Err(office::Error::Conflict(_))
    ));
    assert_eq!(
        store
            .node_event_cursor("conflict-org", "node-01")
            .await
            .unwrap(),
        5
    );
    assert_eq!(
        store
            .node_event_history_gap("conflict-org", "node-01")
            .await
            .unwrap(),
        Some(5)
    );
}

#[tokio::test]
async fn postgres_checkpoints_are_isolated_by_organization() {
    let Some((store, pool, _, _)) = store().await else {
        return;
    };
    store
        .apply_node_checkpoint(checkpoint("tenant-a", "same-id", 0, 3, "a"))
        .await
        .unwrap();
    store
        .apply_node_checkpoint(checkpoint("tenant-b", "same-id", 0, 7, "b"))
        .await
        .unwrap();
    assert_eq!(
        store
            .node_event_cursor("tenant-a", "node-01")
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        store
            .node_event_cursor("tenant-b", "node-01")
            .await
            .unwrap(),
        7
    );
    assert_eq!(
        store
            .node_event_history_gap("tenant-a", "node-01")
            .await
            .unwrap(),
        Some(3)
    );
    assert_eq!(
        store
            .node_event_history_gap("tenant-b", "node-01")
            .await
            .unwrap(),
        Some(7)
    );
    let client = pool.get().await.unwrap();
    assert_eq!(
        client
            .query_one(
                "SELECT count(*)::bigint FROM command_node_checkpoint_projections",
                &[]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
}

#[tokio::test]
async fn postgres_checkpoint_failure_rolls_back_projection_checkpoint_gap_and_cursor() {
    let Some((store, pool, _, _)) = store().await else {
        return;
    };
    store
        .apply_node_checkpoint(checkpoint("rollback-org", "cp-before", 0, 2, "before"))
        .await
        .unwrap();
    let client = pool.get().await.unwrap();
    client.batch_execute(
        "CREATE FUNCTION reject_checkpoint_projection() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected projection failure'; END $$;
         CREATE TRIGGER reject_checkpoint_projection BEFORE INSERT ON command_node_checkpoint_projections FOR EACH ROW EXECUTE FUNCTION reject_checkpoint_projection();"
    ).await.unwrap();
    assert!(
        store
            .apply_node_checkpoint(checkpoint("rollback-org", "cp-failed", 2, 4, "after"))
            .await
            .is_err()
    );
    let row = client.query_one(
        "SELECT c.checkpoint_id,c.high_water_sequence,p.state->'currentState'->>'status',cur.contiguous_sequence,(SELECT count(*) FROM command_node_history_gaps g WHERE g.organization_id='rollback-org' AND g.node_id='node-01') FROM command_node_checkpoints c JOIN command_node_checkpoint_projections p USING (organization_id,node_id) JOIN command_node_event_cursors cur USING (organization_id,node_id) WHERE c.organization_id='rollback-org' AND c.node_id='node-01'",
        &[],
    ).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "cp-before");
    assert_eq!(row.get::<_, i64>(1), 2);
    assert_eq!(row.get::<_, String>(2), "before");
    assert_eq!(row.get::<_, i64>(3), 2);
    assert_eq!(row.get::<_, i64>(4), 1);
}

/// Valid page chains copied from agentux-protocol 525d85e,
/// fixtures/v1/node-snapshot.json `pages.valid`.
fn snapshot_chain() -> Vec<serde_json::Value> {
    let chains: Vec<Vec<serde_json::Value>> =
        serde_json::from_str(include_str!("fixtures/node-snapshot-chains.json")).unwrap();
    chains.into_iter().next().unwrap()
}

/// A node on its command connection, answering Command's requests by hand.
struct FakeNode {
    socket: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
}

impl FakeNode {
    async fn connect(address: &str, node: &str) -> Self {
        let mut request = format!("ws://{address}/v1/protocol/connect?nodeId={node}")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert("authorization", "Bearer s3cret".parse().unwrap());
        let (socket, _) = tokio_tungstenite::connect_async(request).await.unwrap();
        Self { socket }
    }

    async fn next(&mut self) -> Option<serde_json::Value> {
        loop {
            let message =
                tokio::time::timeout(std::time::Duration::from_secs(5), self.socket.next())
                    .await
                    .ok()??
                    .ok()?;
            if let tungstenite::Message::Text(text) = message {
                return Some(serde_json::from_str(&text).unwrap());
            }
        }
    }

    async fn expect(&mut self, method: &str) -> serde_json::Value {
        let request = self
            .next()
            .await
            .unwrap_or_else(|| panic!("expected {method}"));
        assert_eq!(request["method"], method, "{request}");
        request
    }

    async fn answer(&mut self, request: &serde_json::Value, result: serde_json::Value) {
        self.send(json!({"jsonrpc": "2.0", "id": request["id"], "result": result}))
            .await;
    }

    async fn refuse(&mut self, request: &serde_json::Value, message: &str) {
        self.send(json!({"jsonrpc": "2.0", "id": request["id"],
            "error": {"code": -32000, "message": message}}))
            .await;
    }

    async fn send(&mut self, value: serde_json::Value) {
        self.socket
            .send(tungstenite::Message::Text(value.to_string().into()))
            .await
            .unwrap();
    }

    /// Answers `node.resume` from `after`: expired, or nothing to replay.
    async fn resume(&mut self, node: &str, after: i64, expired: bool) {
        let request = self.expect("node.resume").await;
        assert_eq!(request["params"]["lastAcknowledgedSequence"], after);
        let result = if expired {
            json!({"status": "cursor_expired", "nodeId": node, "requestedAfterSequence": after,
                "oldestAvailableSequence": 50, "highWaterSequence": 57,
                "eventsReplayed": 0, "snapshotRequired": true})
        } else {
            json!({"status": "replay", "nodeId": node, "requestedAfterSequence": after,
                "oldestAvailableSequence": after, "highWaterSequence": after,
                "eventsReplayed": 0, "snapshotRequired": false})
        };
        self.answer(&request, result).await;
    }

    /// Serves one `node.snapshot` page request with `page`, bound to the
    /// checkpoint Command asked for. Returns the request.
    async fn serve_page(&mut self, mut page: serde_json::Value) -> serde_json::Value {
        let request = self.expect("node.snapshot").await;
        assert_eq!(request["params"]["requestedAfterSequence"], 40);
        assert_eq!(request["params"]["pageSize"], 100);
        assert_eq!(request["params"].get("pageToken"), page.get("pageToken"));
        page["checkpointId"] = request["params"]["checkpointId"].clone();
        self.answer(&request, page).await;
        request
    }
}

/// A Command on a fresh schema with node-a (org-a) said hello, offering
/// replay and snapshot checkpoints, and a cursor already at sequence 40.
async fn checkpoint_command() -> Option<(String, deadpool_postgres::Pool)> {
    let (_, pool, _, schema) = store().await?;
    let handler = Handler::postgres(&url_with_schema(&schema))
        .await
        .unwrap()
        .with_node_tokens(parse_node_tokens("node-a=s3cret"));
    let app = handler.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(axum::serve(listener, app.clone()).into_future());
    let hello = json!({
        "jsonrpc": "2.0", "id": "hello", "method": "node.hello",
        "params": common::params("org-a", "node-a", json!({
            "capabilities": ["node.event_replay.v1", "node.snapshot_checkpoint.v1"],
            "agentuxVersion": "test", "supportedProtocolVersions": ["v1"]
        }))
    });
    let (status, response) =
        common::call(&app, "POST", "/v1/protocol/messages", "s3cret", Some(hello)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(
        response["result"]["acceptedCapabilities"],
        json!(["node.event_replay.v1", "node.snapshot_checkpoint.v1"])
    );
    pool.get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO command_node_event_cursors (organization_id, node_id, contiguous_sequence)
             VALUES ('org-a', 'node-a', 40)
             ON CONFLICT (organization_id, node_id) DO UPDATE SET contiguous_sequence = 40",
            &[],
        )
        .await
        .unwrap();
    Some((address, pool))
}

/// (cursor, checkpoint rows, acknowledged checkpoints, projection rows, gaps)
async fn checkpoint_state(pool: &deadpool_postgres::Pool) -> (i64, i64, i64, i64, Vec<(i64, i64)>) {
    let client = pool.get().await.unwrap();
    let count = |sql: &'static str| {
        let client = &client;
        async move { client.query_one(sql, &[]).await.unwrap().get::<_, i64>(0) }
    };
    let cursor = count("SELECT contiguous_sequence FROM command_node_event_cursors WHERE organization_id='org-a' AND node_id='node-a'").await;
    let checkpoints = count("SELECT count(*) FROM command_node_checkpoints").await;
    let acknowledged =
        count("SELECT count(*) FROM command_node_checkpoints WHERE acknowledged_at IS NOT NULL")
            .await;
    let projections = count("SELECT count(*) FROM command_node_checkpoint_projections").await;
    let gaps = client
        .query(
            "SELECT from_sequence, through_sequence FROM command_node_history_gaps ORDER BY 1",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect();
    (cursor, checkpoints, acknowledged, projections, gaps)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_cursor_takes_a_whole_validated_checkpoint_before_acknowledging_it() {
    let Some((address, pool)) = checkpoint_command().await else {
        return;
    };
    let chain = snapshot_chain();
    let mut node = FakeNode::connect(&address, "node-a").await;
    node.resume("node-a", 40, true).await;

    let first = node.serve_page(chain[0].clone()).await;
    let checkpoint_id = first["params"]["checkpointId"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!checkpoint_id.is_empty());
    // Nothing is written while pages are still arriving.
    assert_eq!(checkpoint_state(&pool).await, (40, 0, 0, 0, vec![]));
    let second = node.serve_page(chain[1].clone()).await;
    assert_eq!(second["params"]["checkpointId"], checkpoint_id.as_str());
    assert_ne!(second["params"]["commandId"], first["params"]["commandId"]);

    // The ACK comes only after the checkpoint is committed in full.
    let ack = node.expect("node.events.ack").await;
    assert_eq!(ack["params"]["acknowledgementType"], "snapshot_checkpoint");
    assert_eq!(ack["params"]["checkpointId"], checkpoint_id.as_str());
    assert_eq!(ack["params"]["throughSequence"], 57);
    assert_eq!(
        checkpoint_state(&pool).await,
        (57, 1, 0, 13, vec![(41, 57)])
    );
    node.answer(&ack, json!({})).await;

    // Events after the checkpoint are then replayed from its high-water mark.
    node.resume("node-a", 57, false).await;
    assert_eq!(
        checkpoint_state(&pool).await,
        (57, 1, 1, 13, vec![(41, 57)])
    );
    let event = json!({
        "jsonrpc": "2.0", "method": "harness.status",
        "params": common::params("org-a", "node-a", json!({
            "eventId": "after-checkpoint", "sequence": 58,
            "harnesses": [{"id": "codex", "signedIn": true}]
        }))
    });
    node.send(event).await;
    let ack = node.expect("node.events.ack").await;
    assert_eq!(ack["params"]["throughSequence"], 58);
    assert!(ack["params"].get("checkpointId").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invalid_refused_or_foreign_snapshot_never_moves_the_cursor() {
    let Some((address, pool)) = checkpoint_command().await else {
        return;
    };
    let chain = snapshot_chain();

    // A page that changes the snapshot's manifest mid-chain.
    let mut node = FakeNode::connect(&address, "node-a").await;
    node.resume("node-a", 40, true).await;
    node.serve_page(chain[0].clone()).await;
    let mut tampered = chain[1].clone();
    tampered["snapshotId"] = json!("another-snapshot");
    node.serve_page(tampered).await;
    assert!(node.next().await.is_none(), "no ACK for an invalid chain");
    assert_eq!(checkpoint_state(&pool).await, (40, 0, 0, 0, vec![]));
    drop(node);

    // The node refuses the snapshot.
    let mut node = FakeNode::connect(&address, "node-a").await;
    node.resume("node-a", 40, true).await;
    let request = node.expect("node.snapshot").await;
    node.refuse(&request, "snapshot_expired").await;
    assert!(node.next().await.is_none(), "no ACK for a refused snapshot");
    assert_eq!(checkpoint_state(&pool).await, (40, 0, 0, 0, vec![]));
    drop(node);

    // A chain for another node.
    let mut node = FakeNode::connect(&address, "node-a").await;
    node.resume("node-a", 40, true).await;
    for page in &chain {
        let mut page = page.clone();
        page["nodeId"] = json!("node-b");
        node.serve_page(page).await;
    }
    assert!(node.next().await.is_none(), "no ACK for a foreign chain");
    assert_eq!(checkpoint_state(&pool).await, (40, 0, 0, 0, vec![]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_committed_checkpoint_whose_ack_was_lost_is_acknowledged_on_reconnect() {
    let Some((address, pool)) = checkpoint_command().await else {
        return;
    };
    let chain = snapshot_chain();
    let mut node = FakeNode::connect(&address, "node-a").await;
    node.resume("node-a", 40, true).await;
    node.serve_page(chain[0].clone()).await;
    node.serve_page(chain[1].clone()).await;
    let lost = node.expect("node.events.ack").await;
    // The connection drops before the node answers.
    drop(node);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        checkpoint_state(&pool).await,
        (57, 1, 0, 13, vec![(41, 57)])
    );

    let mut node = FakeNode::connect(&address, "node-a").await;
    let again = node.expect("node.events.ack").await;
    assert_eq!(again["params"]["commandId"], lost["params"]["commandId"]);
    assert_eq!(
        again["params"]["checkpointId"],
        lost["params"]["checkpointId"]
    );
    assert_eq!(again["params"]["throughSequence"], 57);
    node.answer(&again, json!({})).await;
    node.resume("node-a", 57, false).await;
    assert_eq!(
        checkpoint_state(&pool).await,
        (57, 1, 1, 13, vec![(41, 57)])
    );
}

#[tokio::test]
async fn snapshot_checkpoints_are_accepted_only_with_event_replay() {
    let Some((_, _, _, schema)) = store().await else {
        return;
    };
    let app = Handler::postgres(&url_with_schema(&schema))
        .await
        .unwrap()
        .with_node_tokens(parse_node_tokens("node-a=s3cret"))
        .router();
    let hello = json!({
        "jsonrpc": "2.0", "id": "hello", "method": "node.hello",
        "params": common::params("org-a", "node-a", json!({
            "capabilities": ["node.snapshot_checkpoint.v1", "execution.activity.v1"],
            "agentuxVersion": "test", "supportedProtocolVersions": ["v1"]
        }))
    });
    let (status, response) =
        common::call(&app, "POST", "/v1/protocol/messages", "s3cret", Some(hello)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(
        response["result"]["acceptedCapabilities"],
        json!(["execution.activity.v1"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn artifact_lifecycle_needs_its_basis_and_downloads_verified_revisions() {
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    let Some((_, _, _, schema)) = store().await else {
        return;
    };
    let app = Handler::postgres(&url_with_schema(&schema))
        .await
        .unwrap()
        .with_node_tokens(parse_node_tokens("node-a=s3cret"))
        .with_demo_tokens(true)
        .router();
    let hello = |capabilities: serde_json::Value| {
        json!({
            "jsonrpc": "2.0", "id": "hello", "method": "node.hello",
            "params": common::params("org-a", "node-a", json!({
                "capabilities": capabilities,
                "agentuxVersion": "test", "supportedProtocolVersions": ["v1"]
            }))
        })
    };
    // Without checkpoints there is no artifact lifecycle.
    let (status, response) = common::call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "s3cret",
        Some(hello(json!([
            "execution.activity.v1",
            "node.event_replay.v1",
            "artifact.lifecycle.v1"
        ]))),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(
        response["result"]["acceptedCapabilities"],
        json!(["execution.activity.v1", "node.event_replay.v1"])
    );
    let bytes: Vec<u8> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
    let sha256 = hex::encode(Sha256::digest(&bytes));
    let path = format!("/v1/organizations/org-a/nodes/node-a/artifacts/art-1/{sha256}");
    let (status, _) = common::call(&app, "GET", &path, "demo-observer", None).await;
    assert_eq!(status, StatusCode::CONFLICT, "not negotiated");

    let (status, response) = common::call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "s3cret",
        Some(hello(json!([
            "execution.activity.v1",
            "node.event_replay.v1",
            "node.snapshot_checkpoint.v1",
            "artifact.lifecycle.v1"
        ]))),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");
    assert_eq!(
        response["result"]["acceptedCapabilities"],
        json!([
            "execution.activity.v1",
            "node.event_replay.v1",
            "node.snapshot_checkpoint.v1",
            "artifact.lifecycle.v1"
        ])
    );
    let (status, _) = common::call(&app, "GET", &path, "", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = common::call(
        &app,
        "GET",
        "/v1/organizations/org-a/nodes/node-a/artifacts/art-1/NOT-A-DIGEST",
        "demo-observer",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(axum::serve(listener, app.clone()).into_future());
    let mut node = FakeNode::connect(&address, "node-a").await;
    node.resume("node-a", 0, false).await;

    let download = |path: String| {
        let app = app.clone();
        tokio::spawn(async move {
            let response = app
                .oneshot(
                    Request::get(path)
                        .header("authorization", "Bearer demo-observer")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let headers = response.headers().clone();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, headers, body.to_vec())
        })
    };
    let base64 = |data: &[u8]| {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(data)
    };
    let serve = |request: &serde_json::Value, data: &[u8], length: usize, sha: &str| {
        json!({
            "artifactId": request["params"]["artifactId"],
            "sha256": sha,
            "mediaType": "text/plain",
            "byteLength": length,
            "offset": request["params"]["offset"],
            "dataBase64": base64(data),
        })
    };

    // Two chunks, assembled and verified.
    let pending = download(path.clone());
    let first = node.expect("artifact.get").await;
    assert_eq!(first["params"]["offset"], 0);
    assert_eq!(first["params"]["maxBytes"], 262_144);
    assert_eq!(first["params"]["sha256"], sha256.as_str());
    node.answer(
        &first,
        serve(&first, &bytes[..262_144], bytes.len(), &sha256),
    )
    .await;
    let second = node.expect("artifact.get").await;
    assert_eq!(second["params"]["offset"], 262_144);
    assert_ne!(second["params"]["commandId"], first["params"]["commandId"]);
    node.answer(
        &second,
        serve(&second, &bytes[262_144..], bytes.len(), &sha256),
    )
    .await;
    let (status, headers, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, bytes);
    assert_eq!(headers["content-type"], "application/octet-stream");
    assert_eq!(
        headers["content-disposition"],
        "attachment; filename=\"art-1\""
    );
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(headers["x-artifact-media-type"], "text/plain");

    // Bytes that do not hash to the revision are never returned.
    let tampered = vec![7u8; 10];
    let pending = download(path.clone());
    let request = node.expect("artifact.get").await;
    node.answer(
        &request,
        serve(&request, &tampered, tampered.len(), &sha256),
    )
    .await;
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert_ne!(body, tampered);

    // A chunk for another revision is refused.
    let pending = download(path.clone());
    let request = node.expect("artifact.get").await;
    node.answer(
        &request,
        serve(&request, &bytes[..10], bytes.len(), &"d".repeat(64)),
    )
    .await;
    assert_eq!(pending.await.unwrap().0, StatusCode::BAD_GATEWAY);

    // The node's answers: gone after retention, otherwise not available.
    let pending = download(path.clone());
    let request = node.expect("artifact.get").await;
    node.refuse(
        &request,
        "the artifact revision is gone: its retention ended",
    )
    .await;
    assert_eq!(pending.await.unwrap().0, StatusCode::GONE);
    let pending = download(path.clone());
    let request = node.expect("artifact.get").await;
    node.refuse(&request, "the artifact revision is not available")
        .await;
    assert_eq!(pending.await.unwrap().0, StatusCode::NOT_FOUND);

    // The generic command route does not carry artifact content.
    let (status, _) = common::call(
        &app,
        "POST",
        "/v1/nodes/node-a/commands",
        "demo-leader",
        Some(json!({"method": "artifact.get", "params": {
            "artifactId": "art-1", "sha256": sha256, "offset": 0, "maxBytes": 1
        }})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Another organization's operator scope does not reach this node.
    let (status, _) = common::call(
        &app,
        "GET",
        &format!("/v1/organizations/org-b/nodes/node-a/artifacts/art-1/{sha256}"),
        "demo-observer",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn catalog_assignments_and_deliveries_live_in_the_database() {
    use agentux_command::catalogs::{self, Assignment, Store};
    use agentux_command::definitions::Actor;
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let store = catalogs::Postgres::new(pool.clone());
    let now = chrono::Utc::now();
    let ana = Actor::of("oidc:ana");
    assert!(store.current("acme").await.unwrap().is_none());
    let section = json!({"node_policy": {"commands": {"run.start": "confirm"}}});
    let first = store
        .assign(Assignment::of(
            "acme",
            2,
            section.clone(),
            "published",
            &ana,
            now,
        ))
        .await
        .unwrap();
    assert_eq!(first.assignment, 1);
    let other = store
        .assign(Assignment::of("beta", 1, json!({}), "published", &ana, now))
        .await
        .unwrap();
    assert_eq!(other.assignment, 1, "numbered per organization");
    let back = store
        .assign(Assignment::of("acme", 1, json!({}), "rollback", &ana, now))
        .await
        .unwrap();
    assert_eq!(back.assignment, 2);
    let current = store.current("acme").await.unwrap().unwrap();
    assert_eq!(current, back);
    assert_eq!(current.content, catalogs::bundle("acme", 1, &json!({})));

    assert_eq!(store.begin("n1", &first, "c1", 0, now).await.unwrap(), 1);
    assert_eq!(store.begin("n1", &current, "c2", 7, now).await.unwrap(), 8);
    assert_eq!(store.begin("n1", &current, "c3", 0, now).await.unwrap(), 9);
    assert!(
        store
            .finish("acme", "n1", "c2", "applied", json!([]), None, now)
            .await
            .unwrap()
            .is_none(),
        "an answer to a replaced delivery changes nothing"
    );
    let failed = store
        .finish(
            "acme",
            "n1",
            "c3",
            "failed",
            json!([]),
            Some(json!({"code": "catalog_unavailable", "retryable": true})),
            now,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.apply_revision, 9);
    assert_eq!(failed.catalog_version, 1);
    assert_eq!(
        store
            .delivery("acme", "n1")
            .await
            .unwrap()
            .unwrap()
            .error
            .unwrap()["code"],
        "catalog_unavailable"
    );
    assert_eq!(store.deliveries("acme").await.unwrap().len(), 1);
    assert!(store.deliveries("beta").await.unwrap().is_empty());
}

#[tokio::test]
async fn a2a_tasks_live_in_the_database_beside_their_runs() {
    use agentux_command::a2a::{self, Store as _, TaskRecord};
    use agentux_command::definitions::Actor;
    use agentux_command::missions::{self, Run, Store as _};
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let runs = missions::Postgres::new(pool.clone());
    let tasks = a2a::Postgres::new(pool.clone());
    let base = chrono::Utc::now();
    let run = |id: &str, org: &str, status: &str, minutes: i64| Run {
        run_id: id.into(),
        organization_id: org.into(),
        definition_version: 1,
        mission_id: "fix".into(),
        workflow_id: "fix-v1".into(),
        status: status.into(),
        step: "implement".into(),
        input: missions::Input::default(),
        schedule_id: None,
        scheduled_for: None,
        steps: Default::default(),
        error: String::new(),
        waiting_reason: String::new(),
        waiting_requirements: None,
        run_at: None,
        created_by: Actor::of("a2a-agent"),
        created_at: base,
        updated_at: base + chrono::Duration::minutes(minutes),
        revision: 1,
    };
    let record = |task: &str, org: &str, run: &str, message: &str, context: &str| TaskRecord {
        organization_id: org.into(),
        task_id: task.into(),
        context_id: context.into(),
        run_id: run.into(),
        principal: "service-token:agent".into(),
        skill_id: "fix-bug".into(),
        message_id: message.into(),
        terminal_state: None,
        created_at: base,
        updated_at: base,
    };
    for r in [
        run("r1", "acme", missions::WAITING, 1),
        run("r2", "acme", missions::COMPLETED, 3),
        run("r3", "acme", missions::RUNNING, 2),
        run("rb", "beta", missions::RUNNING, 9),
    ] {
        assert!(runs.insert(&r).await.unwrap());
    }
    let first = tasks
        .insert(record("t1", "acme", "r1", "m1", "c1"))
        .await
        .unwrap();
    assert_eq!(first.task_id, "t1");
    let resend = tasks
        .insert(record("t1-again", "acme", "r1", "m1", "c1"))
        .await
        .unwrap();
    assert_eq!(resend.task_id, "t1", "a resent message is the same task");
    tasks
        .insert(record("t2", "acme", "r2", "m2", "c2"))
        .await
        .unwrap();
    tasks
        .insert(record("t3", "acme", "r3", "m3", "c1"))
        .await
        .unwrap();
    tasks
        .insert(record("tb", "beta", "rb", "m1", "c1"))
        .await
        .unwrap();

    // Newest run update first, joined with the run, kept to the organization.
    let listed = tasks.list("acme", None, &runs).await.unwrap();
    let order: Vec<&str> = listed.iter().map(|(t, _)| t.task_id.as_str()).collect();
    assert_eq!(order, ["t2", "t3", "t1"]);
    assert_eq!(listed[0].1.status, missions::COMPLETED);
    let in_context: Vec<String> = tasks
        .list("acme", Some("c1"), &runs)
        .await
        .unwrap()
        .into_iter()
        .map(|(t, _)| t.task_id)
        .collect();
    assert_eq!(in_context, ["t3", "t1"]);
    assert!(tasks.get("beta", "t1").await.unwrap().is_none());

    // A latched state stays; open tasks are those without one.
    tasks
        .latch("acme", "t2", a2a::COMPLETED, base)
        .await
        .unwrap();
    tasks.latch("acme", "t2", a2a::FAILED, base).await.unwrap();
    assert_eq!(
        tasks
            .get("acme", "t2")
            .await
            .unwrap()
            .unwrap()
            .terminal_state
            .as_deref(),
        Some(a2a::COMPLETED)
    );
    let open: Vec<String> = tasks
        .open("acme", "service-token:agent", &runs)
        .await
        .unwrap()
        .into_iter()
        .map(|(t, _)| t.task_id)
        .collect();
    assert_eq!(open.len(), 2);
    assert!(!open.contains(&"t2".to_string()));
}

#[tokio::test]
async fn cancelled_runs_with_a_delegation_to_check_are_found_again_after_a_restart() {
    use agentux_command::definitions::Actor;
    use agentux_command::missions::{self, Run, Store as _};
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let runs = missions::Postgres::new(pool.clone());
    let now = chrono::Utc::now();
    let run = |id: &str, status: &str, run_at: Option<chrono::DateTime<chrono::Utc>>| Run {
        run_id: id.into(),
        organization_id: "acme".into(),
        definition_version: 1,
        mission_id: "triage".into(),
        workflow_id: "triage-v1".into(),
        status: status.into(),
        step: "ask".into(),
        input: missions::Input::default(),
        schedule_id: None,
        scheduled_for: None,
        steps: Default::default(),
        error: String::new(),
        waiting_reason: String::new(),
        waiting_requirements: None,
        run_at,
        created_by: Actor::of("oidc:ana"),
        created_at: now,
        updated_at: now,
        revision: 1,
    };
    for r in [
        run("pending-cancel", missions::CANCELLED, Some(now)),
        run("settled", missions::CANCELLED, None),
        run("live", missions::RUNNING, Some(now)),
    ] {
        assert!(runs.insert(&r).await.unwrap());
    }
    let found: Vec<String> = runs
        .reconciling()
        .await
        .unwrap()
        .into_iter()
        .map(|r| r.run_id)
        .collect();
    assert_eq!(found, ["pending-cancel"]);
}

#[tokio::test]
async fn sonar_reports_and_their_unlocks_survive_in_the_database() {
    use agentux_command::sonar_reports::{self, PublishReportInput, SonarReportRecord, Store as _};
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let reports = sonar_reports::Postgres::new(pool.clone());
    let input = |target: &str| PublishReportInput {
        scanned_files: 3,
        generated_at: Some("2026-12-09T02:00:00Z".into()),
        findings: vec![json!({
            "findingId": "f-1",
            "severity": "high",
            "title": "RSA-2048",
            "target": target,
            "pqc": { "hndlRisk": "p0" }
        })],
        cbom: Some(json!({ "bomFormat": "CycloneDX" })),
    };
    let publish = |target: &str| SonarReportRecord::from_input("acme", "run-1", input(target));

    assert!(reports.get("acme", "run-1").await.unwrap().is_none());
    assert!(
        reports
            .unlock("acme", "run-1", &"0".repeat(64), "x".into())
            .await
            .unwrap()
            .is_none()
    );

    let kept = reports.put(publish("a.rs:1")).await.unwrap();
    assert!(!kept.unlocked);
    assert_eq!(
        (kept.posture_score, kept.pqc_readiness_score, kept.hndl_p0),
        (90, 85, 1)
    );

    // Only for the content the unlock was granted for.
    assert!(
        reports
            .unlock("acme", "run-1", &"0".repeat(64), "ref-0".into())
            .await
            .unwrap()
            .is_none()
    );
    let unlocked = reports
        .unlock("acme", "run-1", &kept.digest_sha256, "ref-1".into())
        .await
        .unwrap()
        .unwrap();
    assert!(unlocked.unlocked);
    assert!(unlocked.unlocked_at.is_some());
    // The first unlock stays.
    let again = reports
        .unlock("acme", "run-1", &kept.digest_sha256, "ref-2".into())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.unlock_ref.as_deref(), Some("ref-1"));
    assert_eq!(again.unlocked_at, unlocked.unlocked_at);

    // Read back as published, from another store on the same database.
    let read = sonar_reports::Postgres::new(pool.clone())
        .get("acme", "run-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.full_view(), again.full_view());
    assert!(reports.get("beta", "run-1").await.unwrap().is_none());

    // The same content keeps the unlock, other content clears it.
    assert!(reports.put(publish("a.rs:1")).await.unwrap().unlocked);
    let relocked = reports.put(publish("b.rs:2")).await.unwrap();
    assert!(!relocked.unlocked);
    assert!(relocked.unlock_ref.is_none() && relocked.unlocked_at.is_none());
}

/// A signed commandId first sent more than 24 hours ago is refused, also
/// after a restart: the record is in the database (agentux-protocol ADR
/// 0022).
#[tokio::test]
async fn a_signed_command_id_is_not_sent_again_after_the_resend_window() {
    use base64::Engine as _;
    let Some((_, pool, _, schema)) = store().await else {
        return;
    };
    let keys = agentux_command::keys::Keys::generate(chrono::Utc::now().date_naive()).unwrap();
    let signing = agentux_command::keys::Signing::from_secrets(
        &base64::engine::general_purpose::STANDARD.encode(&keys.signing_key),
        &base64::engine::general_purpose::STANDARD.encode(&keys.ca_certificate),
    )
    .unwrap();
    let handler = Handler::postgres(&url_with_schema(&schema))
        .await
        .unwrap()
        .with_demo_tokens(true)
        .with_node_tokens(parse_node_tokens("window-node=s3cret"))
        .with_command_keys(signing);
    let app = handler.router();
    let hello = json!({
        "jsonrpc": "2.0", "id": "hello", "method": "node.hello",
        "params": common::params("window-org", "window-node", json!({
            "capabilities": [auxp::signature::CAPABILITY],
            "agentuxVersion": "test", "supportedProtocolVersions": ["v1"]
        }))
    });
    let (status, response) =
        common::call(&app, "POST", "/v1/protocol/messages", "s3cret", Some(hello)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{response}");

    pool.get()
        .await
        .unwrap()
        .execute(
            "INSERT INTO node_command_first_sent (organization_id, node_id, command_id, first_sent_at)
             VALUES ('window-org', 'window-node', 'cmd-old', now() - interval '25 hours')",
            &[],
        )
        .await
        .unwrap();
    let command = |id: &str| json!({"method": "harness.list", "commandId": id, "params": {}});
    let (status, body) = common::call(
        &app,
        "POST",
        "/v1/nodes/window-node/commands",
        "demo-leader",
        Some(command("cmd-old")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // A new commandId is recorded, then goes to the node (not connected).
    let (status, body) = common::call(
        &app,
        "POST",
        "/v1/nodes/window-node/commands",
        "demo-leader",
        Some(command("cmd-new")),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let recorded: i64 = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT count(*) FROM node_command_first_sent WHERE command_id = 'cmd-new'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(recorded, 1);
}

#[tokio::test]
async fn a_nodes_certificate_record_survives_in_the_database() {
    use agentux_command::certificates::{Held, Pending, Record};
    use agentux_command::enroll::{self, Store as _};
    let Some((_, pool, ..)) = store().await else {
        return;
    };
    let store = enroll::Postgres::new(pool);
    assert_eq!(store.certificate_record("node-01").await.unwrap(), None);
    let now = chrono::DateTime::from_timestamp(chrono::Utc::now().timestamp(), 0).unwrap();
    let held = |serial: &str| Held {
        serial: serial.into(),
        issued_at: now,
        not_after: now + chrono::TimeDelta::days(30),
    };
    let first = Record::enrolled(held("aa"));
    store
        .set_certificate_record("node-01", &first, now)
        .await
        .unwrap();
    assert_eq!(
        store.certificate_record("node-01").await.unwrap(),
        Some(first.clone())
    );
    let renewed = first.renewed(
        Some(&held("aa")),
        held("bb"),
        Pending {
            request_sha256: "ff".repeat(32),
            certificate: "MIIB".into(),
            not_after: now + chrono::TimeDelta::days(30),
        },
        now,
    );
    store
        .set_certificate_record("node-01", &renewed, now)
        .await
        .unwrap();
    assert_eq!(
        store.certificate_record("node-01").await.unwrap(),
        Some(renewed)
    );
}
