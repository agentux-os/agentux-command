//! `POST /v1/organizations/{org}/intake/draft` (agentux ADR 0028, option 1;
//! agentux#55): enforces caller capability, designated nodes, rate limits,
//! response validation, and audit logging without recording goal text.

mod common;

use std::time::Duration;

use agentux_command::auth::{
    AUDIT_READ, NODE_COMMAND, ORGANIZATION_EDIT, ORGANIZATION_PUBLISH, TokenRequest,
};
use agentux_command::server::{Handler, parse_node_tokens};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
use tower::ServiceExt;

use common::{call, params};

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn dial(address: &str, node: &str, token: &str) -> Socket {
    let mut request = format!("ws://{address}/v1/protocol/connect?nodeId={node}")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    tokio_tungstenite::connect_async(request).await.unwrap().0
}

fn hello(org: &str, node: &str, capabilities: &[&str]) -> Value {
    let extra = json!({
        "occurredAt": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "capabilities": capabilities,
        "agentuxVersion": "0.5.9",
        "supportedProtocolVersions": ["v1"],
    });
    json!({"jsonrpc": "2.0", "id": "h", "method": "node.hello", "params": params(org, node, extra)})
}

fn definition(drafting_nodes: Value) -> Value {
    json!({
        "schema_version": "1.0",
        "organization": {
            "id": "acme",
            "name": "Acme",
            "intake": {
                "drafting_nodes": drafting_nodes,
                "repositories": ["https://git.example.org/acme/app.git"]
            }
        },
        "areas": [{"id": "eng", "name": "Engineering"}],
        "roles": [{"id": "dev", "name": "Developer", "principal_kind": "agent", "permissions": ["run.read"]}],
        "missions": [{"id": "fix-bug", "area_id": "eng", "name": "Fix a reported bug", "owner_role_id": "dev", "success_criteria": ["tests_green"]}],
        "workflows": [{"id": "w1", "mission_id": "fix-bug", "steps": [{"id": "s1", "kind": "agent", "role_id": "dev", "next": []}]}],
        "gates": [],
        "agents": [],
        "nodes": [
            {"id": "drafter-1", "kind": "workstation", "trust": "registered"},
            {"id": "worker-2", "kind": "workstation", "trust": "registered"}
        ]
    })
}

async fn publish_definition(app: &axum::Router, token: &str, doc: Value) {
    let (status, created) = call(
        app,
        "POST",
        "/v1/organizations/acme/definitions",
        token,
        Some(doc),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let version = created["definition_version"].as_i64().unwrap();
    let (status, published) = call(
        app,
        "POST",
        &format!("/v1/organizations/acme/definitions/{version}/publish"),
        token,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{published}");
}

#[tokio::test]
async fn intake_draft_routes_only_to_designated_node_rate_limits_and_audits_without_goal() {
    let handler = Handler::new()
        .with_open_nodes(false)
        .with_node_tokens(parse_node_tokens("drafter-1=t1,worker-2=t2"))
        .with_intake_rate_limits(2, 10);
    let tokens = handler.service_tokens();
    let admin = tokens
        .issue(
            TokenRequest {
                name: "admin".into(),
                organization_id: "acme".into(),
                capabilities: vec![
                    ORGANIZATION_EDIT.into(),
                    ORGANIZATION_PUBLISH.into(),
                    NODE_COMMAND.into(),
                    AUDIT_READ.into(),
                ],
                ..TokenRequest::default()
            },
            Utc::now(),
        )
        .await
        .unwrap()
        .secret;
    let viewer = tokens
        .issue(
            TokenRequest {
                name: "viewer".into(),
                organization_id: "acme".into(),
                capabilities: vec![AUDIT_READ.into()],
                ..TokenRequest::default()
            },
            Utc::now(),
        )
        .await
        .unwrap()
        .secret;
    let app = handler.router();

    // 1. Caller without node.command gets 403.
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/intake/draft",
        &viewer,
        Some(json!({"goal": "Fix login"})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn({
        let app = app.clone();
        async move { axum::serve(listener, app).await.unwrap() }
    });

    // Connect ONLY undesignated worker-2 first.
    let (status, _) = call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "t2",
        Some(hello("acme", "worker-2", &[auxp::intake::CAPABILITY])),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let _worker_ws = dial(&addr.to_string(), "worker-2", "t2").await;

    // Publish definition designating only drafter-1.
    publish_definition(&app, &admin, definition(json!(["drafter-1"]))).await;

    // 2. With only worker-2 online, drafting returns 503 and never touches worker-2.
    let secret_goal = "secret-goal-marker-xyz";
    let (status, body) = call(
        &app,
        "POST",
        "/v1/organizations/acme/intake/draft",
        &admin,
        Some(json!({"goal": secret_goal})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");

    // Connect designated drafter-1 and answer the command.
    let (status, _) = call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "t1",
        Some(hello("acme", "drafter-1", &[auxp::intake::CAPABILITY])),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let mut drafter_ws = dial(&addr.to_string(), "drafter-1", "t1").await;

    let responder = tokio::spawn(async move {
        let frame = tokio::time::timeout(Duration::from_secs(5), drafter_ws.next())
            .await
            .expect("intake.draft command")
            .unwrap()
            .unwrap();
        let Message::Text(text) = frame else {
            panic!("expected text frame");
        };
        let req: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(req["method"], auxp::intake::METHOD);
        assert_eq!(req["params"]["goal"], "secret-goal-marker-xyz");
        drafter_ws
            .send(Message::Text(
                json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": {
                        "status": "drafted",
                        "harness": "codex",
                        "draft": {
                            "missionId": "fix-bug",
                            "prompt": "Fix the sign-in bug",
                            "repository": "https://git.example.org/acme/app.git",
                            "title": "Fix sign-in",
                            "nodeId": "drafter-1"
                        }
                    }
                })
                .to_string()
                .into(),
            ))
            .await
            .unwrap();
    });

    // Wait briefly for the WebSocket upgrade handler to register drafter-1.
    tokio::time::sleep(Duration::from_millis(50)).await;

    // 3. Second request (within limit=2) succeeds with drafted proposal.
    let (status, drafted) = call(
        &app,
        "POST",
        "/v1/organizations/acme/intake/draft",
        &admin,
        Some(json!({"goal": secret_goal})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{drafted}");
    responder.await.unwrap();
    assert_eq!(drafted["nodeId"], "drafter-1");
    assert_eq!(drafted["status"], "drafted");
    assert_eq!(drafted["draft"]["missionId"], "fix-bug");

    // 4. Third request hits per-operator limit=2 -> 429.
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/intake/draft",
        &admin,
        Some(json!({"goal": secret_goal})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

    // 5. Audit export records intake.draft outcomes and NEVER contains goal text.
    let audit_response = app
        .clone()
        .oneshot(
            Request::get("/v1/organizations/acme/audit/export")
                .header("authorization", format!("Bearer {admin}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_response.status(), StatusCode::OK);
    let audit_text = String::from_utf8(
        audit_response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(audit_text.contains("\"intake.draft\""), "{audit_text}");
    assert!(audit_text.contains("\"drafted\""), "{audit_text}");
    assert!(audit_text.contains("\"rate_limited\""), "{audit_text}");
    assert!(
        !audit_text.contains(secret_goal),
        "goal text leaked into audit export: {audit_text}"
    );

    server.abort();
}
