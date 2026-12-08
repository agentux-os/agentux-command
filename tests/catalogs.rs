//! Organization catalogs on nodes (command#57, protocol ADR 0021) through
//! the API, with nodes played over their command connection: published with
//! the definition, delivered to the nodes that accepted the capability,
//! confirmed at a node, not sent again to a node that holds it, rolled
//! back as a newer revision, and kept to its organization.

mod common;

use std::time::Duration;

use agentux_command::auth::{ORGANIZATION_PUBLISH, ORGANIZATION_READ, TokenRequest};
use agentux_command::server::{Handler, parse_node_tokens};
use axum::http::StatusCode;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};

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

/// The next command Command writes to `socket`, if one comes soon.
async fn next_command(socket: &mut Socket) -> Option<Value> {
    loop {
        let frame = tokio::time::timeout(Duration::from_millis(1500), socket.next())
            .await
            .ok()??
            .ok()?;
        if let Message::Text(text) = frame {
            return serde_json::from_str(&text).ok();
        }
    }
}

async fn answer(socket: &mut Socket, command: &Value, reply: Value) {
    let mut response = json!({"jsonrpc": "2.0", "id": command["id"]});
    response
        .as_object_mut()
        .unwrap()
        .extend(reply.as_object().unwrap().clone());
    socket
        .send(Message::Text(response.to_string().into()))
        .await
        .unwrap();
}

fn hello(org: &str, node: &str, capabilities: &[&str], applied: Option<Value>) -> Value {
    let mut extra = json!({
        "capabilities": capabilities, "agentuxVersion": "0.9.0",
        "supportedProtocolVersions": ["v1"],
    });
    if let Some(applied) = applied {
        extra["appliedCatalog"] = applied;
    }
    json!({"jsonrpc": "2.0", "id": "h", "method": "node.hello", "params": params(org, node, extra)})
}

fn definition(org: &str, catalog: Value) -> Value {
    json!({
        "schema_version": "1.0",
        "organization": { "id": org, "name": "Acme Robotics" },
        "areas": [], "roles": [], "missions": [], "workflows": [], "gates": [],
        "agents": [], "nodes": [],
        "catalog": catalog,
    })
}

fn catalog(policy: &str) -> Value {
    json!({
        "tools": {"mcp": [{"name": "github", "command": "github-mcp-server",
            "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": {"secret": "GITHUB_TOKEN"}}}]},
        "node_policy": {"commands": {"run.start": policy}},
        "permissions": {"default": "ask"},
    })
}

async fn publish(app: &axum::Router, org: &str, document: Value) -> i64 {
    let (status, draft) = call(
        app,
        "POST",
        &format!("/v1/organizations/{org}/definitions"),
        "demo-leader",
        Some(document),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    let version = draft["definition_version"].as_i64().unwrap();
    let (status, published) = call(
        app,
        "POST",
        &format!("/v1/organizations/{org}/definitions/{version}/publish"),
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{published}");
    version
}

async fn catalog_status(app: &axum::Router, org: &str) -> Value {
    let (status, body) = call(
        app,
        "GET",
        &format!("/v1/organizations/{org}/catalog"),
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

fn node<'a>(status: &'a Value, id: &str) -> &'a Value {
    status["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["nodeId"] == id)
        .unwrap()
}

/// Waits until `id`'s status in `org` is `expected`.
async fn wait_status(app: &axum::Router, org: &str, id: &str, expected: &str) -> Value {
    for _ in 0..100 {
        let status = catalog_status(app, org).await;
        if node(&status, id)["status"] == expected {
            return status;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "{id} never became {expected}: {}",
        catalog_status(app, org).await
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_published_catalog_reaches_capable_nodes_once_and_rolls_back_as_a_newer_revision() {
    let handler =
        Handler::new().with_node_tokens(parse_node_tokens("node-1=t1,node-2=t2,node-b=tb"));
    let tokens = handler.service_tokens();
    let app = handler.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(axum::serve(listener, app.clone()).into_future());

    let capable = ["harness.list", "organization.catalog.v1"];
    for (org, node, token, caps) in [
        ("acme", "node-1", "t1", &capable[..]),
        ("acme", "node-2", "t2", &["harness.list"][..]),
        ("beta", "node-b", "tb", &capable[..]),
    ] {
        let (status, body) = call(
            &app,
            "POST",
            "/v1/protocol/messages",
            token,
            Some(hello(org, node, caps, None)),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    }
    let mut node1 = dial(&address, "node-1", "t1").await;
    let mut node2 = dial(&address, "node-2", "t2").await;
    let mut node_b = dial(&address, "node-b", "tb").await;
    assert!(
        next_command(&mut node1).await.is_none(),
        "nothing assigned yet"
    );

    // Operators may not hand-send catalog.apply around the assignment.
    let (status, _) = call(
        &app,
        "POST",
        "/v1/nodes/node-1/commands",
        "demo-leader",
        Some(json!({"method": "catalog.apply", "params": {}})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Publishing v1 sends it to the capable node, as the protocol's bundle.
    let v1 = publish(&app, "acme", definition("acme", catalog("confirm"))).await;
    let sent = next_command(&mut node1).await.expect("catalog.apply");
    assert_eq!(sent["method"], "catalog.apply");
    auxp::validate_with_capabilities(&sent, &["organization.catalog.v1"]).unwrap();
    let p = &sent["params"];
    assert_eq!(p["applyRevision"], 1);
    assert_eq!(p["catalogVersion"], v1);
    let content = p["content"].as_str().unwrap();
    assert_eq!(
        auxp::catalog::digest(content),
        p["sha256"].as_str().unwrap()
    );
    let bundle: Value = serde_json::from_str(content).unwrap();
    assert_eq!(bundle["nodePolicy"]["commands"]["run.start"], "confirm");
    assert_eq!(
        bundle["tools"]["mcp"][0]["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"],
        json!({"secret": "GITHUB_TOKEN"}),
        "secrets travel as references"
    );
    let v1_sha = p["sha256"].clone();
    answer(
        &mut node1,
        &sent,
        json!({"result": {"organizationId": "acme", "applyRevision": 1, "catalogVersion": v1,
            "sha256": v1_sha, "status": "applied", "conflicts": [{"section": "nodePolicy",
            "key": "run.start", "organization": "confirm", "local": "deny", "effective": "deny"}]}}),
    )
    .await;
    let status = wait_status(&app, "acme", "node-1", "applied").await;
    assert_eq!(status["current"]["catalogVersion"], v1);
    assert_eq!(
        node(&status, "node-1")["delivery"]["conflicts"][0]["local"],
        "deny",
        "the stricter local rule is visible"
    );
    assert_eq!(node(&status, "node-2")["status"], "unsupported");
    assert!(next_command(&mut node2).await.is_none());
    assert!(
        next_command(&mut node_b).await.is_none(),
        "another organization's node"
    );

    // A node that reconnects holding it is not sent it again.
    let applied_v1 = json!({"organizationId": "acme", "applyRevision": 1,
        "catalogVersion": v1, "sha256": v1_sha});
    drop(node1);
    call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "t1",
        Some(hello("acme", "node-1", &capable, Some(applied_v1))),
    )
    .await;
    let mut node1 = dial(&address, "node-1", "t1").await;
    assert!(next_command(&mut node1).await.is_none(), "idempotent");

    // Publishing without a catalog change assigns nothing.
    let mut same = definition("acme", catalog("confirm"));
    same["organization"]["name"] = json!("Acme Robotics Inc.");
    publish(&app, "acme", same).await;
    assert!(next_command(&mut node1).await.is_none());

    // v3 changes it; the node holds it for confirmation, then applies it.
    let v3 = publish(&app, "acme", definition("acme", catalog("deny"))).await;
    let sent = next_command(&mut node1).await.expect("v3");
    assert_eq!(sent["params"]["applyRevision"], 2);
    assert_eq!(sent["params"]["catalogVersion"], v3);
    answer(
        &mut node1,
        &sent,
        json!({"error": {"code": auxp::codes::HELD, "message": "awaiting_local_confirmation"}}),
    )
    .await;
    wait_status(&app, "acme", "node-1", "awaiting_confirmation").await;
    let completed = json!({"jsonrpc": "2.0", "method": "command.completed", "params": params(
        "acme", "node-1", json!({"eventId": "node-1-1", "sequence": 1,
            "commandId": sent["params"]["commandId"], "method": "catalog.apply",
            "confirmedBy": "local", "ok": true,
            "result": {"organizationId": "acme", "applyRevision": 2, "catalogVersion": v3,
                "sha256": sent["params"]["sha256"], "status": "applied", "conflicts": []}}))});
    let (status, body) = call(&app, "POST", "/v1/protocol/messages", "t1", Some(completed)).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    wait_status(&app, "acme", "node-1", "applied").await;

    // Rolling back to v1: a newer revision carrying v1's bundle.
    let (status, body) = call(
        &app,
        "POST",
        "/v1/organizations/acme/catalog/rollback",
        "demo-leader",
        Some(json!({"definitionVersion": v1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["current"]["reason"], "rollback");
    let sent = next_command(&mut node1).await.expect("rollback");
    assert_eq!(sent["params"]["applyRevision"], 3);
    assert_eq!(sent["params"]["catalogVersion"], v1);
    assert_eq!(sent["params"]["sha256"], v1_sha, "the same bundle as v1");
    answer(
        &mut node1,
        &sent,
        json!({"error": {"code": -32602, "message": "catalog_stale: x",
            "data": {"code": "catalog_stale", "applyRevision": 3, "retryable": false}}}),
    )
    .await;
    let status = wait_status(&app, "acme", "node-1", "failed").await;
    assert_eq!(
        node(&status, "node-1")["delivery"]["error"]["code"],
        "catalog_stale"
    );
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/catalog/rollback",
        "demo-leader",
        Some(json!({"definitionVersion": v1})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "already in force");

    // Every change is in the audit trail, with its nodes.
    let (_, events) = call(
        &app,
        "GET",
        "/v1/organizations/acme/events?limit=200",
        "demo-leader",
        None,
    )
    .await;
    let audit: Vec<&Value> = events["events"]
        .as_array()
        .unwrap_or_else(|| panic!("{events}"))
        .iter()
        .map(|logged| &logged["event"])
        .filter(|e| {
            e["eventType"]
                .as_str()
                .is_some_and(|t| t.starts_with("catalog."))
        })
        .collect();
    let assigned: Vec<&&Value> = audit
        .iter()
        .filter(|e| e["eventType"] == "catalog.assigned")
        .collect();
    assert_eq!(assigned.len(), 3, "{audit:?}");
    assert_eq!(assigned[0]["data"]["nodes"], json!(["node-1"]));
    assert_eq!(assigned[0]["data"]["unsupportedNodes"], json!(["node-2"]));
    assert!(audit.iter().any(|e| e["eventType"] == "catalog.delivery"
        && e["data"]["status"] == "failed"
        && e["data"]["code"] == "catalog_stale"));

    // Another organization's operator cannot see acme's catalog.
    let beta_operator = tokens
        .issue(
            TokenRequest {
                name: "beta".into(),
                organization_id: "beta".into(),
                capabilities: vec![ORGANIZATION_READ.into(), ORGANIZATION_PUBLISH.into()],
                ..TokenRequest::default()
            },
            Utc::now(),
        )
        .await
        .unwrap()
        .secret;
    let (status, _) = call(
        &app,
        "GET",
        "/v1/organizations/acme/catalog",
        &beta_operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let beta = catalog_status(&app, "beta").await;
    assert_eq!(beta["current"], Value::Null);
    assert_eq!(node(&beta, "node-b")["status"], "none");
}

#[tokio::test]
async fn a_catalog_the_protocol_refuses_does_not_publish() {
    let app = Handler::new().router();
    let selfish = definition(
        "acme",
        json!({"node_policy": {"commands": {"catalog.apply": "allow"}}}),
    );
    let (status, draft) = call(
        &app,
        "POST",
        "/v1/organizations/acme/definitions",
        "demo-leader",
        Some(selfish),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    assert!(
        draft["problems"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p.as_str().unwrap().contains("catalog.apply")),
        "{draft}"
    );
    let (status, _) = call(
        &app,
        "POST",
        "/v1/organizations/acme/definitions/1/publish",
        "demo-leader",
        None,
    )
    .await;
    assert_ne!(status, StatusCode::OK);
}
