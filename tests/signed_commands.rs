//! Signed commands (agentux-protocol ADR 0022) through the API, with nodes
//! played over their command connection: Command accepts
//! `command.signatures.v1` only when it holds its keys, signs every command
//! to a node that negotiated it, signs a resend again, leaves other nodes'
//! commands unsigned, and issues `auxe2_` tokens whose enrollment returns
//! the trust material.

mod common;

use std::time::Duration;

use agentux_command::keys::{Keys, Signing};
use agentux_command::server::{Handler, parse_node_tokens};
use auxp::signature::{CAPABILITY, DEFAULT_SKEW, Target, TrustMaterial, verify_command};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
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

async fn next_command(socket: &mut Socket) -> Value {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), socket.next())
            .await
            .expect("a command")
            .unwrap()
            .unwrap();
        if let Message::Text(text) = frame {
            return serde_json::from_str(&text).unwrap();
        }
    }
}

fn hello(org: &str, node: &str, capabilities: &[&str]) -> Value {
    let extra = json!({
        "capabilities": capabilities, "agentuxVersion": "0.9.0",
        "supportedProtocolVersions": ["v1"],
    });
    json!({"jsonrpc": "2.0", "id": "h", "method": "node.hello", "params": params(org, node, extra)})
}

fn keys() -> (Keys, Signing) {
    let keys = Keys::generate(chrono::Utc::now().date_naive()).unwrap();
    let signing = Signing::from_secrets(
        &STANDARD.encode(&keys.signing_key),
        &STANDARD.encode(&keys.ca_certificate),
    )
    .unwrap();
    (keys, signing)
}

/// The `node.keys` Command sends when a node that negotiated signatures
/// connects: signed, carrying the keys; answered as a node would.
async fn take_keys(socket: &mut Socket, trust: &TrustMaterial, node: &str, instance: &str) {
    let keys = next_command(socket).await;
    assert_eq!(keys["method"], "node.keys", "{keys}");
    verify(&keys, trust, node, instance);
    auxp::validate_with_capabilities(&keys, &[CAPABILITY]).unwrap();
    assert_eq!(keys["params"]["commandKeys"], json!(trust.command_keys));
    assert_eq!(
        keys["params"]["caCertificates"],
        json!(trust.ca_certificates)
    );
    socket
        .send(Message::Text(
            json!({"jsonrpc": "2.0", "id": keys["id"],
                   "result": {"trustAnchor": trust.anchor().unwrap(), "confirmed": false}})
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
}

fn verify(command: &Value, trust: &TrustMaterial, node: &str, instance: &str) {
    verify_command(
        command,
        &trust.command_keys,
        &Target {
            organization_id: "acme",
            node_id: node,
            command_instance_id: Some(instance),
        },
        jiff::Timestamp::now(),
        DEFAULT_SKEW,
    )
    .unwrap_or_else(|e| panic!("{e:?}: {command}"));
}

#[tokio::test]
async fn commands_to_nodes_that_negotiated_signatures_are_signed_and_resends_signed_again() {
    let (keys, signing) = keys();
    let handler = Handler::new()
        .with_node_tokens(parse_node_tokens("node-1=t1,node-2=t2"))
        .with_command_keys(signing);
    let instance = handler.instance_id().to_string();
    let app = handler.router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(axum::serve(listener, app.clone()).into_future());

    for (node, token, caps) in [
        ("node-1", "t1", &["harness.list", CAPABILITY][..]),
        ("node-2", "t2", &["harness.list"][..]),
    ] {
        let (status, body) = call(
            &app,
            "POST",
            "/v1/protocol/messages",
            token,
            Some(hello("acme", node, caps)),
        )
        .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        let accepted = &body["result"]["acceptedCapabilities"];
        assert_eq!(
            accepted.as_array().unwrap().contains(&json!(CAPABILITY)),
            node == "node-1",
            "{node}: {accepted}"
        );
    }
    let trust = keys.trust().unwrap();
    let send = |node: &'static str, command_id: &'static str| {
        let app = app.clone();
        tokio::spawn(async move {
            call(
                &app,
                "POST",
                &format!("/v1/nodes/{node}/commands"),
                "demo-leader",
                Some(json!({"method": "harness.list", "commandId": command_id, "params": {}})),
            )
            .await
        })
    };

    // The first transmission: signed for this node, this organization and
    // this Command. The node drops the connection before answering.
    let mut node1 = dial(&address, "node-1", "t1").await;
    take_keys(&mut node1, &trust, "node-1", &instance).await;
    let first = send("node-1", "cmd-signed-1");
    let sent = next_command(&mut node1).await;
    verify(&sent, &trust, "node-1", &instance);
    auxp::validate_with_capabilities(&sent, &[CAPABILITY]).unwrap();
    drop(node1);
    let (status, _) = first.await.unwrap();
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT, "the node went away");

    // The resend: the same commandId, signed again with a later occurredAt.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let mut node1 = dial(&address, "node-1", "t1").await;
    take_keys(&mut node1, &trust, "node-1", &instance).await;
    let again = send("node-1", "cmd-signed-1");
    let resent = next_command(&mut node1).await;
    verify(&resent, &trust, "node-1", &instance);
    assert_eq!(resent["params"]["commandId"], "cmd-signed-1");
    assert!(
        resent["params"]["occurredAt"].as_str() > sent["params"]["occurredAt"].as_str(),
        "{} then {}",
        sent["params"]["occurredAt"],
        resent["params"]["occurredAt"]
    );
    assert_ne!(resent["params"]["signature"], sent["params"]["signature"]);
    node1
        .send(Message::Text(
            json!({"jsonrpc": "2.0", "id": resent["id"], "result": {"harnesses": []}})
                .to_string()
                .into(),
        ))
        .await
        .unwrap();
    let (status, body) = again.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");

    // A node that did not negotiate it gets its commands as before.
    let mut node2 = dial(&address, "node-2", "t2").await;
    let _pending = send("node-2", "cmd-plain-1");
    let unsigned = next_command(&mut node2).await;
    assert!(unsigned["params"].get("signature").is_none(), "{unsigned}");
    assert!(unsigned["params"].get("expiresAt").is_none(), "{unsigned}");

    // Each key delivery is audited with the anchor the node answered.
    let (_, events) = call(
        &app,
        "GET",
        "/v1/organizations/acme/events?limit=200",
        "demo-leader",
        None,
    )
    .await;
    let deliveries: Vec<&Value> = events["events"]
        .as_array()
        .unwrap_or_else(|| panic!("{events}"))
        .iter()
        .map(|logged| &logged["event"])
        .filter(|e| e["eventType"] == "node.keys.delivery")
        .collect();
    assert_eq!(deliveries.len(), 2, "one per connection: {deliveries:?}");
    for delivery in deliveries {
        assert_eq!(delivery["data"]["status"], "applied", "{delivery}");
        assert_eq!(delivery["data"]["confirmed"], false);
    }

    // A node refusing a signature is noted. The Office shows each node's
    // trust and refusals.
    let refused = send("node-1", "cmd-signed-2");
    let sent = next_command(&mut node1).await;
    node1
        .send(Message::Text(
            json!({"jsonrpc": "2.0", "id": sent["id"],
                   "error": {"code": -32001, "message": auxp::signature::REASON_INVALID,
                             "data": {"reason": auxp::signature::REASON_INVALID}}})
            .to_string()
            .into(),
        ))
        .await
        .unwrap();
    refused.await.unwrap();
    let (status, projection) = call(
        &app,
        "GET",
        "/v1/office/projection?organizationId=acme",
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{projection}");
    let node = |id: &str| {
        projection["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("{id} in {projection}"))
    };
    let (one, two) = (node("node-1"), node("node-2"));
    assert_eq!(one["commandTrust"]["status"], "applied", "{one}");
    assert_eq!(one["commandTrust"]["confirmed"], false);
    assert_eq!(one["commandTrust"]["trustAnchor"], trust.anchor().unwrap());
    assert!(one["signatureRefusedAt"].is_string(), "{one}");
    assert!(two.get("commandTrust").is_none(), "{two}");
    assert!(two.get("signatureRefusedAt").is_none(), "{two}");
}

#[tokio::test]
async fn a_command_without_keys_neither_signs_nor_accepts_the_capability() {
    let app = Handler::new()
        .with_node_tokens(parse_node_tokens("node-1=t1"))
        .router();
    let (status, body) = call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "t1",
        Some(hello("acme", "node-1", &[CAPABILITY])),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(
        !body["result"]["acceptedCapabilities"]
            .as_array()
            .unwrap()
            .contains(&json!(CAPABILITY))
    );
}

#[tokio::test]
async fn enrollment_tokens_carry_the_anchor_and_enrollment_returns_the_trust_material() {
    let (keys, signing) = keys();
    let anchor = signing.anchor().to_string();
    let app = Handler::new()
        .with_open_nodes(false)
        .with_command_keys(signing)
        .router();
    // auxe1_ unless asked: nodes whose Core predates auxe2_ read only it.
    let issue = |extra: Value| {
        let app = app.clone();
        async move {
            let mut request = json!({"organizationId": "acme", "count": 1});
            request
                .as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            call(
                &app,
                "POST",
                "/v1/enrollment-tokens",
                "demo-leader",
                Some(request),
            )
            .await
        }
    };
    let (status, issued) = issue(json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let plain = issued["tokens"][0]["token"].as_str().unwrap().to_string();
    assert!(plain.starts_with("auxe1_"), "{plain}");
    let (status, _) = issue(json!({"tokenVersion": 3})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, issued) = issue(json!({"tokenVersion": 2})).await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let token = issued["tokens"][0]["token"].as_str().unwrap().to_string();
    assert!(token.starts_with("auxe2_"), "{token}");
    assert_eq!(
        auxp::enrollment::token_trust_anchor(&token),
        Some(anchor.as_str())
    );
    keys.check_token(&token).unwrap();

    // A token naming other keys is refused before it is used.
    let instance = auxp::enrollment::token_instance(&token)
        .unwrap()
        .to_string();
    let forged = auxp::enrollment::token_v2(&instance, &"d".repeat(64), &"a".repeat(64));
    let (status, _) = call(
        &app,
        "POST",
        "/v1/enroll",
        "",
        Some(json!({"token": forged})),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, body) = call(
        &app,
        "POST",
        "/v1/enroll",
        "",
        Some(json!({"token": token, "hostname": "box"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let enrolled: auxp::enrollment::Enrolled = serde_json::from_value(body).unwrap();
    enrolled.check_trust(&token).unwrap();
    assert_eq!(enrolled.trust.anchor().unwrap(), anchor);

    // An auxe1_ token enrolls too, and gets the material (trust on first
    // use at the node).
    let (status, body) = call(
        &app,
        "POST",
        "/v1/enroll",
        "",
        Some(json!({"token": plain, "hostname": "old"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["commandKeys"],
        json!(keys.trust().unwrap().command_keys)
    );
}

#[tokio::test]
async fn version_2_tokens_need_the_keys() {
    let app = Handler::new().router();
    let (status, body) = call(
        &app,
        "POST",
        "/v1/enrollment-tokens",
        "demo-leader",
        Some(json!({"organizationId": "acme", "tokenVersion": 2})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}
