//! A2A at Command's edge, inbound (command#71, agentux ADR 0025), through
//! the HTTP+JSON binding: off unless turned on; a card only for the
//! organization's callers; a message admitted as a mission run and answered
//! as a task of its own; resends, quotas, listing, cancellation, other
//! organizations and the audit trail.

mod common;

use agentux_command::a2a::Config;
use agentux_command::auth::{NODE_COMMAND, ORGANIZATION_READ, TokenRequest};
use agentux_command::server::Handler;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use serde_json::{Value, json};
use tower::ServiceExt;

use common::call;

/// An A2A request: bearer token, `A2A-Version: 1.0` unless `version` is
/// given (an empty one is left out), and the binding's media type.
async fn a2a(
    app: &Router,
    method: &str,
    path: &str,
    token: &str,
    version: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/a2a+json");
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    match version {
        None => request = request.header("a2a-version", "1.0"),
        Some("") => {}
        Some(v) => request = request.header("a2a-version", v),
    }
    let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    if status != StatusCode::NOT_FOUND {
        let kind = response
            .headers()
            .get("content-type")
            .map(|v| v.to_str().unwrap().to_string());
        assert_eq!(kind.as_deref(), Some("application/a2a+json"), "{path}");
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn message(id: &str, text: &str) -> Value {
    json!({"message": {"messageId": id, "role": "ROLE_USER", "parts": [{"text": text}]}})
}

fn definition(org: &str) -> Value {
    json!({
        "schema_version": "1.0",
        "organization": { "id": org, "name": "Acme Robotics" },
        "areas": [{ "id": "engineering", "name": "Engineering", "owner_role_id": "cto" }],
        "roles": [
            { "id": "cto", "name": "CTO", "principal_kind": "human", "permissions": ["organization.read", "approval.decide"] },
            { "id": "dev", "name": "Developer", "principal_kind": "agent", "permissions": ["run.read"] }
        ],
        "missions": [{ "id": "fix", "area_id": "engineering", "name": "Fix a bug", "owner_role_id": "cto" }],
        "workflows": [{ "id": "fix-v1", "mission_id": "fix", "steps": [
            { "id": "implement", "kind": "agent", "role_id": "dev", "next": [] }
        ]}],
        "gates": [], "agents": [], "nodes": [],
        "a2a": {"skills": [{
            "id": "fix-bug", "name": "Fix a bug", "description": "Fixes a reported bug in the app",
            "mission_id": "fix", "repository": "https://git.example.org/acme/private-app.git",
            "tags": ["bugs"], "examples": ["The login button does nothing"]
        }]}
    })
}

async fn publish(app: &Router, org: &str, document: Value) {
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
    let (status, body) = call(
        app,
        "POST",
        &format!("/v1/organizations/{org}/definitions/{version}/publish"),
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

async fn token(handler: &Handler, org: &str, capabilities: &[&str]) -> String {
    handler
        .service_tokens()
        .issue(
            TokenRequest {
                name: format!("{org}-agent"),
                organization_id: org.into(),
                capabilities: capabilities.iter().map(|c| c.to_string()).collect(),
                ..TokenRequest::default()
            },
            Utc::now(),
        )
        .await
        .unwrap()
        .secret
}

#[tokio::test]
async fn a2a_is_off_unless_an_operator_turns_it_on() {
    let app = Handler::new().router();
    publish(&app, "acme", definition("acme")).await;
    for path in ["/a2a/acme/.well-known/agent-card.json", "/a2a/acme/tasks"] {
        let (status, _) = call(&app, "GET", path, "demo-leader", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let (status, _) = call(
        &app,
        "POST",
        "/a2a/acme/message:send",
        "demo-leader",
        Some(message("m", "x")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn external_agents_start_published_missions_as_tasks_of_their_own() {
    let handler = Handler::new()
        .with_public_url("https://command.example.org")
        .with_a2a(Config {
            max_active_per_principal: 3,
        });
    let agent = token(&handler, "acme", &[NODE_COMMAND, ORGANIZATION_READ]).await;
    let reader = token(&handler, "acme", &[ORGANIZATION_READ]).await;
    let other = token(&handler, "beta", &[NODE_COMMAND, ORGANIZATION_READ]).await;
    let app = handler.router();
    let card_path = "/a2a/acme/.well-known/agent-card.json";
    let send = "/a2a/acme/message:send";

    // Nothing is offered before a definition lists skills.
    let (status, _) = a2a(&app, "GET", card_path, &agent, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    publish(&app, "acme", definition("acme")).await;

    // The card: for the organization's callers only, without what stays inside.
    let (status, card) = a2a(&app, "GET", card_path, &reader, Some(""), None).await;
    assert_eq!(status, StatusCode::OK, "{card}");
    assert_eq!(
        card["supportedInterfaces"][0]["url"],
        "https://command.example.org/a2a/acme"
    );
    assert_eq!(card["supportedInterfaces"][0]["protocolVersion"], "1.0");
    assert_eq!(card["capabilities"]["streaming"], false);
    assert_eq!(card["skills"][0]["id"], "fix-bug");
    assert!(!card.to_string().contains("private-app"), "{card}");
    let (status, _) = a2a(&app, "GET", card_path, "", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "no public card");
    let (status, _) = a2a(&app, "GET", card_path, &other, None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Version 1.0 only.
    let (status, refused) = a2a(
        &app,
        "POST",
        send,
        &agent,
        Some(""),
        Some(message("m0", "x")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused["error"]["details"][0]["reason"],
        "VERSION_NOT_SUPPORTED"
    );

    // A message is admitted as a run of the skill's mission.
    let first = message("m1", "The login button does nothing");
    let (status, sent) = a2a(&app, "POST", send, &agent, None, Some(first.clone())).await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let task = &sent["task"];
    let task_id = task["id"].as_str().unwrap().to_string();
    assert!(task_id.starts_with("task-"));
    assert!(task["contextId"].as_str().unwrap().starts_with("ctx-"));
    assert_eq!(
        task["status"]["state"], "TASK_STATE_SUBMITTED",
        "no node yet: queued"
    );
    let runs = |app: Router| async move {
        let (_, body) = call(
            &app,
            "GET",
            "/v1/organizations/acme/runs",
            "demo-leader",
            None,
        )
        .await;
        body["runs"].as_array().unwrap().clone()
    };
    let listed = runs(app.clone()).await;
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0]["runId"], task_id, "the task's id is its own");
    assert_eq!(listed[0]["missionId"], "fix");
    assert_eq!(
        listed[0]["input"]["prompt"],
        "The login button does nothing"
    );
    assert_eq!(
        listed[0]["input"]["repository"],
        "https://git.example.org/acme/private-app.git"
    );

    // The same message again is the same task, not another run.
    let (status, again) = a2a(&app, "POST", send, &agent, None, Some(first)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["task"]["id"], task_id);
    assert_eq!(runs(app.clone()).await.len(), 1);

    // What is refused before admission creates nothing.
    let (status, _) = a2a(&app, "POST", send, &reader, None, Some(message("m2", "x"))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "reading is not starting");
    let (status, _) = a2a(&app, "POST", send, &other, None, Some(message("m2", "x"))).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "another organization's agent"
    );
    let mut follow_up = message("m3", "and also");
    follow_up["message"]["taskId"] = json!(task_id);
    let (status, refused) = a2a(&app, "POST", send, &agent, None, Some(follow_up)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refused["error"]["details"][0]["reason"],
        "UNSUPPORTED_OPERATION"
    );
    let file = json!({"message": {"messageId": "m4", "role": "ROLE_USER",
        "parts": [{"url": "https://evil.example/x"}]}});
    let (_, refused) = a2a(&app, "POST", send, &agent, None, Some(file)).await;
    assert_eq!(
        refused["error"]["details"][0]["reason"],
        "CONTENT_TYPE_NOT_SUPPORTED"
    );
    let mut unknown = message("m5", "x");
    unknown["message"]["metadata"] = json!({"skillId": "deploy-prod"});
    let (status, _) = a2a(&app, "POST", send, &agent, None, Some(unknown)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(runs(app.clone()).await.len(), 1, "nothing else started");

    // Reading a task: in its organization only.
    let path = format!("/a2a/acme/tasks/{task_id}");
    let (status, got) = a2a(&app, "GET", &path, &reader, None, None).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["id"], task_id);
    assert_eq!(got["metadata"]["skillId"], "fix-bug");
    let (status, _) = a2a(&app, "GET", &path, &other, None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let elsewhere = format!("/a2a/beta/tasks/{task_id}");
    let (status, missing) = a2a(&app, "GET", &elsewhere, &other, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    assert_eq!(missing["error"]["details"][0]["reason"], "TASK_NOT_FOUND");

    // More tasks, one in a context of the caller's; then the quota.
    let mut in_context = message("m6", "Second bug");
    in_context["message"]["contextId"] = json!("support-ticket-42");
    let (status, second) = a2a(&app, "POST", send, &agent, None, Some(in_context)).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_eq!(second["task"]["contextId"], "support-ticket-42");
    let (status, _) = a2a(
        &app,
        "POST",
        send,
        &agent,
        None,
        Some(message("m7", "Third bug")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let fourth = message("m8", "Fourth");
    let (status, limited) = a2a(&app, "POST", send, &agent, None, Some(fourth.clone())).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{limited}");

    // Listing: newest status first, a page at a time, filters narrow it.
    let (status, page) = a2a(
        &app,
        "GET",
        "/a2a/acme/tasks?pageSize=2",
        &reader,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(page["totalSize"], 3);
    assert_eq!(page["pageSize"], 2);
    assert_eq!(page["tasks"].as_array().unwrap().len(), 2);
    assert!(page["tasks"][0].get("artifacts").is_none());
    let next = page["nextPageToken"].as_str().unwrap();
    assert!(!next.is_empty());
    let (_, last) = a2a(
        &app,
        "GET",
        &format!("/a2a/acme/tasks?pageSize=2&pageToken={next}"),
        &reader,
        None,
        None,
    )
    .await;
    assert_eq!(last["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(last["nextPageToken"], "");
    let mut seen: Vec<String> = page["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .chain(last["tasks"].as_array().unwrap())
        .map(|t| t["id"].as_str().unwrap().to_string())
        .collect();
    seen.sort();
    seen.dedup();
    assert_eq!(seen.len(), 3, "every task once");
    let (_, narrowed) = a2a(
        &app,
        "GET",
        "/a2a/acme/tasks?contextId=support-ticket-42",
        &reader,
        None,
        None,
    )
    .await;
    assert_eq!(narrowed["totalSize"], 1);
    let (_, none) = a2a(
        &app,
        "GET",
        "/a2a/acme/tasks?status=TASK_STATE_COMPLETED",
        &reader,
        None,
        None,
    )
    .await;
    assert_eq!(none["totalSize"], 0);
    let (status, _) = a2a(
        &app,
        "GET",
        "/a2a/acme/tasks?pageSize=101",
        &reader,
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, theirs) = a2a(&app, "GET", "/a2a/beta/tasks", &other, None, None).await;
    assert_eq!(
        theirs["totalSize"], 0,
        "another organization sees none of these"
    );

    // Cancelling: the run is cancelled, the task says so and stays so.
    let cancel = format!("/a2a/acme/tasks/{task_id}:cancel");
    let (status, _) = a2a(&app, "POST", &cancel, &reader, None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, cancelled) = a2a(&app, "POST", &cancel, &agent, None, None).await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["status"]["state"], "TASK_STATE_CANCELED");
    let (status, again) = a2a(&app, "POST", &cancel, &agent, None, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        again["error"]["details"][0]["reason"],
        "TASK_NOT_CANCELABLE"
    );
    assert!(
        runs(app.clone())
            .await
            .iter()
            .any(|r| r["status"] == "cancelled")
    );
    // A finished task frees room under the quota.
    let (status, _) = a2a(&app, "POST", send, &agent, None, Some(fourth)).await;
    assert_eq!(status, StatusCode::OK);

    // The audit trail: who submitted, cancelled or was refused, never the text.
    let (_, events) = call(
        &app,
        "GET",
        "/v1/organizations/acme/events?limit=500",
        "demo-leader",
        None,
    )
    .await;
    let audit: Vec<&Value> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| &e["event"])
        .filter(|e| {
            e["eventType"]
                .as_str()
                .is_some_and(|t| t.starts_with("a2a."))
        })
        .collect();
    let count = |kind: &str| audit.iter().filter(|e| e["eventType"] == kind).count();
    assert_eq!(count("a2a.task.submitted"), 4, "{audit:?}");
    assert_eq!(count("a2a.task.cancel_requested"), 1);
    assert!(count("a2a.request.denied") >= 2);
    assert!(
        !format!("{audit:?}").contains("login button"),
        "no prompt in the audit trail"
    );
}

#[tokio::test]
async fn a2a_takes_bearer_credentials_only_and_bounded_requests() {
    let handler = Handler::new().with_a2a(Config::default());
    let agent = token(&handler, "acme", &[NODE_COMMAND, ORGANIZATION_READ]).await;
    let app = handler.router();
    publish(&app, "acme", definition("acme")).await;
    // A cookie is never an A2A credential, even one that would sign in a
    // browser: no page can act for the signed-in operator.
    let request = Request::builder()
        .method("GET")
        .uri("/a2a/acme/tasks")
        .header("a2a-version", "1.0")
        .header("cookie", format!("agentux_session={agent}"))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    // A bounded size, and the binding's media type.
    let big = message("big", &"x".repeat(70 * 1024));
    let (status, _) = a2a(
        &app,
        "POST",
        "/a2a/acme/message:send",
        &agent,
        None,
        Some(big),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let request = Request::builder()
        .method("POST")
        .uri("/a2a/acme/message:send")
        .header("a2a-version", "1.0")
        .header("authorization", format!("Bearer {agent}"))
        .header("content-type", "text/plain")
        .body(Body::from(message("m", "x").to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
}
