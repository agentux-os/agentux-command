//! OpenBao phase 2: `*_FILE` secrets reload on atomic rename without restart.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use agentux_command::oidc::{Config, Oidc, RoleMap};
use agentux_command::outbox::{Sink, Webhook};
use agentux_command::server::Handler;
use axum::Router;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

mod common;

fn write_atomic(dir: &Path, name: &str, contents: &str) -> std::path::PathBuf {
    let mut tmp = tempfile::NamedTempFile::new_in(dir).unwrap();
    tmp.write_all(contents.as_bytes()).unwrap();
    tmp.as_file().sync_all().unwrap();
    let target = dir.join(name);
    tmp.persist(&target).unwrap();
    target
}

#[tokio::test]
async fn metrics_token_file_reloads_and_keeps_previous_on_invalid_update() {
    let dir = tempfile::tempdir().unwrap();
    let short = write_atomic(dir.path(), "short-token", "too-short\n");
    assert!(Handler::new().with_metrics_token_file(&short).is_err());

    let token_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let token_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let path = write_atomic(dir.path(), "metrics-token", &format!("{token_a}\n"));
    let app = Handler::new()
        .with_metrics_token_file(&path)
        .unwrap()
        .router();

    let (status, _) = common::call(&app, "GET", "/metrics", token_a, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = common::call(&app, "GET", "/metrics", token_b, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Atomic rename replaces the inode; next request picks up the new token.
    write_atomic(dir.path(), "metrics-token", &format!("{token_b}\n"));
    let (status, _) = common::call(&app, "GET", "/metrics", token_b, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = common::call(&app, "GET", "/metrics", token_a, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Invalid (too short) update keeps the previous valid token working.
    write_atomic(dir.path(), "metrics-token", "short\n");
    let (status, _) = common::call(&app, "GET", "/metrics", token_b, None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn node_tokens_file_supports_comments_and_reloads_on_rename() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_atomic(
        dir.path(),
        "node-tokens",
        "# static fallback tokens\n\nnode-1=tok-one-secret\nnode-2=tok-two-secret,node-3=tok-three-secret\n",
    );
    let app = Handler::new()
        .with_open_nodes(false)
        .with_node_tokens_file(&path)
        .unwrap()
        .router();

    let (status, _) = common::call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "tok-one-secret",
        Some(common::hello("acme", "node-1")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, _) = common::call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "tok-three-secret",
        Some(common::hello("acme", "node-3")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, _) = common::call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "wrong",
        Some(common::hello("acme", "node-1")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Rotate node-1's token atomically.
    write_atomic(dir.path(), "node-tokens", "node-1=tok-one-rotated\n");
    let (status, _) = common::call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "tok-one-rotated",
        Some(common::hello("acme", "node-1")),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, _) = common::call(
        &app,
        "POST",
        "/v1/protocol/messages",
        "tok-one-secret",
        Some(common::hello("acme", "node-1")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn webhook_reloads_events_token_file_without_restart() {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let captured = seen.clone();
    let app = Router::new().route(
        "/hook",
        post(move |headers: HeaderMap| {
            let captured = captured.clone();
            async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                captured.lock().unwrap().push(auth);
                StatusCode::NO_CONTENT
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let path = write_atomic(dir.path(), "events-token", "events-tok-1\n");
    let webhook = Webhook::with_token_file(&format!("http://{addr}/hook"), &path).unwrap();

    webhook.deliver(&json!({"eventId": "ev-1"})).await.unwrap();
    write_atomic(dir.path(), "events-token", "events-tok-2\n");
    webhook.deliver(&json!({"eventId": "ev-2"})).await.unwrap();

    server.abort();
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["Bearer events-tok-1", "Bearer events-tok-2"]
    );
}

struct MockOidc {
    issuer: String,
    key: String,
    jwk: Value,
    codes: HashMap<String, (String, String)>,
    seen_auth: Vec<String>,
}

type SharedOidc = Arc<Mutex<MockOidc>>;

fn rsa_key() -> (String, Value) {
    let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
    let pem = key
        .to_pkcs1_pem(rsa::pkcs8::LineEnding::LF)
        .unwrap()
        .to_string();
    let jwk = json!({
        "kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
        "n": URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()),
        "e": URL_SAFE_NO_PAD.encode(key.e().to_bytes_be()),
    });
    (pem, jwk)
}

async fn mock_discovery(State(p): State<SharedOidc>) -> Response {
    let issuer = p.lock().unwrap().issuer.clone();
    axum::Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
    }))
    .into_response()
}

async fn mock_jwks(State(p): State<SharedOidc>) -> Response {
    axum::Json(json!({"keys": [p.lock().unwrap().jwk.clone()]})).into_response()
}

async fn mock_authorize(
    State(p): State<SharedOidc>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let code = format!("code-{}", p.lock().unwrap().codes.len());
    p.lock().unwrap().codes.insert(
        code.clone(),
        (q["code_challenge"].clone(), q["nonce"].clone()),
    );
    Redirect::to(&format!(
        "{}?code={code}&state={}",
        q["redirect_uri"], q["state"]
    ))
    .into_response()
}

async fn mock_token(
    State(p): State<SharedOidc>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let auth = headers[header::AUTHORIZATION].to_str().unwrap().to_string();
    let mut p = p.lock().unwrap();
    p.seen_auth.push(auth);
    let (challenge, nonce) = p.codes.get(&form["code"]).cloned().unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes())),
        challenge
    );
    let now = chrono::Utc::now().timestamp();
    let claims = json!({
        "iss": p.issuer, "aud": "command", "sub": "user-1", "email": "ana@acme.org",
        "groups": ["leads"], "nonce": nonce, "iat": now, "exp": now + 300,
    });
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("k1".into());
    let id_token = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_pem(p.key.as_bytes()).unwrap(),
    )
    .unwrap();
    axum::Json(json!({"id_token": id_token, "access_token": "x", "token_type": "Bearer"}))
        .into_response()
}

fn query_param(url: &str, name: &str) -> String {
    url::Url::parse(url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == name)
        .unwrap()
        .1
        .into_owned()
}

#[tokio::test]
async fn oidc_reloads_client_secret_file_without_restart() {
    let (key, jwk) = rsa_key();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let provider: SharedOidc = Arc::new(Mutex::new(MockOidc {
        issuer: issuer.clone(),
        key,
        jwk,
        codes: HashMap::new(),
        seen_auth: Vec::new(),
    }));
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(mock_discovery))
        .route("/jwks", get(mock_jwks))
        .route("/authorize", get(mock_authorize))
        .route("/token", post(mock_token))
        .with_state(provider.clone());
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let path = write_atomic(dir.path(), "oidc-secret", "secret-one\n");
    let roles =
        RoleMap::parse(r#"{"groups": {"leads": {"acme": ["organization.read"]}}}"#).unwrap();
    let oidc = Oidc::with_client_secret_file(
        Config {
            issuer: issuer.clone(),
            client_id: "command".into(),
            client_secret: String::new(),
            redirect_url: "http://command.test/v1/auth/callback".into(),
            scopes: vec!["openid".into(), "groups".into()],
            groups_claim: "groups".into(),
            roles,
        },
        &path,
    )
    .unwrap();

    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    for expected_secret in ["secret-one", "secret-two"] {
        if expected_secret == "secret-two" {
            write_atomic(dir.path(), "oidc-secret", "secret-two\n");
        }
        let started = oidc.start("/").await.unwrap();
        let redirect = http
            .get(&started.url)
            .send()
            .await
            .unwrap()
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let code = query_param(&redirect, "code");
        let state = query_param(&redirect, "state");
        oidc.callback(&code, &state, &started.browser)
            .await
            .unwrap();
    }

    server.abort();
    assert_eq!(
        provider.lock().unwrap().seen_auth,
        vec![
            format!("Basic {}", STANDARD.encode("command:secret-one")),
            format!("Basic {}", STANDARD.encode("command:secret-two")),
        ]
    );
}
