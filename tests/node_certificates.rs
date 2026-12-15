//! Node certificates (agentux ADR 0031, agentux-protocol ADR 0023) over
//! Command's own TLS: a node enrolls with a certificate request, connects
//! with the certificate instead of its bearer credential, renews it, and is
//! refused with a certificate that is not its current one, that names
//! another node, or after it was revoked. A node enrolled before gets its
//! first certificate with its bearer credential.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use agentux_command::keys::{Keys, NodeCa, Signing};
use agentux_command::server::Handler;
use agentux_command::tls::{Peer, ReloadingCert, TlsListener, server_config_with_nodes};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

use common::{call, params};

/// A node's key and, once issued, its certificate.
struct NodeKey {
    key: rcgen::KeyPair,
    certificate: Option<Vec<u8>>,
}

impl NodeKey {
    fn new() -> Self {
        Self {
            key: rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap(),
            certificate: None,
        }
    }

    /// A certificate request for this key, base64url.
    fn request(&self) -> String {
        let params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        URL_SAFE_NO_PAD.encode(params.serialize_request(&self.key).unwrap().der())
    }

    fn take(&mut self, answer: &Value) {
        let certificate = answer["certificate"]
            .as_str()
            .unwrap_or_else(|| panic!("a certificate in {answer}"));
        self.certificate = Some(URL_SAFE_NO_PAD.decode(certificate).unwrap());
    }
}

/// Command over TLS, asking clients for node certificates.
struct Server {
    address: SocketAddr,
    server_certificate: CertificateDer<'static>,
    app: axum::Router,
    _dir: tempfile::TempDir,
}

async fn start() -> Server {
    let keys = Keys::generate(chrono::Utc::now().date_naive()).unwrap();
    let signing = Signing::from_secrets(
        &STANDARD.encode(&keys.signing_key),
        &STANDARD.encode(&keys.ca_certificate),
    )
    .unwrap();
    let ca = NodeCa::from_secrets(
        &STANDARD.encode(&keys.ca_key),
        &STANDARD.encode(&keys.ca_certificate),
    )
    .unwrap();
    let app = Handler::new()
        .with_open_nodes(false)
        .with_command_keys(signing)
        .with_node_ca(ca)
        .router();
    let dir = tempfile::tempdir().unwrap();
    let server = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.path().join("cert.pem"), server.cert.pem()).unwrap();
    std::fs::write(
        dir.path().join("key.pem"),
        server.signing_key.serialize_pem(),
    )
    .unwrap();
    let cert = Arc::new(
        ReloadingCert::load(dir.path().join("cert.pem"), dir.path().join("key.pem")).unwrap(),
    );
    let config = server_config_with_nodes(cert, &keys.ca_certificate).unwrap();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = tcp.local_addr().unwrap();
    let served = app.clone();
    tokio::spawn(async move {
        axum::serve(
            TlsListener::new(tcp, config),
            served.into_make_service_with_connect_info::<Peer>(),
        )
        .await
        .unwrap();
    });
    Server {
        address,
        server_certificate: CertificateDer::from(server.cert.der().to_vec()),
        app,
        _dir: dir,
    }
}

impl Server {
    /// POSTs `body` to `path` over TLS, with `node`'s certificate when it
    /// has one, and `bearer` when not empty: the status and the JSON body.
    async fn post(
        &self,
        path: &str,
        node: Option<&NodeKey>,
        bearer: &str,
        body: &Value,
    ) -> (u16, Value) {
        let mut roots = RootCertStore::empty();
        roots.add(self.server_certificate.clone()).unwrap();
        let builder = ClientConfig::builder_with_provider(agentux_command::tls::provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots);
        let config = match node.and_then(|n| n.certificate.as_ref().map(|c| (n, c))) {
            Some((node, certificate)) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from(certificate.clone())],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(node.key.serialize_der())),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        let tcp = TcpStream::connect(self.address).await.unwrap();
        let mut tls = TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let body = body.to_string();
        let authorization = if bearer.is_empty() {
            String::new()
        } else {
            format!("Authorization: Bearer {bearer}\r\n")
        };
        tls.write_all(
            format!(
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\n{authorization}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        let _ = tls.read_to_end(&mut response).await;
        let response = String::from_utf8_lossy(&response);
        let status = response[9..12].parse().unwrap();
        let (_, rest) = response.split_once("\r\n\r\n").unwrap_or_default();
        // The JSON body, whether chunked or not.
        let json = rest
            .find('{')
            .and_then(|start| rest.rfind('}').map(|end| &rest[start..=end]))
            .unwrap_or("null");
        (status, serde_json::from_str(json).unwrap_or(Value::Null))
    }

    async fn token(&self) -> String {
        let (status, issued) = call(
            &self.app,
            "POST",
            "/v1/enrollment-tokens",
            "demo-leader",
            Some(json!({"organizationId": "acme", "count": 1})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{issued}");
        issued["tokens"][0]["token"].as_str().unwrap().to_string()
    }

    async fn hello(&self, node: &str, key: Option<&NodeKey>, bearer: &str) -> (u16, Value) {
        let hello = json!({"jsonrpc": "2.0", "id": "h", "method": "node.hello", "params": params("acme", node, json!({
            "capabilities": ["harness.list", auxp::certificate::CAPABILITY],
            "agentuxVersion": "0.9.0", "supportedProtocolVersions": ["v1"],
        }))});
        self.post("/v1/protocol/messages", key, bearer, &hello)
            .await
    }

    async fn renew(&self, node: &str, key: Option<&NodeKey>, bearer: &str, request: &str) -> Value {
        let renew = json!({"jsonrpc": "2.0", "id": "r", "method": auxp::certificate::RENEW,
            "params": params("acme", node, json!({"certificateRequest": request}))});
        let (status, body) = self
            .post("/v1/protocol/messages", key, bearer, &renew)
            .await;
        assert_eq!(status, 200, "{body}");
        body
    }
}

#[tokio::test]
async fn a_node_enrolls_connects_and_renews_with_its_certificate() {
    let server = start().await;
    let token = server.token().await;
    let mut first = NodeKey::new();

    // A request that does not verify refuses the enrollment, and the token
    // stays good.
    let (status, body) = server
        .post(
            "/v1/enroll",
            None,
            "",
            &json!({"token": token, "hostname": "node-01", "certificateRequest": "AAAA"}),
        )
        .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], auxp::certificate::REASON_REQUEST_INVALID);
    let (status, enrolled) = server
        .post(
            "/v1/enroll",
            None,
            "",
            &json!({"token": token, "hostname": "node-01", "certificateRequest": first.request()}),
        )
        .await;
    assert_eq!(status, 200, "{enrolled}");
    let node = enrolled["nodeId"].as_str().unwrap().to_string();
    let secret = enrolled["nodeSecret"].as_str().unwrap().to_string();
    assert!(enrolled["certificateNotAfter"].is_string(), "{enrolled}");
    first.take(&enrolled);

    // The certificate alone authenticates, and the capability is accepted.
    let (status, body) = server.hello(&node, Some(&first), "").await;
    assert_eq!(status, 202, "{body}");
    assert!(
        body["result"]["acceptedCapabilities"]
            .as_array()
            .unwrap()
            .contains(&json!(auxp::certificate::CAPABILITY)),
        "{body}"
    );
    // Not for another node.
    let (status, _) = server.hello("node-02", Some(&first), "").await;
    assert_eq!(status, 401);

    // Renewal: a new key, and a retry of the same request gets the same
    // certificate.
    let mut second = NodeKey::new();
    let request = second.request();
    let renewed = server.renew(&node, Some(&first), "", &request).await;
    second.take(&renewed["result"]);
    let again = server.renew(&node, Some(&first), "", &request).await;
    assert_eq!(again["result"], renewed["result"]);
    // The previous certificate still connects while the renewal completes;
    // once the node connects with the new one, it no longer does.
    let (status, _) = server.hello(&node, Some(&first), "").await;
    assert_eq!(status, 202);
    let (status, _) = server.hello(&node, Some(&second), "").await;
    assert_eq!(status, 202);
    let (status, _) = server.hello(&node, Some(&first), "").await;
    assert_eq!(status, 401, "replaced");

    // The previous certificate asking for another request is a stolen
    // key's: refused and audited.
    let mut third = NodeKey::new();
    let renewed = server
        .renew(&node, Some(&second), "", &third.request())
        .await;
    third.take(&renewed["result"]);
    let stolen = server
        .renew(&node, Some(&second), "", &NodeKey::new().request())
        .await;
    assert_eq!(
        stolen["error"]["data"]["reason"],
        auxp::certificate::REASON_RENEWAL_REFUSED,
        "{stolen}"
    );
    let (_, events) = call(
        &server.app,
        "GET",
        "/v1/organizations/acme/events?limit=200",
        "demo-leader",
        None,
    )
    .await;
    let types: Vec<&str> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["event"]["eventType"].as_str())
        .collect();
    assert!(types.contains(&"node.certificate.refused"), "{types:?}");
    assert_eq!(
        types
            .iter()
            .filter(|t| **t == "node.certificate.issued")
            .count(),
        3,
        "enrollment and two renewals: {types:?}"
    );

    // The bearer credential still works during the migration.
    let (status, _) = server.hello(&node, None, &secret).await;
    assert_eq!(status, 202);

    // Revoked: its certificate is refused at once.
    let (status, body) = call(
        &server.app,
        "POST",
        &format!("/v1/nodes/{node}/revoke"),
        "demo-leader",
        Some(json!({})),
    )
    .await;
    assert!(status.is_success(), "{body}");
    let (status, _) = server.hello(&node, Some(&third), "").await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn a_node_enrolled_before_gets_its_first_certificate_with_its_bearer_credential() {
    let server = start().await;
    let token = server.token().await;
    let (status, enrolled) = server
        .post(
            "/v1/enroll",
            None,
            "",
            &json!({"token": token, "hostname": "old-node"}),
        )
        .await;
    assert_eq!(status, 200, "{enrolled}");
    assert!(enrolled.get("certificate").is_none(), "{enrolled}");
    let node = enrolled["nodeId"].as_str().unwrap().to_string();
    let secret = enrolled["nodeSecret"].as_str().unwrap().to_string();

    // Before it negotiated the capability, no certificate.
    let mut key = NodeKey::new();
    let early = server.renew(&node, None, &secret, &key.request()).await;
    assert_eq!(
        early["error"]["data"]["reason"],
        auxp::certificate::REASON_RENEWAL_REFUSED,
        "{early}"
    );

    let (status, body) = server.hello(&node, None, &secret).await;
    assert_eq!(status, 202, "{body}");
    let first = server.renew(&node, None, &secret, &key.request()).await;
    key.take(&first["result"]);
    let (status, _) = server.hello(&node, Some(&key), "").await;
    assert_eq!(status, 202);
}

/// A definition for acme, with `node_authentication` when given.
fn definition(node_authentication: Option<&str>) -> Value {
    let mut organization = json!({"id": "acme", "name": "Acme"});
    if let Some(value) = node_authentication {
        organization["node_authentication"] = json!(value);
    }
    json!({"schema_version": "1.0", "organization": organization, "areas": [], "roles": [],
        "missions": [], "workflows": [], "gates": [], "agents": [], "nodes": []})
}

/// Drafts `document` as version `version` and publishes it: the publish
/// status and answer.
async fn publish(app: &axum::Router, version: i64, document: Value) -> (StatusCode, Value) {
    let (status, body) = call(
        app,
        "POST",
        "/v1/organizations/acme/definitions",
        "demo-leader",
        Some(document),
    )
    .await;
    assert!(status.is_success(), "{body}");
    call(
        app,
        "POST",
        &format!("/v1/organizations/acme/definitions/{version}/publish"),
        "demo-leader",
        None,
    )
    .await
}

#[tokio::test]
async fn an_organization_can_require_node_certificates() {
    let server = start().await;
    let mut key = NodeKey::new();
    let (status, enrolled) = server
        .post(
            "/v1/enroll",
            None,
            "",
            &json!({"token": server.token().await, "hostname": "new-node", "certificateRequest": key.request()}),
        )
        .await;
    assert_eq!(status, 200, "{enrolled}");
    key.take(&enrolled);
    let node = enrolled["nodeId"].as_str().unwrap().to_string();
    let secret = enrolled["nodeSecret"].as_str().unwrap().to_string();
    let (_, old) = server
        .post(
            "/v1/enroll",
            None,
            "",
            &json!({"token": server.token().await, "hostname": "old-node"}),
        )
        .await;
    let (old_node, old_secret) = (
        old["nodeId"].as_str().unwrap().to_string(),
        old["nodeSecret"].as_str().unwrap().to_string(),
    );
    let (status, _) = server.hello(&old_node, None, &old_secret).await;
    assert_eq!(status, 202, "bearer credentials before the setting");

    // Only the one value.
    let (status, _) = publish(&server.app, 1, definition(Some("sometimes"))).await;
    assert!(
        !status.is_success(),
        "an unknown node_authentication is refused"
    );

    let (status, body) = publish(&server.app, 2, definition(Some("certificate"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = server.hello(&old_node, None, &old_secret).await;
    assert_eq!(status, 401, "a bearer credential is refused");
    let (status, _) = server.hello(&node, None, &secret).await;
    assert_eq!(status, 401, "even from a node that has a certificate");
    let (status, _) = server.hello(&node, Some(&key), "").await;
    assert_eq!(status, 202, "its certificate is accepted");

    // The Office sees which nodes still use a credential, and when
    // certificates expire.
    let (status, projection) = call(
        &server.app,
        "GET",
        "/v1/office/projection?organizationId=acme",
        "demo-leader",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{projection}");
    let shown = |id: &str| {
        projection["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("{id} in {projection}"))
    };
    assert_eq!(
        projection["nodeCertificates"],
        json!({"issued": true, "required": true})
    );
    let (new, old) = (shown(&node), shown(&old_node));
    assert_eq!(new["authentication"], "certificate", "{new}");
    assert!(
        new["certificateNotAfter"].as_str().unwrap().ends_with('Z'),
        "{new}"
    );
    assert_eq!(old["authentication"], "credential", "{old}");
    assert!(old.get("certificateNotAfter").is_none(), "{old}");

    // Taken back by the next publication.
    let (status, _) = publish(&server.app, 3, definition(None)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = server.hello(&old_node, None, &old_secret).await;
    assert_eq!(status, 202);

    let (_, events) = call(
        &server.app,
        "GET",
        "/v1/organizations/acme/events?limit=200",
        "demo-leader",
        None,
    )
    .await;
    let changes: Vec<&Value> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["event"]["eventType"] == "organization.node_authentication.changed")
        .map(|e| &e["event"]["data"]["nodeAuthentication"])
        .collect();
    assert_eq!(
        changes,
        [&json!("certificate"), &json!("certificate-or-credential")]
    );
}

#[tokio::test]
async fn requiring_node_certificates_needs_the_node_ca() {
    let app = Handler::new().router();
    let (status, body) = publish(&app, 1, definition(Some("certificate"))).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
}
