//! Command's own HTTPS (src/tls.rs): the post-quantum key exchange, HTTP
//! over the TLS listener, and a renewed certificate served without a restart.

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Arc;

use agentux_command::tls::{ReloadingCert, TlsListener, client_config_with, server_config};
use axum::Router;
use axum::routing::get;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{NamedGroup, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

/// A fresh self-signed certificate for `localhost`, written to `dir`; its DER.
fn issue(dir: &Path) -> CertificateDer<'static> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    // Written aside and renamed, as a renewal tool does.
    std::fs::write(dir.join("cert.tmp"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("key.tmp"), cert.signing_key.serialize_pem()).unwrap();
    std::fs::rename(dir.join("key.tmp"), dir.join("key.pem")).unwrap();
    std::fs::rename(dir.join("cert.tmp"), dir.join("cert.pem")).unwrap();
    CertificateDer::from(cert.cert.der().to_vec())
}

/// GET /livez over TLS trusting `cert`: the group agreed, the certificate
/// the server presented and the response.
async fn get_livez(
    addr: std::net::SocketAddr,
    cert: CertificateDer<'static>,
) -> (Option<NamedGroup>, Vec<u8>, String) {
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let connector = TlsConnector::from(Arc::new(client_config_with(roots)));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(b"GET /livez HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    tls.read_to_string(&mut response).await.unwrap();
    let session = tls.get_ref().1;
    let presented = session.peer_certificates().unwrap()[0].to_vec();
    (
        session.negotiated_key_exchange_group().map(|g| g.name()),
        presented,
        response,
    )
}

#[tokio::test]
async fn command_serves_https_with_a_post_quantum_key_exchange_and_renews_its_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let first = issue(dir.path());
    let cert = Arc::new(
        ReloadingCert::load(dir.path().join("cert.pem"), dir.path().join("key.pem")).unwrap(),
    );
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let router = Router::new().route("/livez", get(|| async { "ok" }));
    tokio::spawn(async move {
        axum::serve(TlsListener::new(tcp, server_config(cert)), router)
            .await
            .unwrap();
    });

    // A silent client does not hold up the others.
    let _silent = TcpStream::connect(addr).await.unwrap();

    let (group, presented, response) = get_livez(addr, first.clone()).await;
    assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(presented, first.to_vec());
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("ok"), "{response}");

    // Renewed on disk: the next handshake presents the new certificate.
    // (A second apart, so the files' modification times differ.)
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let second = issue(dir.path());
    let (_, presented, response) = get_livez(addr, second.clone()).await;
    assert_eq!(presented, second.to_vec());
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[test]
fn a_certificate_without_its_key_is_refused_at_start() {
    let dir = tempfile::tempdir().unwrap();
    issue(dir.path());
    let err = ReloadingCert::load(dir.path().join("cert.pem"), dir.path().join("missing.pem"))
        .unwrap_err();
    assert!(err.contains("missing.pem"), "{err}");
}

/// Command offers HTTP/2 in ALPN, so a client that picks it (browsers,
/// curl, the Quadlet's health check) must be answered in HTTP/2: the server
/// answers the connection preface with its SETTINGS frame.
#[tokio::test]
async fn a_client_that_negotiates_http2_is_answered_in_http2() {
    let dir = tempfile::tempdir().unwrap();
    let certificate = issue(dir.path());
    let cert = Arc::new(
        ReloadingCert::load(dir.path().join("cert.pem"), dir.path().join("key.pem")).unwrap(),
    );
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let router = Router::new().route("/livez", get(|| async { "ok" }));
    tokio::spawn(async move {
        axum::serve(TlsListener::new(tcp, server_config(cert)), router)
            .await
            .unwrap();
    });

    let mut roots = RootCertStore::empty();
    roots.add(certificate).unwrap();
    let mut config = client_config_with(roots);
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    // The preface, then an empty SETTINGS frame (length 0, type 4).
    tls.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let mut header = [0u8; 9];
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tls.read_exact(&mut header),
    )
    .await
    .expect("an answer within 5 s")
    .expect("the server answers instead of closing");
    assert_eq!(header[3], 0x4, "a SETTINGS frame first: {header:?}");
}
