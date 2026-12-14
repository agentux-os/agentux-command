//! TLS for Command, in both directions, with a post-quantum key exchange.
//!
//! - **Out** (A2A peers, the events webhook, OIDC, notification channels):
//!   [`client_config`], the `aws-lc-rs` provider offering the hybrid
//!   X25519MLKEM768 first, and the system's trust store.
//! - **In**: with `AGENTUX_COMMAND_TLS_CERT_FILE` and
//!   `AGENTUX_COMMAND_TLS_KEY_FILE`, Command serves HTTPS itself
//!   ([`TlsListener`]) with the same key exchange, so nodes get it without a
//!   proxy in between. The certificate is read again when its files change,
//!   so a renewal (ACME, OpenBao) needs no restart.
//! - **Node certificates** (agentux ADR 0031): with the node CA, Command
//!   asks every client for a certificate from it without requiring one
//!   ([`server_config_with_nodes`]). Nodes present theirs; browsers and
//!   automation present none and authenticate as before. [`Peer`] hands the
//!   verified certificate to the handlers.

use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// Key exchange groups, preferred first: the hybrid post-quantum group, then
/// the classical ones for peers without it.
pub fn key_exchange_groups() -> Vec<&'static dyn SupportedKxGroup> {
    vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
    ]
}

/// `aws-lc-rs` with [`key_exchange_groups`].
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: key_exchange_groups(),
        ..aws_lc_rs::default_provider()
    })
}

/// A client configuration trusting `roots`.
pub fn client_config_with(roots: RootCertStore) -> ClientConfig {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// The client configuration of every outbound connection, built once from
/// the system's trust store (`SSL_CERT_FILE` / `SSL_CERT_DIR` work).
pub fn client_config() -> ClientConfig {
    static CONFIG: OnceLock<ClientConfig> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let found = rustls_native_certs::load_native_certs();
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates(found.certs);
            if roots.is_empty() {
                eprintln!(
                    "agentux-command: no trusted certificate authority on this system; outbound TLS will fail"
                );
            }
            client_config_with(roots)
        })
        .clone()
}

/// A reqwest client builder using [`client_config`].
pub fn http() -> reqwest::ClientBuilder {
    reqwest::Client::builder().use_preconfigured_tls(client_config())
}

fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

fn load(cert: &Path, key: &Path) -> Result<CertifiedKey, String> {
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|certs| certs.collect::<Result<Vec<_>, _>>())
        .map_err(|e| format!("certificate {}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!(
            "certificate {}: no certificate in it",
            cert.display()
        ));
    }
    let key =
        PrivateKeyDer::from_pem_file(key).map_err(|e| format!("key {}: {e}", key.display()))?;
    CertifiedKey::from_der(chain, key, &provider()).map_err(|e| format!("certificate and key: {e}"))
}

/// The server certificate, read again when either file changes. A change
/// that does not load (a half-written file) keeps the previous one.
#[derive(Debug)]
pub struct ReloadingCert {
    cert: PathBuf,
    key: PathBuf,
    current: Mutex<(Option<SystemTime>, Option<SystemTime>, Arc<CertifiedKey>)>,
}

impl ReloadingCert {
    pub fn load(cert: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Result<Self, String> {
        let (cert, key) = (cert.into(), key.into());
        let loaded = load(&cert, &key)?;
        Ok(Self {
            current: Mutex::new((modified(&cert), modified(&key), Arc::new(loaded))),
            cert,
            key,
        })
    }

    fn current(&self) -> Arc<CertifiedKey> {
        let mut current = self.current.lock().expect("the certificate lock");
        let seen = (modified(&self.cert), modified(&self.key));
        if seen != (current.0, current.1) {
            match load(&self.cert, &self.key) {
                Ok(loaded) => *current = (seen.0, seen.1, Arc::new(loaded)),
                Err(e) => eprintln!(
                    "agentux-command: TLS certificate not reloaded, keeping the previous one: {e}"
                ),
            }
        }
        current.2.clone()
    }
}

impl ResolvesServerCert for ReloadingCert {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current())
    }
}

/// The server configuration: [`key_exchange_groups`], HTTP/2 and HTTP/1.1.
pub fn server_config(cert: Arc<ReloadingCert>) -> ServerConfig {
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports TLS 1.2 and 1.3")
        .with_no_client_auth()
        .with_cert_resolver(cert);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// [`server_config`] that also asks clients for a certificate from the node
/// CA `node_ca` (DER) and verifies the one presented: chain, validity and
/// the client-authentication usage. A client may present none. Which node a
/// certificate stands for, and whether it is still its current one, the
/// server decides.
pub fn server_config_with_nodes(
    cert: Arc<ReloadingCert>,
    node_ca: &[u8],
) -> Result<ServerConfig, String> {
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(node_ca.to_vec()))
        .map_err(|e| format!("the node CA certificate: {e}"))?;
    let verifier =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider())
            .allow_unauthenticated()
            .build()
            .map_err(|e| format!("cannot verify node certificates: {e}"))?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("the provider supports TLS 1.2 and 1.3")
        .with_client_cert_verifier(verifier)
        .with_cert_resolver(cert);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(config)
}

/// Who is at the other end of a connection: its address and, over
/// [`TlsListener`], the client certificate the handshake verified.
/// Handlers read it as `ConnectInfo<Peer>`.
#[derive(Debug, Clone)]
pub struct Peer {
    pub address: SocketAddr,
    /// The verified client certificate, DER.
    pub certificate: Option<Arc<Vec<u8>>>,
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TlsListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsListener>) -> Self {
        let (_, connection) = stream.io().get_ref();
        Self {
            address: *stream.remote_addr(),
            certificate: connection
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|certificate| Arc::new(certificate.to_vec())),
        }
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TcpListener>> for Peer {
    fn connect_info(stream: axum::serve::IncomingStream<'_, TcpListener>) -> Self {
        Self {
            address: *stream.remote_addr(),
            certificate: None,
        }
    }
}

/// How long a client may take over its handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in progress at once; connections past it are dropped.
const MAX_HANDSHAKES: usize = 1024;

/// A TLS listener for `axum::serve`. Handshakes run concurrently, each with
/// a timeout, so a slow or silent client holds up no one else.
pub struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    handshakes: JoinSet<Option<(TlsStream<TcpStream>, SocketAddr)>>,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, config: ServerConfig) -> Self {
        Self {
            tcp,
            acceptor: TlsAcceptor::from(Arc::new(config)),
            handshakes: JoinSet::new(),
        }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                accepted = self.tcp.accept() => match accepted {
                    Ok((tcp, addr)) => {
                        if self.handshakes.len() >= MAX_HANDSHAKES {
                            continue;
                        }
                        let acceptor = self.acceptor.clone();
                        self.handshakes.spawn(async move {
                            match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                                Ok(Ok(tls)) => Some((tls, addr)),
                                _ => None,
                            }
                        });
                    }
                    // As axum does for TCP: out of descriptors and the like.
                    Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
                },
                Some(done) = self.handshakes.join_next(), if !self.handshakes.is_empty() => {
                    if let Ok(Some(ready)) = done {
                        return ready;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}
