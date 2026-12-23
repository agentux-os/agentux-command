//! Command's HTTP API: node messages and command connections, enrollment,
//! operator commands, and the Office projection.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Path, Query, Request, State, WebSocketUpgrade};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;

use crate::a2a;
use crate::auth::{self, DemoTokens, Principal, ServiceTokens, Sessions};
use crate::catalogs;
use crate::certificates;
use crate::channel::{Hub, SendError};
use crate::definitions::{self, Actor};
use crate::oidc::{self, Oidc};
use auxp::enrollment;
use auxp::provision::{CommandJoin, Provision};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

use crate::enroll::{self, TokenRequest};
use crate::metrics::Metrics;
use crate::missions;
use crate::nodes::{self, Registry};
use crate::office::{self, OfficeRepository, ResolutionRequest};
use crate::protocol;
use crate::random_hex;
use crate::schedules;
use crate::sonar_reports;

/// How long an operator's command waits for the node's answer.
const COMMAND_TIMEOUT: Duration = Duration::from_secs(150);
/// The largest node message and command connection message.
const MESSAGE_LIMIT: usize = 4 << 20;
/// Optional node capabilities this Command implements.
const SUPPORTED_NODE_CAPABILITIES: &[&str] = &[
    "execution.activity.v1",
    EVENT_REPLAY_CAPABILITY,
    SNAPSHOT_CHECKPOINT_CAPABILITY,
    ARTIFACT_LIFECYCLE_CAPABILITY,
    crate::catalogs::CAPABILITY,
    auxp::intake::CAPABILITY,
];
/// Protocol ADR 0020: accepted only with execution activity, event replay
/// and snapshot checkpoints.
const ARTIFACT_LIFECYCLE_CAPABILITY: &str = "artifact.lifecycle.v1";
/// The most bytes one `artifact.get` chunk asks for (Protocol ADR 0020).
const ARTIFACT_CHUNK_BYTES: u64 = 256 * 1024;
const EVENT_REPLAY_CAPABILITY: &str = "node.event_replay.v1";
/// Depends on [`EVENT_REPLAY_CAPABILITY`]: accepted only with it.
const SNAPSHOT_CHECKPOINT_CAPABILITY: &str = "node.snapshot_checkpoint.v1";

/// `signs`: Command holds its signing key (agentux-protocol ADR 0022), so
/// it accepts `command.signatures.v1` from a node that offers it.
fn negotiate_node_capabilities(
    offered: &[String],
    durable_node_store: bool,
    signs: bool,
    issues: bool,
) -> Vec<String> {
    let signatures = [auxp::signature::CAPABILITY];
    let certificates = [auxp::certificate::CAPABILITY];
    let mut accepted: Vec<String> = SUPPORTED_NODE_CAPABILITIES
        .iter()
        .chain(signatures.iter().filter(|_| signs))
        .chain(certificates.iter().filter(|_| issues))
        .filter(|supported| {
            let durable_only = **supported == EVENT_REPLAY_CAPABILITY
                || **supported == SNAPSHOT_CHECKPOINT_CAPABILITY
                || **supported == ARTIFACT_LIFECYCLE_CAPABILITY;
            (durable_node_store || !durable_only)
                && offered.iter().any(|capability| capability == **supported)
        })
        .map(|capability| (*capability).to_string())
        .collect();
    if !accepted.iter().any(|c| c == EVENT_REPLAY_CAPABILITY) {
        accepted.retain(|c| c != SNAPSHOT_CHECKPOINT_CAPABILITY);
    }
    let lifecycle_basis = [
        "execution.activity.v1",
        EVENT_REPLAY_CAPABILITY,
        SNAPSHOT_CHECKPOINT_CAPABILITY,
    ];
    if !lifecycle_basis
        .iter()
        .all(|needed| accepted.iter().any(|c| c == needed))
    {
        accepted.retain(|c| c != ARTIFACT_LIFECYCLE_CAPABILITY);
    }
    accepted
}

struct Inner {
    registry: Registry,
    office: Arc<dyn OfficeRepository>,
    hub: Hub,
    /// Node id to a static bearer token (AGENTUX_COMMAND_NODE_TOKENS or _FILE).
    node_tokens: Arc<crate::secrets::SecretSource<HashMap<String, String>>>,
    /// Enrolled nodes and this server's instance id.
    enroll: Arc<dyn enroll::Store>,
    instance: String,
    /// Accept protocol messages from nodes nobody enrolled (the demo only).
    open_nodes: bool,
    /// This server's address: the Office's origin, OIDC's callback, and
    /// the nodes' address unless `node_url` names another.
    public_url: String,
    /// The address nodes reach this server at, when it is not `public_url`
    /// (AGENTUX_COMMAND_NODE_URL, agentux ADR 0031): a host name a TLS
    /// terminator passes through to Command's own TLS.
    node_url: String,
    /// Whether this server serves HTTPS itself: without `public_url`, its
    /// origin is then `https://<host>`.
    https: bool,
    /// Operators' service tokens (and, later, sessions).
    service_tokens: Arc<dyn ServiceTokens>,
    /// Accept the demo tokens (the demo server; development only).
    demo_tokens: bool,
    /// Signed-in operators' sessions.
    sessions: Arc<dyn Sessions>,
    /// Sign-in with an OIDC provider, when configured.
    oidc: Option<Arc<Oidc>>,
    /// AgentUX Office's files (an agentux-office bundle), served at
    /// `/office/` on this origin, where operators' sessions are.
    office_dir: Option<std::path::PathBuf>,
    /// The organization Office shows an operator who may see several.
    office_organization: String,
    /// AgentUX Command console's files (an agentux-console bundle), served at
    /// `/console/` on this origin, where operators' sessions are.
    console_dir: Option<std::path::PathBuf>,
    /// Organization definitions and their audit log.
    definitions: Arc<dyn definitions::Store>,
    /// Organization catalogs in force and their deliveries to nodes.
    catalogs: Arc<dyn catalogs::Store>,
    /// Held while deciding what to send a node, so two triggers never send
    /// it the same catalog at once.
    catalog_decisions: tokio::sync::Mutex<()>,
    /// The A2A adapter's settings, when an operator turned it on.
    a2a: Option<a2a::Config>,
    /// A2A tasks and the runs they are.
    a2a_tasks: Arc<dyn a2a::Store>,
    /// External agents `delegate` steps call, when outbound A2A is on.
    peers: Option<(Arc<dyn crate::delegation::Peers>, crate::delegation::Config)>,
    /// The database, when Command keeps its state in one: event delivery
    /// reads its outbox.
    database: Option<deadpool_postgres::Pool>,
    /// Woken whenever this server takes an event, for live streams.
    changed: tokio::sync::Notify,
    /// Missions' runs.
    runs: Arc<dyn missions::Store>,
    schedules: Arc<dyn schedules::Store>,
    sonar_reports: Arc<dyn sonar_reports::Store>,
    /// The keys unlock tokens are verified against; without them nothing
    /// can be unlocked.
    sonar_unlock_keys: Option<sonar_reports::UnlockKeys>,
    /// The command-signing key and the node CA certificate (agentux ADR
    /// 0031, agentux-protocol ADR 0022). Without them Command signs nothing
    /// and issues `auxe1_` tokens.
    command_keys: Option<Arc<crate::keys::Signing>>,
    /// The node CA with its key (agentux ADR 0031): Command issues node
    /// certificates at enrollment and renewal. Without it, nodes keep their
    /// bearer credentials.
    node_ca: Option<Arc<crate::keys::NodeCa>>,
    /// Held around each decision on a node's certificate record.
    certificate_decisions: tokio::sync::Mutex<()>,
    /// Per organization, whether its newest published definition requires
    /// node certificates (`organization.node_authentication`), as last
    /// read; replaced at each publication.
    node_certificates_required: std::sync::Mutex<HashMap<String, bool>>,
    /// Process-local low-cardinality HTTP metrics.
    metrics: Arc<Metrics>,
    /// Dedicated scrape bearer token; absent means the endpoint is disabled.
    metrics_token: Option<Arc<crate::secrets::SecretSource<String>>>,
    event_sink_configured: bool,
    event_retention_enabled: bool,
    /// Where organizations' notification channels are sent (command#59),
    /// when Command keeps its state in a database.
    notify_sender: Option<Arc<dyn crate::notify::channels::Sender>>,
    /// Sliding-window rate limiter protecting unauthenticated `POST /v1/enroll`.
    enroll_rate_limit: Arc<EnrollRateLimiter>,
    /// Sliding-window rate limiter for `POST /v1/organizations/{org}/intake/draft`.
    intake_rate_limit: Arc<IntakeRateLimiter>,
}

const INTAKE_DRAFT_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
const INTAKE_DRAFT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);
const INTAKE_DRAFT_MAX_BUCKETS: usize = 4096;

struct IntakeRateLimiter {
    per_operator: usize,
    per_organization: usize,
    state: std::sync::Mutex<IntakeRateState>,
}

#[derive(Default)]
struct IntakeRateState {
    by_org: HashMap<String, std::collections::VecDeque<std::time::Instant>>,
    by_operator: HashMap<(String, String), std::collections::VecDeque<std::time::Instant>>,
}

impl IntakeRateLimiter {
    fn new(per_operator: usize, per_organization: usize) -> Self {
        Self {
            per_operator,
            per_organization,
            state: std::sync::Mutex::new(IntakeRateState::default()),
        }
    }

    fn allow(&self, org: &str, operator: &str, now: std::time::Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.checked_sub(INTAKE_DRAFT_WINDOW);
        let prune = |q: &mut std::collections::VecDeque<std::time::Instant>| {
            if let Some(c) = cutoff {
                while q.front().is_some_and(|&t| t <= c) {
                    q.pop_front();
                }
            }
        };
        if state.by_operator.len() >= INTAKE_DRAFT_MAX_BUCKETS {
            state.by_operator.retain(|_, q| {
                prune(q);
                !q.is_empty()
            });
        }
        if state.by_org.len() >= INTAKE_DRAFT_MAX_BUCKETS {
            state.by_org.retain(|_, q| {
                prune(q);
                !q.is_empty()
            });
        }
        let op_key = (org.to_string(), operator.to_string());
        let org_len = {
            let q = state.by_org.entry(org.to_string()).or_default();
            prune(q);
            q.len()
        };
        let op_len = {
            let q = state.by_operator.entry(op_key.clone()).or_default();
            prune(q);
            q.len()
        };
        if op_len >= self.per_operator || org_len >= self.per_organization {
            return false;
        }
        state
            .by_org
            .entry(org.to_string())
            .or_default()
            .push_back(now);
        state.by_operator.entry(op_key).or_default().push_back(now);
        true
    }
}

const ENROLL_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
const ENROLL_MAX_TRACKED_IPS: usize = 4096;

/// Bounded in-memory sliding-window rate limiter for unauthenticated `POST /v1/enroll`.
struct EnrollRateLimiter {
    per_ip_limit: usize,
    global_limit: usize,
    state: std::sync::Mutex<EnrollRateState>,
}

#[derive(Default)]
struct EnrollRateState {
    global: std::collections::VecDeque<std::time::Instant>,
    by_ip: HashMap<String, std::collections::VecDeque<std::time::Instant>>,
}

impl EnrollRateLimiter {
    fn from_env() -> Self {
        let per_ip = std::env::var("AGENTUX_COMMAND_ENROLL_RATE_LIMIT_PER_MINUTE")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|v| v.clamp(1, 600))
            .unwrap_or(30);
        let global = per_ip.saturating_mul(4).max(120);
        Self::new(per_ip, global)
    }

    fn new(per_ip_limit: usize, global_limit: usize) -> Self {
        Self {
            per_ip_limit,
            global_limit,
            state: std::sync::Mutex::new(EnrollRateState::default()),
        }
    }

    fn allow(&self, ip: &str, now: std::time::Instant) -> bool {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.checked_sub(ENROLL_WINDOW);
        let prune = |q: &mut std::collections::VecDeque<std::time::Instant>| {
            if let Some(c) = cutoff {
                while q.front().is_some_and(|&t| t <= c) {
                    q.pop_front();
                }
            }
        };

        prune(&mut state.global);
        if state.global.len() >= self.global_limit {
            return false;
        }

        if let Some(queue) = state.by_ip.get_mut(ip) {
            prune(queue);
            if queue.len() >= self.per_ip_limit {
                return false;
            }
            queue.push_back(now);
            state.global.push_back(now);
            return true;
        }

        if state.by_ip.len() >= ENROLL_MAX_TRACKED_IPS {
            // Drop expired buckets first, then evict the oldest bucket so an
            // IP-spoofing flood cannot grow memory unboundedly.
            state.by_ip.retain(|_, q| {
                prune(q);
                !q.is_empty()
            });
            if state.by_ip.len() >= ENROLL_MAX_TRACKED_IPS
                && let Some(oldest) = state
                    .by_ip
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied())
                    .map(|(k, _)| k.clone())
            {
                state.by_ip.remove(&oldest);
            }
        }
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(now);
        state.by_ip.insert(ip.to_string(), queue);
        state.global.push_back(now);
        true
    }
}

/// A Command server, configured with the `with_*` methods, served by
/// [`Handler::router`].
pub struct Handler {
    inner: Inner,
}

/// Reads `node-1=token1,node-2=token2` or newline-separated entries, ignoring
/// blank lines and `#` comments.
pub fn parse_node_tokens(text: &str) -> HashMap<String, String> {
    text.split([',', '\n'])
        .filter_map(|entry| {
            let entry = entry.trim();
            if entry.is_empty() || entry.starts_with('#') {
                return None;
            }
            let (node, token) = entry.split_once('=')?;
            let (node, token) = (node.trim(), token.trim());
            (!node.is_empty() && !token.is_empty()).then(|| (node.to_string(), token.to_string()))
        })
        .collect()
}

fn parse_node_tokens_file(text: &str) -> Result<HashMap<String, String>, String> {
    Ok(parse_node_tokens(text))
}

impl Default for Handler {
    fn default() -> Self {
        Self::new()
    }
}

impl Handler {
    /// The demo server: memory stores, open to nodes nobody enrolled, and
    /// the demo tokens.
    pub fn new() -> Self {
        Self::with_office(Arc::new(office::Store::new()))
    }

    pub fn with_office(office: Arc<dyn OfficeRepository>) -> Self {
        let memory = enroll::Memory::new("");
        let instance = memory.instance().to_string();
        Self {
            inner: Inner {
                registry: Registry::new(),
                office,
                hub: Hub::new(),
                node_tokens: Arc::new(crate::secrets::SecretSource::static_value(HashMap::new())),
                enroll: Arc::new(memory),
                instance,
                open_nodes: true,
                public_url: String::new(),
                node_url: String::new(),
                https: false,
                service_tokens: Arc::new(auth::MemoryTokens::default()),
                demo_tokens: true,
                sessions: Arc::new(auth::MemorySessions::default()),
                oidc: None,
                office_dir: None,
                office_organization: String::new(),
                console_dir: None,
                definitions: Arc::new(definitions::Memory::default()),
                catalogs: Arc::new(catalogs::Memory::default()),
                catalog_decisions: tokio::sync::Mutex::new(()),
                a2a: None,
                a2a_tasks: Arc::new(a2a::Memory::default()),
                peers: None,
                database: None,
                changed: tokio::sync::Notify::new(),
                runs: Arc::new(missions::Memory::default()),
                schedules: Arc::new(schedules::Memory::default()),
                sonar_reports: Arc::new(sonar_reports::Memory::default()),
                sonar_unlock_keys: None,
                command_keys: None,
                node_ca: None,
                certificate_decisions: tokio::sync::Mutex::new(()),
                node_certificates_required: Default::default(),
                metrics: Arc::new(Metrics::default()),
                metrics_token: None,
                event_sink_configured: false,
                event_retention_enabled: false,
                notify_sender: None,
                enroll_rate_limit: Arc::new(EnrollRateLimiter::from_env()),
                intake_rate_limit: Arc::new(IntakeRateLimiter::new(10, 30)),
            },
        }
    }

    /// The production server: PostgreSQL for the read model, enrollment and
    /// service tokens; closed to nodes nobody enrolled and to the demo
    /// tokens.
    pub async fn postgres(database_url: &str) -> Result<Self, String> {
        let pool = office::open_postgres(database_url)
            .await
            .map_err(|e| e.to_string())?;
        let mut handler = Self::with_office(Arc::new(office::PostgresStore::new(pool.clone())));
        handler.inner.database = Some(pool.clone());
        let handler = handler
            .with_service_tokens(Arc::new(auth::PostgresTokens::new(pool.clone())))
            .with_sessions(Arc::new(auth::PostgresSessions::new(pool.clone())))
            .with_definitions(Arc::new(definitions::Postgres::new(pool.clone())))
            .with_catalogs(Arc::new(catalogs::Postgres::new(pool.clone())))
            .with_a2a_tasks(Arc::new(a2a::Postgres::new(pool.clone())))
            .with_sonar_reports(Arc::new(sonar_reports::Postgres::new(pool.clone())))
            .with_runs(Arc::new(missions::Postgres::new(pool.clone())))
            .with_schedules(Arc::new(schedules::Postgres::new(pool.clone())))
            .with_stored_nodes(pool.clone())
            .await?
            .with_enroll_store(Arc::new(enroll::Postgres::new(pool)))
            .await
            .map_err(|e| e.to_string())?;
        Ok(handler.with_open_nodes(false).with_demo_tokens(false))
    }

    /// Reads the nodes stored before a restart from `pool`, and stores every
    /// change from now on.
    pub async fn with_stored_nodes(self, pool: deadpool_postgres::Pool) -> Result<Self, String> {
        self.inner.registry.load(nodes::persist::load(&pool).await?);
        self.inner.registry.store_to(nodes::persist::writer(pool));
        Ok(self)
    }

    /// Delivers the events Command takes to `sink`, from the database's
    /// outbox ([`outbox`](crate::outbox)); without a sink the outbox is only
    /// kept bounded. Nothing to do without a database.
    pub fn deliver_events(mut self, sink: Option<Arc<dyn crate::outbox::Sink>>) -> Self {
        self.inner.event_sink_configured = sink.is_some();
        if let Some(pool) = &self.inner.database {
            crate::outbox::Delivery::new(pool.clone(), sink).spawn(Duration::from_secs(2));
        }
        self
    }

    /// Sends organizations' notifications through `sender` (needs the
    /// database; the worker starts with [`Handler::router`]).
    pub fn notify_through(mut self, sender: Arc<dyn crate::notify::channels::Sender>) -> Self {
        self.inner.notify_sender = Some(sender);
        self
    }

    /// Reports whether the optional event archive/prune job is enabled.
    pub fn with_event_retention_enabled(mut self, enabled: bool) -> Self {
        self.inner.event_retention_enabled = enabled;
        self
    }

    /// Keeps missions' runs in `store`.
    pub fn with_runs(mut self, store: Arc<dyn missions::Store>) -> Self {
        self.inner.runs = store;
        self
    }

    pub fn with_schedules(mut self, store: Arc<dyn schedules::Store>) -> Self {
        self.inner.schedules = store;
        self
    }

    /// Enables `/metrics` for holders of a dedicated bearer token.
    pub fn with_metrics_token(mut self, token: &str) -> Result<Self, String> {
        let token = token.trim();
        if token.is_empty() {
            self.inner.metrics_token = None;
            return Ok(self);
        }
        let validated = crate::secrets::parse_metrics_token(token)?;
        self.inner.metrics_token = Some(Arc::new(crate::secrets::SecretSource::static_value(
            validated,
        )));
        Ok(self)
    }

    /// Enables `/metrics` with a bearer token loaded and reloaded from `path`.
    pub fn with_metrics_token_file(
        mut self,
        path: impl Into<std::path::PathBuf>,
    ) -> Result<Self, String> {
        let source = crate::secrets::SecretSource::from_file(
            path.into(),
            "AGENTUX_COMMAND_METRICS_TOKEN_FILE",
            crate::secrets::parse_metrics_token,
        )?;
        self.inner.metrics_token = Some(Arc::new(source));
        Ok(self)
    }

    /// Keeps organization catalogs and their deliveries in `store`.
    pub fn with_catalogs(mut self, store: Arc<dyn catalogs::Store>) -> Self {
        self.inner.catalogs = store;
        self
    }

    /// Turns on the A2A adapter at `/a2a/<org>` (agentux ADR 0025). Off
    /// unless called: without it the routes do not exist.
    pub fn with_a2a(mut self, config: a2a::Config) -> Self {
        self.inner.a2a = Some(config);
        self
    }

    /// Lets `delegate` steps call the external agents organizations
    /// declare (agentux ADR 0029). Off unless called.
    pub fn with_delegation(
        mut self,
        peers: Arc<dyn crate::delegation::Peers>,
        config: crate::delegation::Config,
    ) -> Self {
        self.inner.peers = Some((peers, config));
        self
    }

    /// Accepts unlock tokens signed with one of `keys`.
    pub fn with_sonar_unlock_keys(mut self, keys: sonar_reports::UnlockKeys) -> Self {
        self.inner.sonar_unlock_keys = Some(keys);
        self
    }

    /// Signs commands to the nodes that negotiate `command.signatures.v1`,
    /// and issues `auxe2_` tokens carrying the keys' trust anchor.
    pub fn with_command_keys(mut self, keys: crate::keys::Signing) -> Self {
        self.inner.command_keys = Some(Arc::new(keys));
        self
    }

    /// Issues node certificates with `ca` (agentux ADR 0031,
    /// agentux-protocol ADR 0023).
    pub fn with_node_ca(mut self, ca: crate::keys::NodeCa) -> Self {
        self.inner.node_ca = Some(Arc::new(ca));
        self
    }

    /// Keeps Sonar reports and their unlocks in `store`.
    pub fn with_sonar_reports(mut self, store: Arc<dyn sonar_reports::Store>) -> Self {
        self.inner.sonar_reports = store;
        self
    }

    /// Keeps A2A tasks in `store`.
    pub fn with_a2a_tasks(mut self, store: Arc<dyn a2a::Store>) -> Self {
        self.inner.a2a_tasks = store;
        self
    }

    pub fn with_definitions(mut self, store: Arc<dyn definitions::Store>) -> Self {
        self.inner.definitions = store;
        self
    }

    /// Keeps signed-in operators' sessions in `store`.
    pub fn with_sessions(mut self, store: Arc<dyn Sessions>) -> Self {
        self.inner.sessions = store;
        self
    }

    /// Signs operators in with an OIDC provider (`/v1/auth/login`).
    /// Serves AgentUX Office from `dir` (an agentux-office bundle) at
    /// `/office/`; `organization` is the one it shows operators who may see
    /// several (their first otherwise).
    pub fn with_office_dir(mut self, dir: std::path::PathBuf, organization: &str) -> Self {
        self.inner.office_dir = Some(dir);
        self.inner.office_organization = organization.to_string();
        self
    }

    /// Serves the Command console from a bundle at `/console/` on this origin.
    pub fn with_console_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.inner.console_dir = Some(dir);
        self
    }

    pub fn with_oidc(mut self, provider: Oidc) -> Self {
        self.inner.oidc = Some(Arc::new(provider));
        self
    }

    /// Keeps operators' service tokens in `store`.
    pub fn with_service_tokens(mut self, store: Arc<dyn ServiceTokens>) -> Self {
        self.inner.service_tokens = store;
        self
    }

    /// Whether the demo tokens (`demo-leader`, `demo-observer`) are
    /// accepted (AGENTUX_COMMAND_INSECURE_DEMO_TOKENS=1; development only).
    pub fn with_demo_tokens(mut self, accept: bool) -> Self {
        self.inner.demo_tokens = accept;
        self
    }

    /// The operator token store, for issuing the first administrator token.
    pub fn service_tokens(&self) -> Arc<dyn ServiceTokens> {
        self.inner.service_tokens.clone()
    }

    /// Keeps enrolled nodes in `store` (PostgreSQL in production).
    pub async fn with_enroll_store(
        mut self,
        store: Arc<dyn enroll::Store>,
    ) -> Result<Self, enroll::Error> {
        self.inner.instance = store.instance_id().await?;
        self.inner.enroll = store;
        Ok(self)
    }

    /// Whether nodes that are neither enrolled nor listed in the static
    /// tokens may report (development only).
    pub fn with_open_nodes(mut self, open: bool) -> Self {
        self.inner.open_nodes = open;
        self
    }

    /// Sets per-operator and per-organization per-minute limits for intake drafting.
    pub fn with_intake_rate_limits(mut self, per_operator: usize, per_organization: usize) -> Self {
        self.inner.intake_rate_limit =
            Arc::new(IntakeRateLimiter::new(per_operator, per_organization));
        self
    }

    /// Requires each listed node's protocol messages to carry its token
    /// (`Authorization: Bearer <token>`).
    pub fn with_node_tokens(mut self, tokens: HashMap<String, String>) -> Self {
        self.inner.node_tokens = Arc::new(crate::secrets::SecretSource::static_value(tokens));
        self
    }

    /// Reads static per-node tokens from `path`, reloading when the file changes.
    pub fn with_node_tokens_file(
        mut self,
        path: impl Into<std::path::PathBuf>,
    ) -> Result<Self, String> {
        let source = crate::secrets::SecretSource::from_file(
            path.into(),
            "AGENTUX_COMMAND_NODE_TOKENS_FILE",
            parse_node_tokens_file,
        )?;
        self.inner.node_tokens = Arc::new(source);
        Ok(self)
    }

    /// This server's address (AGENTUX_COMMAND_PUBLIC_URL), which nodes
    /// also use unless [`Self::with_node_url`] names another; without it,
    /// provision files use the address the operator's request came to.
    pub fn with_public_url(mut self, url: &str) -> Self {
        self.inner.public_url = url.trim().trim_end_matches('/').to_string();
        self
    }

    /// This server serves HTTPS itself (AGENTUX_COMMAND_TLS_CERT_FILE):
    /// without a public URL, its origin is `https://` and the request's
    /// host, for the same-origin check, the session cookie and the
    /// addresses it gives nodes.
    pub fn with_https(mut self) -> Self {
        self.inner.https = true;
        self
    }

    /// The address nodes use when it is not the public one
    /// (AGENTUX_COMMAND_NODE_URL): enrollment tokens' instructions and
    /// provision files name it.
    pub fn with_node_url(mut self, url: &str) -> Self {
        self.inner.node_url = url.trim().trim_end_matches('/').to_string();
        self
    }

    /// This Command server's identity, which nodes pin.
    pub fn instance_id(&self) -> &str {
        &self.inner.instance
    }

    pub fn router(self) -> Router {
        let state = Arc::new(self.inner);
        // Runs that are due move on their own (a retry, a check on a node);
        // the loop ends with the server.
        if let (Ok(_), Some(pool), Some(sender)) = (
            tokio::runtime::Handle::try_current(),
            &state.database,
            &state.notify_sender,
        ) {
            let weak = Arc::downgrade(&state);
            let presence: crate::notify::worker::PresenceSource = Arc::new(move |now| {
                let Some(s) = weak.upgrade() else {
                    return Vec::new();
                };
                s.registry
                    .list()
                    .into_iter()
                    .map(|node| crate::notify::worker::Presence {
                        presence: node.presence_at(now).to_string(),
                        organization_id: node.organization_id,
                        node_id: node.id,
                        last_seen_at: node.last_seen_at,
                    })
                    .collect()
            });
            crate::notify::worker::Worker::new(
                pool.clone(),
                state.definitions.clone(),
                sender.clone(),
                &state.public_url,
                presence,
            )
            .spawn(Duration::from_secs(5));
        }
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let weak = Arc::downgrade(&state);
            runtime.spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let Some(s) = weak.upgrade() else { break };
                    s.engine().tick(&NodesVia(&s)).await;
                    tick_schedules(&s).await;
                }
            });
        }
        let routes = Router::new()
            .route("/healthz", get(healthz))
            .route("/office", get(office_root))
            .route("/office/", get(office_index))
            .route("/office/{file}", get(office_file))
            .route("/console", get(console_root))
            .route("/console/", get(console_index))
            .route("/console/{file}", get(console_file))
            .route("/livez", get(livez))
            .route("/readyz", get(healthz))
            .route("/metrics", get(metrics_endpoint))
            .route("/v1/instance", get(instance))
            .route("/v1/nodes", get(list_nodes))
            .route("/v1/enroll", post(redeem))
            .route("/v1/enrollment-tokens", post(issue_tokens))
            .route("/v1/enrollments", get(list_enrollments))
            .route(
                "/v1/organizations/{org}/capacity-queue",
                get(capacity_queue),
            )
            .route("/v1/nodes/{node}/approve", post(approve_node))
            .route("/v1/nodes/{node}/revoke", post(revoke_node))
            .route("/v1/nodes/{node}/commands", post(command))
            .route("/v1/protocol/connect", get(connect))
            .route("/v1/protocol/messages", post(message))
            .route("/v1/office/projection", get(projection))
            .route("/v1/approvals/{approval}/resolve", post(resolve_approval))
            .route(
                "/v1/approval-links/{token}",
                get(approval_link_page).post(approval_link_decide),
            )
            .route(
                "/v1/service-tokens",
                get(list_service_tokens).post(issue_service_token),
            )
            .route(
                "/v1/service-tokens/{token}/revoke",
                post(revoke_service_token),
            )
            .route(
                "/v1/organizations/{org}/definitions",
                get(list_definitions).post(draft_definition),
            )
            .route(
                "/v1/organizations/{org}/definitions/{version}",
                get(get_definition).put(replace_definition),
            )
            .route(
                "/v1/organizations/{org}/definitions/{version}/publish",
                post(publish_definition),
            )
            .route(
                "/v1/organizations/{org}/definitions/{version}/reviews",
                post(review_definition),
            )
            .route("/v1/organizations/{org}/catalog", get(organization_catalog))
            .route(
                "/v1/organizations/{org}/catalog/rollback",
                post(rollback_catalog),
            )
            .route("/v1/organizations/{org}/audit", get(organization_audit))
            .route("/v1/organizations/{org}/audit/export", get(export_audit))
            .route("/v1/organizations/{org}/events", get(organization_events))
            .route(
                "/v1/organizations/{org}/aggregates",
                get(organization_aggregates),
            )
            .route(
                "/v1/organizations/{org}/runs/{run}/activity",
                get(run_activity),
            )
            .route(
                "/v1/organizations/{org}/runs",
                get(list_runs).post(start_run),
            )
            .route("/v1/organizations/{org}/intake/draft", post(draft_intake))
            .route("/v1/organizations/{org}/runs/{run}", get(get_run))
            .route(
                "/v1/organizations/{org}/runs/{run}/sonar-report",
                get(get_sonar_report).put(put_sonar_report),
            )
            .route(
                "/v1/organizations/{org}/runs/{run}/sonar-report/unlock",
                post(unlock_sonar_report),
            )
            .route(
                "/v1/organizations/{org}/nodes/{node}/artifacts/{artifact}/{sha256}",
                get(download_artifact),
            )
            .route(
                "/v1/organizations/{org}/schedules",
                get(list_schedules).post(create_schedule),
            )
            .route(
                "/v1/organizations/{org}/schedules/{schedule}",
                get(get_schedule)
                    .patch(update_schedule)
                    .delete(delete_schedule),
            )
            .route(
                "/v1/organizations/{org}/schedules/{schedule}/{action}",
                post(control_schedule),
            )
            .route(
                "/v1/organizations/{org}/runs/{run}/{action}",
                post(control_run),
            )
            .route("/v1/organizations/{org}/events/stream", get(stream_events))
            .route("/v1/auth/login", get(login))
            .route("/v1/auth/callback", get(callback))
            .route("/v1/auth/logout", post(logout))
            .route("/v1/auth/me", get(me));
        // A2A exists only where an operator turned it on.
        let routes = if state.a2a.is_some() {
            routes
                .route(
                    "/a2a/{org}/.well-known/agent-card.json",
                    get(a2a_agent_card),
                )
                .route("/a2a/{org}/message:send", post(a2a_send_message))
                .route("/a2a/{org}/tasks", get(a2a_list_tasks))
                .route(
                    "/a2a/{org}/tasks/{task}",
                    get(a2a_get_task).post(a2a_cancel_task),
                )
        } else {
            routes
        };
        routes
            .fallback(not_found)
            .method_not_allowed_fallback(not_found)
            .layer(axum::extract::DefaultBodyLimit::max(MESSAGE_LIMIT))
            .layer(axum::middleware::from_fn_with_state(
                state.metrics.clone(),
                track_request,
            ))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                same_origin,
            ))
            .layer(axum::middleware::map_request(host_from_authority))
            .with_state(state)
    }
}

type AppState = State<Arc<Inner>>;

/// An HTTP/2 request names its host in `:authority`, which arrives as the
/// URI's authority, not as a `Host` header: it becomes one, so that what
/// reads the host (the origin check, the addresses given to nodes) sees it
/// whatever the protocol.
async fn host_from_authority(mut request: Request) -> Request {
    if !request.headers().contains_key(header::HOST)
        && let Some(value) = request
            .uri()
            .authority()
            .and_then(|authority| header::HeaderValue::from_str(authority.as_str()).ok())
    {
        request.headers_mut().insert(header::HOST, value);
    }
    request
}

async fn track_request(
    State(metrics): State<Arc<Metrics>>,
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let started = std::time::Instant::now();
    let response = next.run(request).await;
    metrics.record_request(
        &method,
        &path,
        response.status().as_u16(),
        started.elapsed(),
    );
    response
}

fn reply(status: StatusCode, body: Value) -> Response {
    (status, axum::Json(body)).into_response()
}

fn error(status: StatusCode, message: &str) -> Response {
    reply(status, json!({"error": message}))
}

async fn not_found() -> Response {
    error(StatusCode::NOT_FOUND, "not found")
}

fn bearer(headers: &HeaderMap) -> &str {
    let value = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    value.strip_prefix("Bearer ").unwrap_or(value)
}

/// 403 for a capability the caller lacks in an organization.
fn forbidden(capability: &str, organization: &str) -> Response {
    error(
        StatusCode::FORBIDDEN,
        &format!("{capability} capability required in organization {organization}"),
    )
}

/// The session cookie a sign-in sets.
const SESSION_COOKIE: &str = "agentux_session";

/// The session secret in the request's cookie, if any.
fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    cookie(headers, SESSION_COOKIE)
}

/// The cookie that ties the sign-in `state` to the browser that started it:
/// one per sign-in, so that two tabs can sign in at once. Over HTTPS,
/// `__Host-` keeps sibling domains from setting it.
fn sign_in_cookie(state: &str, https: bool) -> String {
    let prefix = if https { "__Host-" } else { "" };
    format!("{prefix}agentux_signin_{state}")
}

/// The value of the request's cookie `name`, if any.
fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(found, _)| *found == name)
        .map(|(_, value)| value)
}

/// Refuses a state-changing request that a browser sent on the strength of
/// the session cookie alone from another origin (CSRF). Requests with an
/// Authorization header, and reads, are not concerned.
async fn same_origin(State(s): AppState, request: Request, next: Next) -> Response {
    let reads = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let headers = request.headers();
    if !reads && !headers.contains_key(header::AUTHORIZATION) && session_cookie(headers).is_some() {
        let expected = s.base_url(headers);
        let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
        if origin != Some(expected.as_str()) {
            return error(
                StatusCode::FORBIDDEN,
                "a signed-in request must come from this server's own pages",
            );
        }
    }
    next.run(request).await
}

/// 401: no operator credential, or one Command does not accept.
fn unauthenticated() -> Response {
    error(StatusCode::UNAUTHORIZED, "invalid credentials")
}

/// Parses a JSON body of at most `limit` bytes.
fn parse<T: serde::de::DeserializeOwned>(body: &[u8], limit: usize) -> Option<T> {
    if body.len() > limit {
        return None;
    }
    serde_json::from_slice(body).ok()
}

/// What a request's node credential allows.
#[derive(Debug, PartialEq, Eq)]
enum Access {
    None,
    /// Enrolled, waiting for an operator's approval.
    Pending,
    Full,
    /// The node's previous certificate, past its hour: it may only renew
    /// with the pending request (agentux ADR 0031).
    RenewOnly,
}

/// How a node authenticated a request.
struct NodeAuth {
    access: Access,
    /// The certificate it presented and what it is to the node's record;
    /// `None` for a bearer credential.
    certificate: Option<(certificates::Standing, certificates::Held)>,
}

/// The node identity and the certificate in a verified client certificate.
fn presented_certificate(
    der: &[u8],
) -> Result<(auxp::certificate::NodeIdentity, certificates::Held), String> {
    use x509_parser::prelude::*;
    let (_, certificate) =
        X509Certificate::from_der(der).map_err(|e| format!("not a certificate: {e}"))?;
    let names = certificate
        .subject_alternative_name()
        .map_err(|e| e.to_string())?
        .ok_or("no subject alternative name")?;
    let uris: Vec<&str> = names
        .value
        .general_names
        .iter()
        .filter_map(|name| match name {
            GeneralName::URI(uri) => Some(*uri),
            _ => None,
        })
        .collect();
    let [uri] = uris.as_slice() else {
        return Err("a node certificate names exactly one URI".into());
    };
    let identity = auxp::certificate::parse_node_uri(uri).ok_or("not a node URI")?;
    let time = |t: ASN1Time| chrono::DateTime::from_timestamp(t.timestamp(), 0).unwrap_or_default();
    Ok((
        identity,
        certificates::Held {
            serial: hex::encode(certificate.raw_serial()),
            issued_at: time(certificate.validity().not_before),
            not_after: time(certificate.validity().not_after),
        },
    ))
}

type PeerInfo = Option<axum::Extension<axum::extract::ConnectInfo<crate::tls::Peer>>>;

fn peer_certificate(peer: &PeerInfo) -> Option<&[u8]> {
    peer.as_ref()
        .and_then(|peer| peer.0.0.certificate.as_deref())
        .map(Vec::as_slice)
}

impl Inner {
    /// The signing key, when `node_id` negotiated `command.signatures.v1`.
    fn signing_for(&self, node_id: &str) -> Option<&crate::keys::Signing> {
        let keys = self.command_keys.as_deref()?;
        self.registry
            .get(node_id)
            .filter(|node| {
                node.accepted_capabilities
                    .iter()
                    .any(|c| c == auxp::signature::CAPABILITY)
            })
            .map(|_| keys)
    }

    /// Sends a command to a node, signed when the node negotiated it
    /// ([`Hub::send`]).
    async fn command(
        &self,
        node_id: &str,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<crate::channel::Response, SendError> {
        let signing = self.signing_for(node_id);
        let answer = self
            .hub
            .send_with(node_id, method, params, true, signing)
            .await;
        self.note_refusal(node_id, &answer);
        answer
    }

    /// Records a node refusing a command's signature, for the Office.
    fn note_refusal(&self, node_id: &str, answer: &Result<crate::channel::Response, SendError>) {
        let refused = answer.as_ref().is_ok_and(|answer| {
            answer
                .error
                .as_ref()
                .is_some_and(|e| e.message == auxp::signature::REASON_INVALID)
        });
        if refused {
            self.registry.signature_refused(
                node_id,
                &Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            );
        }
    }

    /// [`Self::command`] without remembering the answer
    /// ([`Hub::send_uncached`]).
    async fn command_uncached(
        &self,
        node_id: &str,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<crate::channel::Response, SendError> {
        let signing = self.signing_for(node_id);
        let answer = self
            .hub
            .send_with(node_id, method, params, false, signing)
            .await;
        self.note_refusal(node_id, &answer);
        answer
    }

    /// The operator behind a request: its service token, or a demo token
    /// where those are accepted. `Err` is the 401 to answer.
    async fn operator(&self, headers: &HeaderMap) -> Result<Principal, Box<Response>> {
        let bearer = match bearer(headers) {
            "" => session_cookie(headers).unwrap_or(""),
            given => given,
        };
        if bearer.is_empty() {
            return Err(Box::new(unauthenticated()));
        }
        if bearer.starts_with(auth::SESSION_PREFIX) {
            return self
                .sessions
                .resolve(bearer, Utc::now())
                .await
                .ok_or_else(|| Box::new(unauthenticated()));
        }
        if self.demo_tokens
            && let Some(p) = auth::Authenticator::authenticate(&DemoTokens, bearer).await
        {
            return Ok(p);
        }
        self.service_tokens
            .authenticate(bearer)
            .await
            .ok_or_else(|| Box::new(unauthenticated()))
    }

    /// The organization an enrolled node belongs to.
    async fn node_organization(&self, node_id: &str) -> Option<String> {
        if let Some(node) = self.registry.get(node_id) {
            return Some(node.organization_id);
        }
        self.enroll
            .credentials()
            .await
            .ok()?
            .into_iter()
            .find(|c| c.node_id == node_id)
            .map(|c| c.organization_id)
    }

    /// Authenticates a node: by its verified client certificate when it
    /// presents one, otherwise by its bearer token.
    async fn node_auth(
        &self,
        headers: &HeaderMap,
        certificate: Option<&[u8]>,
        node_id: &str,
        organization_id: &str,
    ) -> NodeAuth {
        if let Some(der) = certificate {
            return self
                .certificate_access(der, node_id, organization_id)
                .await
                .unwrap_or(NodeAuth {
                    access: Access::None,
                    certificate: None,
                });
        }
        let mut access = self.node_access(headers, node_id, organization_id).await;
        if access != Access::None {
            let org = match organization_id {
                "" => self.node_organization(node_id).await.unwrap_or_default(),
                org => org.to_string(),
            };
            // Bearer credentials, static tokens and open nodes alike.
            if self.node_certificates_required(&org).await {
                access = Access::None;
            }
        }
        NodeAuth {
            access,
            certificate: None,
        }
    }

    /// Whether `org`'s nodes must present a certificate
    /// (`organization.node_authentication: certificate` in its newest
    /// published definition). When the definitions can not be read, it
    /// answers yes: a bearer credential is refused rather than let through
    /// an organization that may refuse it.
    async fn node_certificates_required(&self, org: &str) -> bool {
        if let Some(required) = self
            .node_certificates_required
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(org)
        {
            return *required;
        }
        let published = match self.definitions.list(org).await {
            Ok(list) => list.into_iter().find(|d| d.status == "published"),
            Err(_) => return true,
        };
        let required = match published {
            Some(published) => match self
                .definitions
                .get(org, published.definition_version)
                .await
            {
                Ok(definition) => definitions::requires_node_certificates(&definition.document),
                Err(_) => return true,
            },
            None => false,
        };
        self.node_certificates_required
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(org.to_string(), required);
        required
    }

    /// A node's certificate (agentux ADR 0031): the handshake verified it
    /// was issued by the node CA; here it must name this Command and the
    /// node, the node must be enrolled and not revoked, and the certificate
    /// must be its current one (or the previous one while a renewal
    /// completes). `None` refuses it.
    async fn certificate_access(
        &self,
        der: &[u8],
        node_id: &str,
        organization_id: &str,
    ) -> Option<NodeAuth> {
        let (identity, held) = presented_certificate(der).ok()?;
        if identity.instance_id != self.instance || identity.node_id != node_id {
            return None;
        }
        let credential = self
            .enroll
            .credentials()
            .await
            .ok()?
            .into_iter()
            .find(|c| c.node_id == node_id)?;
        if credential.organization_id != identity.organization_id
            || (!organization_id.is_empty() && credential.organization_id != organization_id)
            || credential.revoked_at.is_some()
        {
            return None;
        }
        let _deciding = self.certificate_decisions.lock().await;
        let record = self
            .enroll
            .certificate_record(node_id)
            .await
            .ok()?
            .unwrap_or_default();
        let now = Utc::now();
        let standing = record.standing(&held.serial, held.issued_at, now);
        if standing == certificates::Standing::Refused {
            return None;
        }
        if let Some(updated) = record.connected(standing, &held) {
            self.enroll
                .set_certificate_record(node_id, &updated, now)
                .await
                .ok()?;
        }
        let access = match standing {
            certificates::Standing::RenewOnly => Access::RenewOnly,
            _ if !credential.approved => Access::Pending,
            _ => Access::Full,
        };
        Some(NodeAuth {
            access,
            certificate: Some((standing, held)),
        })
    }

    /// Checks the node's bearer token: its enrollment credential (bound to
    /// its organization), a static token, or, on the demo server only, none.
    async fn node_access(
        &self,
        headers: &HeaderMap,
        node_id: &str,
        organization_id: &str,
    ) -> Access {
        let got = bearer(headers);
        if enrollment::is_credential(got) {
            return match self.enroll.authenticate(node_id, got).await {
                Ok(c) if !organization_id.is_empty() && c.organization_id != organization_id => {
                    Access::None
                }
                Ok(c) if c.active() => Access::Full,
                Ok(_) => Access::Pending,
                Err(_) => Access::None,
            };
        }
        let node_tokens = self.node_tokens.get();
        if let Some(want) = node_tokens.get(node_id) {
            return if bool::from(got.as_bytes().ct_eq(want.as_bytes()))
                && self
                    .registry
                    .get(node_id)
                    .is_none_or(|node| node.organization_id == organization_id)
            {
                Access::Full
            } else {
                Access::None
            };
        }
        if self.open_nodes && node_tokens.is_empty() {
            if self
                .registry
                .get(node_id)
                .is_some_and(|node| node.organization_id != organization_id)
            {
                Access::None
            } else {
                Access::Full
            }
        } else {
            Access::None
        }
    }

    /// Records a valid node message in the registry.
    fn apply(&self, body: &[u8], accepted_capabilities: Option<Vec<String>>) {
        let Ok(message) = protocol::read(body) else {
            return;
        };
        let raw = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("params").cloned());
        let p = message.params;
        match message.method.as_str() {
            "node.hello" => self.registry.hello(nodes::Node {
                id: p.node_id,
                organization_id: p.organization_id,
                accepted_capabilities: accepted_capabilities.unwrap_or_else(|| {
                    negotiate_node_capabilities(
                        &p.capabilities,
                        self.database.is_some(),
                        self.command_keys.is_some(),
                        self.node_ca.is_some(),
                    )
                }),
                capabilities: Some(p.capabilities),
                agentux_version: p.agentux_version,
                last_seen_at: p.occurred_at,
                applied_catalog: raw
                    .as_ref()
                    .and_then(|params| params.get("appliedCatalog"))
                    .cloned(),
                node_kind: raw
                    .as_ref()
                    .and_then(|params| params.get("nodeKind"))
                    .and_then(Value::as_str)
                    .filter(|k| matches!(*k, "workstation" | "autonomous_container"))
                    .unwrap_or_default()
                    .to_string(),
                auto_approve_permissions: raw
                    .as_ref()
                    .and_then(|params| params.get("autoApprovePermissions"))
                    .and_then(Value::as_bool),
                ..nodes::Node::default()
            }),
            "node.heartbeat" => {
                self.registry
                    .heartbeat_with(&p.node_id, &p.status, p.capacity, &p.occurred_at)
            }
            method if protocol::is_event(method) => {
                self.registry.apply(nodes::Event {
                    node_id: p.node_id,
                    organization_id: p.organization_id,
                    method: method.to_string(),
                    sequence: p.sequence,
                    occurred_at: p.occurred_at,
                    run_id: p.run_id,
                    request_id: p.request_id,
                    state: p.state,
                    harnesses: p.harnesses,
                    limits: p.limits,
                    params: raw,
                });
            }
            _ => {}
        }
    }

    /// Applies a replayed event to the in-memory node registry and waits for
    /// PostgreSQL to persist that projection before the event is acknowledged.
    async fn apply_replay_event_and_persist(&self, body: &[u8]) -> Result<(), String> {
        let message = protocol::read(body).map_err(|error| error.to_string())?;
        if !protocol::is_event(&message.method) {
            return Err("expected a node event".into());
        }
        let raw = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|value| value.get("params").cloned());
        let params = message.params;
        self.registry
            .apply_and_persist(nodes::Event {
                node_id: params.node_id,
                organization_id: params.organization_id,
                method: message.method,
                sequence: params.sequence,
                occurred_at: params.occurred_at,
                run_id: params.run_id,
                request_id: params.request_id,
                state: params.state,
                harnesses: params.harnesses,
                limits: params.limits,
                params: raw,
            })
            .await
            .map(|_| ())
    }

    /// Advances mission coordination after the authenticated event and its
    /// Office projection have committed in the node event ledger transaction.
    async fn project(&self, method: &str, body: &[u8]) {
        let Some(params) = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| v.get("params").cloned())
        else {
            return;
        };
        let Some(event) = office::from_node_event(method, &params) else {
            return;
        };
        let org = event.organization_id;
        let node = event.node_id;
        let node_run = event.run_id;
        let correlation = event.correlation_id;
        let data = event.data.unwrap_or(Value::Null);
        let error = data["error"]
            .as_str()
            .or_else(|| data["error"]["message"].as_str())
            .unwrap_or_default()
            .to_string();
        self.changed.notify_waiters();
        let engine = self.engine();
        let nodes = NodesVia(self);
        if method == "command.completed" && data["method"].as_str() == Some("catalog.apply") {
            let (status, conflicts, failure) = catalogs::completed(&data);
            let command_id = data["commandId"].as_str().unwrap_or_default();
            match self
                .catalogs
                .finish(
                    &org,
                    &node,
                    command_id,
                    status,
                    conflicts,
                    failure,
                    Utc::now(),
                )
                .await
            {
                Ok(Some(delivery)) => self.catalog_delivered(&delivery).await,
                Ok(None) => {}
                Err(e) => eprintln!("agentux-command: catalog: {node} in {org}: {e}"),
            }
            return;
        }
        let moved = if method == "command.completed" {
            engine
                .command_completed(
                    &org,
                    data["commandId"].as_str().unwrap_or_default(),
                    data["ok"].as_bool().unwrap_or(false),
                    &data["result"],
                    &error,
                    &nodes,
                )
                .await
        } else {
            engine
                .node_event(&org, &node_run, &correlation, method, &error, &nodes)
                .await
        };
        if let Err(e) = moved {
            eprintln!("agentux-command: missions: event {method} from {node} in {org}: {e}");
        }
    }

    /// Records what an operator did in the organization's event log, which
    /// is its audit trail: what, who, and what it touched (never secrets or
    /// prompts).
    async fn audit(&self, org: &str, event_type: &str, operator: &Principal, data: Value) {
        self.audit_as(org, event_type, Actor::of(&operator.subject), data)
            .await;
    }

    /// [`Self::audit`] for an action Command itself took (a catalog's
    /// delivery to a node).
    async fn audit_as(&self, org: &str, event_type: &str, actor: Actor, data: Value) {
        let event_id = format!("audit-{}", random_hex(12));
        let event = office::Event {
            event_id: event_id.clone(),
            event_type: event_type.into(),
            organization_id: org.into(),
            node_id: "command.audit".into(),
            occurred_at: crate::now_rfc3339(),
            correlation_id: event_id,
            actor: serde_json::to_value(actor).ok(),
            data: Some(data),
            ..office::Event::default()
        };
        match self.office.apply_event(event).await {
            Ok(()) => self.changed.notify_waiters(),
            Err(e) => eprintln!("agentux-command: audit {event_type} in {org}: {e}"),
        }
    }

    /// A node answered a catalog delivery: what it holds now, and the audit
    /// trail's record of it.
    async fn catalog_delivered(&self, delivery: &catalogs::Delivery) {
        if delivery.status == "applied" {
            self.registry.set_applied_catalog(
                &delivery.node_id,
                &delivery.organization_id,
                json!({
                    "organizationId": delivery.organization_id,
                    "applyRevision": delivery.apply_revision,
                    "catalogVersion": delivery.catalog_version,
                    "sha256": delivery.sha256,
                }),
            );
        }
        let mut data = json!({
            "nodeId": delivery.node_id,
            "catalogVersion": delivery.catalog_version,
            "applyRevision": delivery.apply_revision,
            "sha256": delivery.sha256,
            "commandId": delivery.command_id,
            "status": delivery.status,
        });
        if delivery.conflicts.as_array().is_some_and(|c| !c.is_empty()) {
            data["conflicts"] = delivery.conflicts.clone();
        }
        if let Some(code) = delivery.error.as_ref().and_then(|e| e.get("code")) {
            data["code"] = code.clone();
        }
        self.audit_as(
            &delivery.organization_id,
            "catalog.delivery",
            Actor {
                kind: "service".into(),
                id: "agentux-command".into(),
            },
            data,
        )
        .await;
    }

    /// The mission engine over this server's stores.
    fn engine(&self) -> missions::Engine {
        let engine = missions::Engine::new(
            self.runs.clone(),
            self.definitions.clone(),
            self.office.clone(),
        );
        match &self.peers {
            Some((peers, config)) => engine.with_peers(peers.clone(), config.clone()),
            None => engine,
        }
    }

    /// Where nodes reach this server: AGENTUX_COMMAND_NODE_URL, else
    /// [`Self::base_url`].
    fn node_url(&self, headers: &HeaderMap) -> String {
        if !self.node_url.is_empty() {
            return self.node_url.clone();
        }
        self.base_url(headers)
    }

    /// This server's own origin: AGENTUX_COMMAND_PUBLIC_URL, else the
    /// request's host.
    fn base_url(&self, headers: &HeaderMap) -> String {
        if !self.public_url.is_empty() {
            return self.public_url.clone();
        }
        // Forwarded headers are only safe when a trusted proxy is known to
        // overwrite them. Command has no proxy-trust configuration, so never
        // use client-supplied X-Forwarded-* values for the CSRF origin check.
        // TLS deployments set AGENTUX_COMMAND_PUBLIC_URL to their canonical
        // HTTPS origin.
        let host = headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("");
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{host}")
    }
}

/// Readiness (`/readyz`, and `/healthz` as before): the process and its
/// database. 503 while the database does not answer.
async fn healthz(State(s): AppState) -> Response {
    match s.office.ping().await {
        Ok(()) => reply(StatusCode::OK, json!({"status": "ok", "database": "ok"})),
        Err(_) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"status": "unavailable", "database": "unreachable"}),
        ),
    }
}

/// Liveness: the process answers, whatever its dependencies do. A container
/// manager restarts Command when this fails, not when its database is down.
async fn livez() -> Response {
    reply(StatusCode::OK, json!({"status": "alive"}))
}

async fn metrics_endpoint(State(s): AppState, headers: HeaderMap) -> Response {
    let Some(expected) = s.metrics_token.as_ref().map(|src| src.get()) else {
        return not_found().await;
    };
    let supplied = bearer(&headers);
    if supplied.len() != expected.len()
        || !bool::from(supplied.as_bytes().ct_eq(expected.as_bytes()))
    {
        return error(StatusCode::UNAUTHORIZED, "metrics bearer token required");
    }

    let mut output = s.metrics.render_http();
    output.push_str("# HELP command_database_configured Whether PostgreSQL is configured.\n# TYPE command_database_configured gauge\n");
    output.push_str(&format!(
        "command_database_configured {}\n",
        u8::from(s.database.is_some())
    ));
    output.push_str("# HELP command_event_sink_configured Whether the optional event delivery sink is configured.\n# TYPE command_event_sink_configured gauge\n");
    output.push_str(&format!(
        "command_event_sink_configured {}\n",
        u8::from(s.event_sink_configured)
    ));
    output.push_str("# HELP command_event_retention_enabled Whether the optional archive-before-prune job is enabled.\n# TYPE command_event_retention_enabled gauge\n");
    output.push_str(&format!(
        "command_event_retention_enabled {}\n",
        u8::from(s.event_retention_enabled)
    ));
    let db_ready = if let Some(pool) = &s.database {
        match pool.get().await {
            Ok(client) => match client.query_one(
                "SELECT (SELECT count(*) FROM office_outbox WHERE delivered_at IS NULL)::bigint,\n                        (SELECT count(*) FROM office_outbox WHERE delivered_at IS NULL AND last_error IS NOT NULL)::bigint,\n                        COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) FROM office_outbox WHERE delivered_at IS NULL), 0)::double precision,\n                        (SELECT COALESCE(sum(n_live_tup), 0)::bigint FROM pg_stat_user_tables WHERE relname LIKE 'office_events_p%')::bigint,\n                        pg_database_size(current_database())::bigint",
                &[],
            ).await {
                Ok(row) => {
                    output.push_str("# HELP command_event_outbox_pending_events Undelivered events currently in the database outbox.\n# TYPE command_event_outbox_pending_events gauge\n");
                    output.push_str(&format!("command_event_outbox_pending_events {}\n", row.get::<_, i64>(0)));
                    output.push_str("# HELP command_event_outbox_failed_events Undelivered outbox events with at least one failed delivery attempt.\n# TYPE command_event_outbox_failed_events gauge\n");
                    output.push_str(&format!("command_event_outbox_failed_events {}\n", row.get::<_, i64>(1)));
                    output.push_str("# HELP command_event_outbox_oldest_age_seconds Age of the oldest undelivered event.\n# TYPE command_event_outbox_oldest_age_seconds gauge\n");
                    output.push_str(&format!("command_event_outbox_oldest_age_seconds {}\n", row.get::<_, f64>(2)));
                    output.push_str("# HELP command_office_events_estimated_rows Estimated event rows retained in the Office event log (PostgreSQL statistics).\n# TYPE command_office_events_estimated_rows gauge\n");
                    output.push_str(&format!("command_office_events_estimated_rows {}\n", row.get::<_, i64>(3)));
                    output.push_str("# HELP command_database_size_bytes PostgreSQL database size in bytes.\n# TYPE command_database_size_bytes gauge\n");
                    output.push_str(&format!("command_database_size_bytes {}\n", row.get::<_, i64>(4)));
                    1
                }
                Err(_) => 0,
            },
            Err(_) => 0,
        }
    } else {
        0
    };
    output.push_str("# HELP command_database_ready Whether PostgreSQL answered the metrics scrape query.\n# TYPE command_database_ready gauge\n");
    output.push_str(&format!("command_database_ready {db_ready}\n"));
    output.push_str("# HELP command_mission_schedule_occurrences Current scheduled mission occurrences by fixed lifecycle state.\n# TYPE command_mission_schedule_occurrences gauge\n");
    output.push_str("# HELP command_mission_schedule_lag_seconds Age of the oldest pending due schedule occurrence.\n# TYPE command_mission_schedule_lag_seconds gauge\n");
    if let Some(pool) = &s.database {
        if let Ok(client) = pool.get().await
            && let Ok(row) = client.query_one(
                "SELECT count(*) FILTER (WHERE status='pending')::bigint, count(*) FILTER (WHERE status='failed')::bigint, count(*) FILTER (WHERE status='dispatched')::bigint, count(*) FILTER (WHERE status='skipped')::bigint, COALESCE(EXTRACT(EPOCH FROM (now()-min(scheduled_for) FILTER (WHERE status='pending'))),0)::double precision FROM mission_schedule_occurrences",
                &[],
            ).await {
                for (index, state) in ["pending", "failed", "dispatched", "skipped"].iter().enumerate() {
                    output.push_str(&format!("command_mission_schedule_occurrences{{state=\"{state}\"}} {}\n", row.get::<_, i64>(index)));
                }
                output.push_str(&format!("command_mission_schedule_lag_seconds {}\n", row.get::<_, f64>(4)));
        }
    } else {
        for state in ["pending", "failed", "dispatched", "skipped"] {
            output.push_str(&format!(
                "command_mission_schedule_occurrences{{state=\"{state}\"}} 0\n"
            ));
        }
        output.push_str("command_mission_schedule_lag_seconds 0\n");
    }

    let mut running = 0usize;
    let mut waiting = 0usize;
    let mut oldest_waiting_age = 0i64;
    let mut oldest_capacity_waiting_age = 0i64;
    let mut waiting_by_reason = std::collections::BTreeMap::from([
        (missions::WAIT_CAPACITY, 0usize),
        (missions::WAIT_NODE_UNAVAILABLE, 0usize),
        (missions::WAIT_HUMAN_GATE, 0usize),
        (missions::WAIT_NODE_CONFIRMATION, 0usize),
        (missions::WAIT_DELEGATION, 0usize),
        ("other", 0usize),
    ]);
    if let Ok(runs) = s.runs.active(None).await {
        for run in runs {
            match run.status.as_str() {
                missions::RUNNING => running += 1,
                missions::WAITING => {
                    waiting += 1;
                    let age = (chrono::Utc::now() - run.updated_at).num_seconds().max(0);
                    oldest_waiting_age = oldest_waiting_age.max(age);
                    let reason = match run.waiting_reason.as_str() {
                        missions::WAIT_CAPACITY => {
                            oldest_capacity_waiting_age = oldest_capacity_waiting_age.max(age);
                            missions::WAIT_CAPACITY
                        }
                        missions::WAIT_NODE_UNAVAILABLE => missions::WAIT_NODE_UNAVAILABLE,
                        missions::WAIT_HUMAN_GATE => missions::WAIT_HUMAN_GATE,
                        missions::WAIT_NODE_CONFIRMATION => missions::WAIT_NODE_CONFIRMATION,
                        missions::WAIT_DELEGATION => missions::WAIT_DELEGATION,
                        _ => "other",
                    };
                    *waiting_by_reason.entry(reason).or_insert(0) += 1;
                }
                _ => {}
            }
        }
    }
    output.push_str("# HELP command_mission_runs Current active mission runs by fixed lifecycle state.\n# TYPE command_mission_runs gauge\n");
    output.push_str(&format!("command_mission_runs{{state=\"running\"}} {running}\ncommand_mission_runs{{state=\"waiting\"}} {waiting}\n"));
    output.push_str("# HELP command_mission_waiting_oldest_age_seconds Age of the oldest currently waiting mission.\n# TYPE command_mission_waiting_oldest_age_seconds gauge\n");
    output.push_str(&format!(
        "command_mission_waiting_oldest_age_seconds {oldest_waiting_age}\n"
    ));
    output.push_str("# HELP command_mission_runs_waiting Currently waiting mission runs by fixed reason.\n# TYPE command_mission_runs_waiting gauge\n");
    for (reason, count) in waiting_by_reason {
        output.push_str(&format!(
            "command_mission_runs_waiting{{reason=\"{reason}\"}} {count}\n"
        ));
    }
    output.push_str("# HELP command_mission_runs_waiting_capacity_oldest_age_seconds Age of the oldest mission run waiting for node capacity.\n# TYPE command_mission_runs_waiting_capacity_oldest_age_seconds gauge\n");
    output.push_str(&format!(
        "command_mission_runs_waiting_capacity_oldest_age_seconds {oldest_capacity_waiting_age}\n"
    ));

    let nodes = s.registry.list();
    let mut presence = [0usize; 3];
    let mut connected = [0usize; 2];
    let mut max_age = 0i64;
    for node in nodes {
        match node.presence.as_str() {
            "online" => presence[0] += 1,
            "degraded" => presence[1] += 1,
            _ => presence[2] += 1,
        }
        if s.hub.connected(&node.id) {
            connected[0] += 1;
        } else {
            connected[1] += 1;
        }
        if let Ok(seen) = chrono::DateTime::parse_from_rfc3339(&node.last_seen_at) {
            max_age = max_age.max(
                (chrono::Utc::now() - seen.with_timezone(&chrono::Utc))
                    .num_seconds()
                    .max(0),
            );
        }
    }
    output.push_str(
        "# HELP command_nodes Nodes by heartbeat-derived presence.\n# TYPE command_nodes gauge\n",
    );
    for (state, count) in ["online", "degraded", "offline"].into_iter().zip(presence) {
        output.push_str(&format!("command_nodes{{presence=\"{state}\"}} {count}\n"));
    }
    output.push_str("# HELP command_node_connections Node protocol connections by fixed state.\n# TYPE command_node_connections gauge\n");
    output.push_str(&format!("command_node_connections{{state=\"connected\"}} {}\ncommand_node_connections{{state=\"disconnected\"}} {}\n", connected[0], connected[1]));
    output.push_str("# HELP command_node_heartbeat_max_age_seconds Maximum age of a known node heartbeat in seconds.\n# TYPE command_node_heartbeat_max_age_seconds gauge\n");
    output.push_str(&format!(
        "command_node_heartbeat_max_age_seconds {max_age}\n"
    ));

    Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )
        .body(axum::body::Body::from(output))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn instance(State(s): AppState) -> Response {
    reply(
        StatusCode::OK,
        serde_json::to_value(enrollment::Instance::new(&s.instance)).unwrap_or_default(),
    )
}

#[derive(Deserialize, Default)]
struct NodesQuery {
    #[serde(rename = "includeArchived", default)]
    include_archived: bool,
}

async fn list_nodes(
    State(s): AppState,
    Query(query): Query<NodesQuery>,
    headers: HeaderMap,
) -> Response {
    // Node telemetry names repositories, agents and spend: operators only,
    // and only their organizations' nodes.
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    if !operator.can_somewhere(auth::ORGANIZATION_READ) {
        return error(
            StatusCode::FORBIDDEN,
            "organization.read capability required",
        );
    }
    let archived_ephemeral: std::collections::HashSet<String> = if query.include_archived {
        std::collections::HashSet::new()
    } else {
        s.enroll
            .credentials()
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|c| c.ephemeral && c.revoked_at.is_some())
            .map(|c| c.node_id)
            .collect()
    };
    let mut list = s.registry.list();
    list.retain(|node| {
        operator.can(&node.organization_id, auth::ORGANIZATION_READ)
            && !archived_ephemeral.contains(&node.id)
    });
    for node in &mut list {
        node.connected = s.hub.connected(&node.id);
    }
    reply(
        StatusCode::OK,
        serde_json::to_value(list).unwrap_or_default(),
    )
}

/// Org-scoped queue of mission runs waiting specifically for node capacity,
/// plus current capacity summary by node kind for external autoscalers
/// (ADR 0032 Phase 3). Authorized with `organization.read` or `node.enroll`.
async fn capacity_queue(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    if !operator.can(&org, auth::ORGANIZATION_READ) && !operator.can(&org, auth::NODE_ENROLL) {
        return forbidden(auth::NODE_ENROLL, &org);
    }
    let active = match s.runs.active(Some(&org)).await {
        Ok(runs) => runs,
        Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    };
    let now = Utc::now();
    let mut waiting_capacity_runs = 0usize;
    let mut oldest_waiting_seconds = 0i64;
    let mut groups: std::collections::BTreeMap<(Option<String>, Vec<String>), (usize, i64)> =
        std::collections::BTreeMap::new();
    for run in active {
        if run.status != missions::WAITING || run.waiting_reason != missions::WAIT_CAPACITY {
            continue;
        }
        waiting_capacity_runs += 1;
        let age = (now - run.updated_at).num_seconds().max(0);
        oldest_waiting_seconds = oldest_waiting_seconds.max(age);
        let req = run.waiting_requirements.unwrap_or_default();
        let entry = groups
            .entry((req.node_kind, req.harnesses))
            .or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.max(age);
    }
    let by_requirement: Vec<Value> = groups
        .into_iter()
        .map(|((node_kind, harnesses), (waiting_runs, oldest))| {
            json!({
                "nodeKind": node_kind,
                "harnesses": harnesses,
                "waitingRuns": waiting_runs,
                "oldestWaitingSeconds": oldest,
            })
        })
        .collect();

    let ephemeral_ids: std::collections::HashSet<String> = s
        .enroll
        .credentials()
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|c| c.organization_id == org && c.ephemeral && c.revoked_at.is_none())
        .map(|c| c.node_id)
        .collect();
    let org_nodes = s.registry.list();
    let mut autonomous_nodes: Vec<Value> = org_nodes
        .iter()
        .filter(|node| {
            node.organization_id == org
                && node.node_kind == "autonomous_container"
                && s.hub.connected(&node.id)
        })
        .map(|node| {
            json!({
                "nodeId": node.id,
                "status": node.status,
                "activeRuns": node.active_runs(),
                "maxActiveRuns": node.max_active_runs(),
                "ephemeral": ephemeral_ids.contains(&node.id),
            })
        })
        .collect();
    autonomous_nodes.sort_by(|a, b| {
        a["nodeId"]
            .as_str()
            .unwrap_or_default()
            .cmp(b["nodeId"].as_str().unwrap_or_default())
    });

    let summarize = |want_kind: &str| {
        let mut online = 0usize;
        let mut draining = 0usize;
        let mut active_runs = 0i64;
        let mut max_active_runs = 0i64;
        let mut free_slots = 0i64;
        for node in &org_nodes {
            if node.organization_id != org || node.node_kind != want_kind {
                continue;
            }
            if !s.hub.connected(&node.id) {
                continue;
            }
            if node.status == "draining" {
                draining += 1;
            } else {
                online += 1;
            }
            let a = node.active_runs();
            active_runs += a;
            if let Some(m) = node.max_active_runs() {
                max_active_runs += m;
                if node.status != "draining" {
                    free_slots += (m - a).max(0);
                }
            }
        }
        json!({
            "online": online,
            "draining": draining,
            "activeRuns": active_runs,
            "maxActiveRuns": max_active_runs,
            "freeSlots": free_slots,
        })
    };

    reply(
        StatusCode::OK,
        json!({
            "organizationId": org,
            "waitingCapacityRuns": waiting_capacity_runs,
            "oldestWaitingSeconds": oldest_waiting_seconds,
            "byRequirement": by_requirement,
            "nodes": {
                "autonomousContainer": summarize("autonomous_container"),
                "workstation": summarize("workstation"),
            },
            "autonomousNodes": autonomous_nodes,
        }),
    )
}

async fn validate_activity_scope(
    s: &Inner,
    organization_id: &str,
    node_id: &str,
    activity: &Value,
) -> Result<(), StatusCode> {
    let run_id = activity
        .get("runId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mission_id = activity
        .get("missionId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let run = match s.runs.get(organization_id, run_id).await {
        Ok(run) => run,
        Err(missions::Error::NotFound) => return Err(StatusCode::BAD_REQUEST),
        Err(missions::Error::Storage(_)) => return Err(StatusCode::SERVICE_UNAVAILABLE),
        Err(_) => return Err(StatusCode::BAD_REQUEST),
    };
    if run.mission_id != mission_id || !run.steps.values().any(|step| step.node_id == node_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

async fn accept_node_event(
    state: Arc<Inner>,
    raw: &[u8],
    message: &protocol::Message,
    organization_id: &str,
    node_id: &str,
) -> Result<i64, StatusCode> {
    let negotiated = state
        .registry
        .get(node_id)
        .filter(|node| node.organization_id == organization_id);
    if message.method == "execution.activity"
        && !negotiated.as_ref().is_some_and(|node| {
            node.accepted_capabilities
                .iter()
                .any(|capability| capability == "execution.activity.v1")
        })
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let require_contiguous = negotiated.as_ref().is_some_and(|node| {
        node.accepted_capabilities
            .iter()
            .any(|capability| capability == "node.event_replay.v1")
    });
    let mut envelope: Value = serde_json::from_slice(raw).map_err(|_| StatusCode::BAD_REQUEST)?;
    let params = envelope
        .get_mut("params")
        .and_then(Value::as_object_mut)
        .ok_or(StatusCode::BAD_REQUEST)?;
    // These values come from the authenticated HTTP credential or the
    // already-authenticated WebSocket, never from the event payload.
    params.insert(
        "organizationId".into(),
        Value::String(organization_id.into()),
    );
    params.insert("nodeId".into(), Value::String(node_id.into()));
    let params_value = Value::Object(params.clone());
    if message.method == "execution.activity" {
        let activity = params_value
            .get("activity")
            .ok_or(StatusCode::BAD_REQUEST)?;
        let typed: auxp::activity::Activity =
            serde_json::from_value(activity.clone()).map_err(|_| StatusCode::BAD_REQUEST)?;
        typed.validate().map_err(|_| StatusCode::BAD_REQUEST)?;
        let normalized = serde_json::to_value(&typed).map_err(|_| StatusCode::BAD_REQUEST)?;
        if normalized != *activity {
            return Err(StatusCode::BAD_REQUEST);
        }
        // An artifact removal needs the whole artifact lifecycle negotiated,
        // and under it a reference names an exact revision on this very node.
        let accepted: Vec<String> = negotiated
            .as_ref()
            .map(|node| node.accepted_capabilities.clone())
            .unwrap_or_default();
        let accepted: Vec<&str> = accepted.iter().map(String::as_str).collect();
        auxp::validate_with_capabilities(&envelope, &accepted)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        if accepted.contains(&ARTIFACT_LIFECYCLE_CAPABILITY)
            && let auxp::activity::ActivityKind::ArtifactAvailable { artifacts, .. } = &typed.kind
            && artifacts.iter().any(|reference| {
                !is_sha256(&reference.sha256)
                    || reference.uri
                        != format!(
                            "artifact://{node_id}/{}/{}",
                            reference.artifact_id, reference.sha256
                        )
            })
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        validate_activity_scope(&state, organization_id, node_id, activity).await?;
    }
    let event_id = params_value
        .get("eventId")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let sequence = params_value
        .get("sequence")
        .and_then(Value::as_i64)
        .filter(|sequence| *sequence > 0)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let mut identity_params = params_value.clone();
    identity_params
        .as_object_mut()
        .expect("protocol params are an object")
        .remove("messageId");
    let serialized_params =
        serde_json::to_vec(&identity_params).map_err(|_| StatusCode::BAD_REQUEST)?;
    let payload_digest = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(serialized_params))
    };
    let ledger_event = office::NodeEvent {
        organization_id: organization_id.into(),
        node_id: node_id.into(),
        method: message.method.clone(),
        event_id: event_id.into(),
        sequence,
        payload_digest,
    };
    let projection = office::from_node_event(&message.method, &params_value);
    let receipt = state
        .office
        .record_node_event(ledger_event, projection, require_contiguous)
        .await
        .map_err(|e| match e {
            office::Error::Storage(_) => StatusCode::SERVICE_UNAVAILABLE,
            office::Error::Conflict(_) => StatusCode::CONFLICT,
            office::Error::Invalid(_) => StatusCode::BAD_REQUEST,
        })?;
    let body = serde_json::to_vec(&envelope).map_err(|_| StatusCode::BAD_REQUEST)?;
    if require_contiguous {
        state
            .apply_replay_event_and_persist(&body)
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    } else if !receipt.duplicate {
        state.apply(&body, None);
    }
    if !receipt.duplicate {
        state.project(&message.method, &body).await;
    }
    if require_contiguous && receipt.contiguous_sequence > 0 && state.hub.connected(node_id) {
        schedule_event_ack(
            state,
            organization_id.to_string(),
            node_id.to_string(),
            receipt.contiguous_sequence,
        );
    }
    Ok(receipt.contiguous_sequence)
}

fn schedule_event_ack(state: Arc<Inner>, organization_id: String, node_id: String, through: i64) {
    tokio::spawn(async move {
        let command_id = format!("ack-{}", random_hex(12));
        let params = node_command_params(&state, &organization_id, &node_id, &command_id);
        let mut params = params;
        params.insert("throughSequence".into(), json!(through));
        if let Err(error) = tokio::time::timeout(
            Duration::from_secs(10),
            state.command(&node_id, "node.events.ack", params),
        )
        .await
        {
            eprintln!(
                "agentux-command: node event acknowledgement timed out for {node_id}: {error}"
            );
        }
    });
}

fn node_command_params(
    state: &Inner,
    organization_id: &str,
    node_id: &str,
    command_id: &str,
) -> Map<String, Value> {
    Map::from_iter([
        ("protocolVersion".into(), json!("v1")),
        ("organizationId".into(), json!(organization_id)),
        ("nodeId".into(), json!(node_id)),
        ("messageId".into(), json!(command_id)),
        ("commandId".into(), json!(command_id)),
        ("occurredAt".into(), json!(crate::now_rfc3339())),
        ("commandInstanceId".into(), json!(state.instance)),
    ])
}

/// Sends a node the organization's catalog in force, in the background,
/// if it accepted `organization.catalog.v1` and does not hold it yet.
fn schedule_catalog_delivery(state: Arc<Inner>, organization_id: String, node_id: String) {
    tokio::spawn(deliver_catalog(state, organization_id, node_id));
}

/// Sends the catalog in force to every node of `organization_id` that can
/// take it.
fn schedule_catalog_deliveries(state: &Arc<Inner>, organization_id: &str) {
    for node in state.registry.list() {
        if node.organization_id == organization_id {
            schedule_catalog_delivery(state.clone(), organization_id.into(), node.id);
        }
    }
}

/// One `catalog.apply` to one node (command#57, protocol ADR 0021): what to
/// send is decided under [`Inner::catalog_decisions`], recorded with a
/// revision above any the node holds, sent, and its answer recorded and
/// audited. A node without the capability, or not connected, is sent
/// nothing now; it is sent the catalog when it connects.
async fn deliver_catalog(s: Arc<Inner>, organization_id: String, node_id: String) {
    let Some(node) = s
        .registry
        .get(&node_id)
        .filter(|node| node.organization_id == organization_id)
    else {
        return;
    };
    if !node
        .accepted_capabilities
        .iter()
        .any(|c| c == catalogs::CAPABILITY)
        || !s.hub.connected(&node_id)
    {
        return;
    }
    let decided = {
        let _deciding = s.catalog_decisions.lock().await;
        let current = s.catalogs.current(&organization_id).await;
        let delivery = s.catalogs.delivery(&organization_id, &node_id).await;
        match (current, delivery) {
            (Ok(Some(current)), Ok(delivery)) => {
                let applied = catalogs::Applied::from_node(&node);
                match catalogs::next(&current, applied.as_ref(), delivery.as_ref(), Utc::now()) {
                    catalogs::Next::Applied | catalogs::Next::Wait => None,
                    catalogs::Next::Send { above } => {
                        let command_id = format!("catalog-{}", random_hex(12));
                        match s
                            .catalogs
                            .begin(&node_id, &current, &command_id, above, Utc::now())
                            .await
                        {
                            Ok(revision) => Some((current, revision, command_id)),
                            Err(e) => {
                                eprintln!("agentux-command: catalog: {node_id}: {e}");
                                None
                            }
                        }
                    }
                }
            }
            (Ok(None), _) => None,
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("agentux-command: catalog: {node_id} in {organization_id}: {e}");
                None
            }
        }
    };
    let Some((current, revision, command_id)) = decided else {
        return;
    };
    let mut params = Map::new();
    for (key, value) in [
        ("protocolVersion", json!("v1")),
        ("organizationId", json!(organization_id)),
        ("nodeId", json!(node_id)),
        ("messageId", json!(command_id)),
        ("commandId", json!(command_id)),
        (
            "occurredAt",
            json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        ),
        ("commandInstanceId", json!(s.instance)),
        ("applyRevision", json!(revision)),
        ("catalogVersion", json!(current.catalog_version)),
        ("sha256", json!(current.sha256)),
        ("content", json!(current.content)),
    ] {
        params.insert(key.into(), value);
    }
    let answer = tokio::time::timeout(
        COMMAND_TIMEOUT,
        s.command(&node_id, "catalog.apply", params),
    )
    .await;
    let (status, conflicts, failure) = match &answer {
        Ok(Ok(answer)) => catalogs::outcome(answer),
        Ok(Err(e)) => (
            "unreachable",
            json!([]),
            Some(json!({"message": e.to_string(), "retryable": true})),
        ),
        Err(_) => (
            "unreachable",
            json!([]),
            Some(json!({"message": "the node did not answer in time", "retryable": true})),
        ),
    };
    match s
        .catalogs
        .finish(
            &organization_id,
            &node_id,
            &command_id,
            status,
            conflicts,
            failure,
            Utc::now(),
        )
        .await
    {
        Ok(Some(delivery)) => s.catalog_delivered(&delivery).await,
        Ok(None) => {}
        Err(e) => eprintln!("agentux-command: catalog: {node_id} in {organization_id}: {e}"),
    }
}

/// Makes `definition`'s catalog section the one in force, unless it is
/// already (a publication that left the catalog as it was assigns nothing;
/// a rollback to the section in force is refused by its caller).
async fn assign_catalog(
    s: &Arc<Inner>,
    operator: &Principal,
    definition: &definitions::Definition,
    reason: &str,
) -> Result<Option<catalogs::Assignment>, String> {
    let organization_id = &definition.organization_id;
    let section = catalogs::section(&definition.document);
    let current = s.catalogs.current(organization_id).await?;
    let unchanged = match &current {
        Some(current) => current.section == section,
        None => section.is_null(),
    };
    if unchanged {
        return Ok(None);
    }
    let assigned = s
        .catalogs
        .assign(catalogs::Assignment::of(
            organization_id,
            definition.definition_version,
            section,
            reason,
            &Actor::of(&operator.subject),
            Utc::now(),
        ))
        .await?;
    let (nodes, unsupported): (Vec<_>, Vec<_>) = s
        .registry
        .list()
        .into_iter()
        .filter(|node| &node.organization_id == organization_id)
        .partition(|node| {
            node.accepted_capabilities
                .iter()
                .any(|c| c == catalogs::CAPABILITY)
        });
    s.audit(
        organization_id,
        "catalog.assigned",
        operator,
        json!({
            "catalogVersion": assigned.catalog_version,
            "assignment": assigned.assignment,
            "sha256": assigned.sha256,
            "reason": reason,
            "nodes": nodes.iter().map(|n| &n.id).collect::<Vec<_>>(),
            "unsupportedNodes": unsupported.iter().map(|n| &n.id).collect::<Vec<_>>(),
        }),
    )
    .await;
    schedule_catalog_deliveries(s, organization_id);
    Ok(Some(assigned))
}

/// The organization's catalog in force and where each node stands
/// (command#57).
async fn organization_catalog(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    let current = match s.catalogs.current(&org).await {
        Ok(current) => current,
        Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let deliveries = match s.catalogs.deliveries(&org).await {
        Ok(list) => list,
        Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, &e),
    };
    let nodes: Vec<Value> = s
        .registry
        .list()
        .into_iter()
        .filter(|node| node.organization_id == org)
        .map(|node| {
            let capable = node
                .accepted_capabilities
                .iter()
                .any(|c| c == catalogs::CAPABILITY);
            let applied = catalogs::Applied::from_node(&node);
            let delivery = deliveries.iter().find(|d| d.node_id == node.id);
            json!({
                "nodeId": node.id,
                "capability": capable,
                "connected": s.hub.connected(&node.id),
                "status": catalogs::node_status(capable, current.as_ref(), applied.as_ref(), delivery),
                "appliedCatalog": node.applied_catalog,
                "delivery": delivery,
            })
        })
        .collect();
    reply(
        StatusCode::OK,
        json!({"organizationId": org, "current": current, "nodes": nodes}),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CatalogRollback {
    definition_version: i64,
}

/// Puts an earlier published version's catalog back in force: a new
/// assignment, which nodes get as a newer revision.
async fn rollback_catalog(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::ORGANIZATION_PUBLISH).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(request) = parse::<CatalogRollback>(&body, 1 << 10) else {
        return error(StatusCode::BAD_REQUEST, "definitionVersion is required");
    };
    let definition = match s.definitions.get(&org, request.definition_version).await {
        Ok(definition) if definition.status == "published" => definition,
        Ok(_) => {
            return error(
                StatusCode::CONFLICT,
                "only a published version's catalog can be put back",
            );
        }
        Err(e) => return definition_error(e),
    };
    match assign_catalog(&s, &operator, &definition, "rollback").await {
        Ok(Some(assigned)) => reply(StatusCode::OK, json!({"current": assigned})),
        Ok(None) => error(
            StatusCode::CONFLICT,
            "that version's catalog is the one in force",
        ),
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, &e),
    }
}

/// Sends Command's keys to a node that negotiated `command.signatures.v1`
/// (agentux-protocol ADR 0022), once per command connection: a node without
/// keys takes them on first use, a node with them checks the command with
/// the keys it holds. The node answers with the trust anchor it uses and
/// whether it is confirmed, which the audit log keeps.
fn schedule_node_keys(state: Arc<Inner>, organization_id: String, node_id: String) {
    tokio::spawn(deliver_node_keys(state, organization_id, node_id));
}

async fn deliver_node_keys(s: Arc<Inner>, organization_id: String, node_id: String) {
    let Some(keys) = s.command_keys.clone() else {
        return;
    };
    if !node_accepted(&s, &organization_id, &node_id, auxp::signature::CAPABILITY)
        || !s.hub.connected(&node_id)
    {
        return;
    }
    let command_id = format!("keys-{}", random_hex(12));
    let mut params = Map::new();
    for (key, value) in [
        ("protocolVersion", json!("v1")),
        ("organizationId", json!(organization_id)),
        ("nodeId", json!(node_id)),
        ("messageId", json!(command_id)),
        ("commandId", json!(command_id)),
        (
            "occurredAt",
            json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        ),
        ("commandInstanceId", json!(s.instance)),
        ("caCertificates", json!(keys.trust().ca_certificates)),
        ("commandKeys", json!(keys.trust().command_keys)),
    ] {
        params.insert(key.into(), value);
    }
    let answer =
        tokio::time::timeout(COMMAND_TIMEOUT, s.command(&node_id, "node.keys", params)).await;
    let mut data =
        json!({"nodeId": node_id, "commandId": command_id, "trustAnchor": keys.anchor()});
    match answer {
        Ok(Ok(answer)) => match (answer.result, answer.error) {
            (Some(result), None) => {
                data["status"] = json!(if result["trustAnchor"].as_str() == Some(keys.anchor()) {
                    "applied"
                } else {
                    "mismatch"
                });
                data["nodeTrustAnchor"] = result["trustAnchor"].clone();
                data["confirmed"] = result["confirmed"].clone();
            }
            (_, error) => {
                data["status"] = json!("refused");
                data["error"] = json!(error.map(|e| e.message));
            }
        },
        Ok(Err(e)) => {
            data["status"] = json!("unreachable");
            data["error"] = json!(e.to_string());
        }
        Err(_) => {
            data["status"] = json!("unreachable");
            data["error"] = json!("the node did not answer in time");
        }
    }
    if data["status"] != "unreachable" {
        let mut trust = json!({"status": data["status"], "at": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)});
        for (from, to) in [
            ("nodeTrustAnchor", "trustAnchor"),
            ("confirmed", "confirmed"),
        ] {
            if !data[from].is_null() {
                trust[to] = data[from].clone();
            }
        }
        s.registry
            .set_command_trust(&node_id, &organization_id, trust);
    }
    s.audit_as(
        &organization_id,
        "node.keys.delivery",
        definitions::Actor {
            kind: "service".into(),
            id: "agentux-command".into(),
        },
        data,
    )
    .await;
}

fn schedule_node_resume(state: Arc<Inner>, organization_id: String, node_id: String) {
    tokio::spawn(resume_node(state, organization_id, node_id));
}

fn node_accepted(state: &Inner, organization_id: &str, node_id: &str, capability: &str) -> bool {
    state.registry.get(node_id).is_some_and(|node| {
        node.organization_id == organization_id
            && node.accepted_capabilities.iter().any(|c| c == capability)
    })
}

/// What one `node.resume` told Command.
enum ResumeOutcome {
    /// Replay is running, or there was nothing to replay.
    Replaying,
    /// The node no longer holds events after `cursor`.
    CursorExpired { cursor: i64 },
    /// Nothing more to do on this connection (logged).
    Stopped,
}

/// Resumes a node's event stream. When the node no longer holds the events
/// after Command's cursor and both sides negotiated
/// `node.snapshot_checkpoint.v1`, Command takes an atomic checkpoint and
/// resumes once more from its high-water mark; otherwise it refreshes the
/// node's runs with per-run `run.snapshot` (the legacy path).
async fn resume_node(state: Arc<Inner>, organization_id: String, node_id: String) {
    if !node_accepted(&state, &organization_id, &node_id, EVENT_REPLAY_CAPABILITY) {
        return;
    }
    let checkpoints = node_accepted(
        &state,
        &organization_id,
        &node_id,
        SNAPSHOT_CHECKPOINT_CAPABILITY,
    );
    if checkpoints && !acknowledge_pending_checkpoint(&state, &organization_id, &node_id).await {
        return;
    }
    let mut recovered = false;
    loop {
        match resume_once(&state, &organization_id, &node_id).await {
            ResumeOutcome::Replaying | ResumeOutcome::Stopped => return,
            ResumeOutcome::CursorExpired { cursor } => {
                if checkpoints && !recovered {
                    match recover_node_checkpoint(&state, &organization_id, &node_id, cursor).await
                    {
                        CheckpointOutcome::Acknowledged => {
                            // Events after the checkpoint are replayed and
                            // applied in order like any others.
                            recovered = true;
                            continue;
                        }
                        CheckpointOutcome::Committed => return,
                        CheckpointOutcome::Failed => {}
                    }
                }
                recover_node_run_snapshots(state, organization_id, node_id).await;
                return;
            }
        }
    }
}

async fn resume_once(state: &Arc<Inner>, organization_id: &str, node_id: &str) -> ResumeOutcome {
    let cursor = match state
        .office
        .node_event_cursor(organization_id, node_id)
        .await
    {
        Ok(cursor) => cursor,
        Err(error) => {
            eprintln!("agentux-command: cannot read replay cursor for {node_id}: {error}");
            return ResumeOutcome::Stopped;
        }
    };
    let command_id = format!("resume-{}", random_hex(12));
    let mut params = node_command_params(state, organization_id, node_id, &command_id);
    params.insert("lastAcknowledgedSequence".into(), json!(cursor));
    let response = tokio::time::timeout(
        Duration::from_secs(30),
        state.command(node_id, "node.resume", params),
    )
    .await;
    let response = match response {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            eprintln!("agentux-command: cannot resume node event stream for {node_id}: {error}");
            return ResumeOutcome::Stopped;
        }
        Err(_) => {
            eprintln!("agentux-command: node event replay timed out for {node_id}");
            return ResumeOutcome::Stopped;
        }
    };
    if let Some(error) = response.error {
        eprintln!(
            "agentux-command: node {node_id} refused event replay: {}",
            error.message
        );
        return ResumeOutcome::Stopped;
    }
    let Some(result) = response.result else {
        eprintln!("agentux-command: node {node_id} returned no event replay result");
        return ResumeOutcome::Stopped;
    };
    let replay: auxp::replay::ReplayResult =
        match serde_json::from_value::<auxp::replay::ReplayResult>(result) {
            Ok(replay) if replay.validate().is_ok() => replay,
            _ => {
                eprintln!("agentux-command: node {node_id} returned invalid event replay metadata");
                return ResumeOutcome::Stopped;
            }
        };
    if replay.node_id != node_id || replay.requested_after_sequence != cursor {
        eprintln!(
            "agentux-command: node {node_id} replay metadata does not match the authenticated request"
        );
        return ResumeOutcome::Stopped;
    }
    match replay.status {
        auxp::replay::ReplayStatus::Replay => {
            let committed = match state
                .office
                .node_event_cursor(organization_id, node_id)
                .await
            {
                Ok(committed) => committed,
                Err(error) => {
                    eprintln!(
                        "agentux-command: cannot verify replay cursor for {node_id}: {error}"
                    );
                    return ResumeOutcome::Stopped;
                }
            };
            if committed < replay.high_water_sequence {
                eprintln!(
                    "agentux-command: node {node_id} reported replay complete through {}, but Command committed only through {committed}",
                    replay.high_water_sequence
                );
            }
            ResumeOutcome::Replaying
        }
        auxp::replay::ReplayStatus::CursorExpired => ResumeOutcome::CursorExpired { cursor },
    }
}

enum CheckpointOutcome {
    /// Committed and the node accepted its ACK.
    Acknowledged,
    /// Committed, but the ACK is still pending (sent again on reconnect).
    Committed,
    /// Nothing was written; Command's cursor did not move.
    Failed,
}

/// How long one `node.snapshot` page request may wait before it is sent
/// again with the same commandId.
const SNAPSHOT_PAGE_TIMEOUT: Duration = Duration::from_secs(30);
const SNAPSHOT_PAGE_ATTEMPTS: usize = 3;

/// Takes an AUXP atomic node snapshot checkpoint: requests every page,
/// validates the complete chain from the exact bytes received, commits it
/// in one transaction, and only then acknowledges it.
async fn recover_node_checkpoint(
    state: &Arc<Inner>,
    organization_id: &str,
    node_id: &str,
    cursor: i64,
) -> CheckpointOutcome {
    use auxp::snapshot::{MAX_PAGE_BYTES, MAX_PAGE_ENTRIES, MAX_PAGES, MAX_SNAPSHOT_BYTES};

    let checkpoint_id = format!("checkpoint-{}", random_hex(12));
    let mut pages: Vec<String> = Vec::new();
    let mut total_bytes = 0usize;
    let mut page_token: Option<String> = None;
    loop {
        if pages.len() >= MAX_PAGES {
            eprintln!(
                "agentux-command: node {node_id} snapshot {checkpoint_id} has too many pages"
            );
            return CheckpointOutcome::Failed;
        }
        let command_id = format!("snapshot-{}", random_hex(12));
        let mut params = node_command_params(state, organization_id, node_id, &command_id);
        params.insert("checkpointId".into(), json!(checkpoint_id));
        params.insert("requestedAfterSequence".into(), json!(cursor));
        params.insert("pageSize".into(), json!(MAX_PAGE_ENTRIES));
        if let Some(token) = &page_token {
            params.insert("pageToken".into(), json!(token));
        }
        let mut answer = None;
        for _ in 0..SNAPSHOT_PAGE_ATTEMPTS {
            match tokio::time::timeout(
                SNAPSHOT_PAGE_TIMEOUT,
                state.command(node_id, "node.snapshot", params.clone()),
            )
            .await
            {
                Ok(Ok(response)) => {
                    answer = Some(response);
                    break;
                }
                Ok(Err(error)) => {
                    eprintln!(
                        "agentux-command: node {node_id} snapshot {checkpoint_id} interrupted: {error}"
                    );
                    return CheckpointOutcome::Failed;
                }
                Err(_) => continue,
            }
        }
        let Some(response) = answer else {
            eprintln!("agentux-command: node {node_id} snapshot {checkpoint_id} page timed out");
            return CheckpointOutcome::Failed;
        };
        if let Some(error) = response.error {
            eprintln!(
                "agentux-command: node {node_id} refused snapshot {checkpoint_id}: {}",
                error.message
            );
            return CheckpointOutcome::Failed;
        }
        let Some(raw) = response.raw_result else {
            eprintln!(
                "agentux-command: node {node_id} snapshot {checkpoint_id} page has no result"
            );
            return CheckpointOutcome::Failed;
        };
        total_bytes = total_bytes.saturating_add(raw.len());
        if raw.len() > MAX_PAGE_BYTES || total_bytes > MAX_SNAPSHOT_BYTES {
            eprintln!(
                "agentux-command: node {node_id} snapshot {checkpoint_id} exceeds the AUXP size limits"
            );
            return CheckpointOutcome::Failed;
        }
        let next = serde_json::from_str::<Value>(&raw).ok().and_then(|page| {
            page.get("nextPageToken")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
        pages.push(raw);
        match next {
            Some(token) => page_token = Some(token),
            None => break,
        }
    }

    let encoded: Vec<&[u8]> = pages.iter().map(|page| page.as_bytes()).collect();
    let chain = match auxp::snapshot::validate_page_chain(&encoded) {
        Ok(chain) => chain,
        Err(error) => {
            eprintln!(
                "agentux-command: node {node_id} snapshot {checkpoint_id} is invalid: {error}"
            );
            return CheckpointOutcome::Failed;
        }
    };
    if chain.organization_id() != organization_id
        || chain.node_id() != node_id
        || chain.checkpoint_id() != checkpoint_id
        || chain.requested_after_sequence() != cursor
    {
        eprintln!(
            "agentux-command: node {node_id} snapshot {checkpoint_id} does not match the authenticated request"
        );
        return CheckpointOutcome::Failed;
    }
    let entries = chain
        .entries()
        .map(|entry| office::CheckpointEntry {
            projection: checkpoint_projection(entry.projection_type),
            entry_id: entry.entry_id.clone(),
            state: entry.state.clone(),
            removed_at_sequence: entry.removed_at_sequence,
            run_id: entry.run_id.clone(),
        })
        .collect();
    let checkpoint = match office::NodeCheckpoint::from_validated_pages(
        organization_id.to_string(),
        node_id.to_string(),
        checkpoint_id.clone(),
        chain.snapshot_id().to_string(),
        cursor,
        chain.high_water_sequence(),
        entries,
    ) {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            eprintln!(
                "agentux-command: node {node_id} snapshot {checkpoint_id} is not a valid checkpoint: {error}"
            );
            return CheckpointOutcome::Failed;
        }
    };
    if node_accepted(
        state,
        organization_id,
        node_id,
        ARTIFACT_LIFECYCLE_CAPABILITY,
    ) && let Err(error) = checkpoint.require_artifact_lifecycle_profile()
    {
        eprintln!(
            "agentux-command: node {node_id} snapshot {checkpoint_id} is not a valid checkpoint: {error}"
        );
        return CheckpointOutcome::Failed;
    }
    if let Err(error) = state.office.apply_node_checkpoint(checkpoint).await {
        eprintln!(
            "agentux-command: cannot commit node {node_id} checkpoint {checkpoint_id}: {error}"
        );
        return CheckpointOutcome::Failed;
    }
    if let Err(error) = chain.validate_checkpoint_ack(
        organization_id,
        node_id,
        &checkpoint_id,
        chain.high_water_sequence(),
        cursor,
    ) {
        eprintln!(
            "agentux-command: node {node_id} checkpoint {checkpoint_id} ACK binding: {error}"
        );
        return CheckpointOutcome::Committed;
    }
    refresh_registry_runs(state, organization_id, node_id, &chain);
    eprintln!(
        "agentux-command: node {node_id} replay cursor expired; checkpoint {checkpoint_id} replaced its current state through sequence {}, and events {}..={} stay a history gap",
        chain.high_water_sequence(),
        cursor + 1,
        chain.high_water_sequence()
    );
    let pending = office::PendingCheckpointAck {
        checkpoint_id,
        requested_after_sequence: cursor,
        high_water_sequence: chain.high_water_sequence(),
    };
    match send_checkpoint_ack(state, organization_id, node_id, &pending).await {
        AckOutcome::Accepted => CheckpointOutcome::Acknowledged,
        AckOutcome::Refused | AckOutcome::Unreachable => CheckpointOutcome::Committed,
    }
}

fn checkpoint_projection(kind: auxp::snapshot::ProjectionType) -> office::CheckpointProjection {
    use auxp::snapshot::ProjectionType as P;
    use office::CheckpointProjection as C;
    match kind {
        P::Approval => C::Approval,
        P::Artifact => C::Artifact,
        P::Command => C::Command,
        P::Gate => C::Gate,
        P::Harness => C::Harness,
        P::Limit => C::Limit,
        P::Node => C::Node,
        P::NodeAlert => C::NodeAlert,
        P::Run => C::Run,
        P::Session => C::Session,
        P::Task => C::Task,
    }
}

/// The checkpoint's run inventory is complete: the node's cached runs become
/// exactly its current run states.
fn refresh_registry_runs(
    state: &Inner,
    organization_id: &str,
    node_id: &str,
    chain: &auxp::snapshot::SnapshotPageChain,
) {
    let runs = chain
        .entries()
        .filter(|entry| entry.projection_type == auxp::snapshot::ProjectionType::Run)
        .filter_map(|entry| {
            let state = entry.state.clone()?;
            let run_id = state.get("runId").and_then(Value::as_str)?.to_string();
            Some((run_id, state))
        })
        .collect();
    state.registry.replace_runs(node_id, organization_id, runs);
}

#[derive(Debug, PartialEq, Eq)]
enum AckOutcome {
    Accepted,
    /// The node answered with an error; it stays pending and is sent again
    /// on the next connection.
    Refused,
    /// No answer (not connected, disconnected or timed out).
    Unreachable,
}

/// Sends the checkpoint-bound ACK. Its commandId derives from the
/// checkpoint, so a resend after a restart is the same command to the node.
async fn send_checkpoint_ack(
    state: &Inner,
    organization_id: &str,
    node_id: &str,
    pending: &office::PendingCheckpointAck,
) -> AckOutcome {
    let command_id = format!("ack-{}", pending.checkpoint_id);
    let mut params = node_command_params(state, organization_id, node_id, &command_id);
    params.insert("throughSequence".into(), json!(pending.high_water_sequence));
    params.insert("acknowledgementType".into(), json!("snapshot_checkpoint"));
    params.insert("checkpointId".into(), json!(pending.checkpoint_id));
    match tokio::time::timeout(
        Duration::from_secs(10),
        state.command(node_id, "node.events.ack", params),
    )
    .await
    {
        Ok(Ok(response)) if response.error.is_none() => {
            if let Err(error) = state
                .office
                .mark_checkpoint_acknowledged(organization_id, node_id, &pending.checkpoint_id)
                .await
            {
                eprintln!(
                    "agentux-command: cannot record node {node_id} checkpoint {} ACK: {error}",
                    pending.checkpoint_id
                );
            }
            AckOutcome::Accepted
        }
        Ok(Ok(response)) => {
            eprintln!(
                "agentux-command: node {node_id} refused checkpoint {} ACK: {}",
                pending.checkpoint_id,
                response.error.map(|e| e.message).unwrap_or_default()
            );
            AckOutcome::Refused
        }
        Ok(Err(error)) => {
            eprintln!(
                "agentux-command: cannot acknowledge node {node_id} checkpoint {}: {error}",
                pending.checkpoint_id
            );
            AckOutcome::Unreachable
        }
        Err(_) => {
            eprintln!(
                "agentux-command: node {node_id} checkpoint {} ACK timed out",
                pending.checkpoint_id
            );
            AckOutcome::Unreachable
        }
    }
}

/// A checkpoint committed before a crash or a lost ACK is acknowledged
/// before Command resumes from its high-water mark. Returns whether the
/// resume may go on: a refusal is logged and does not hold the stream back,
/// an unreachable node is tried again on its next connection.
async fn acknowledge_pending_checkpoint(
    state: &Inner,
    organization_id: &str,
    node_id: &str,
) -> bool {
    let pending = match state
        .office
        .pending_checkpoint_ack(organization_id, node_id)
        .await
    {
        Ok(Some(pending)) => pending,
        Ok(None) => return true,
        Err(error) => {
            eprintln!(
                "agentux-command: cannot read node {node_id} pending checkpoint ACK: {error}"
            );
            return false;
        }
    };
    send_checkpoint_ack(state, organization_id, node_id, &pending).await != AckOutcome::Unreachable
}

async fn recover_node_run_snapshots(state: Arc<Inner>, organization_id: String, node_id: String) {
    let run_ids = state
        .registry
        .get(&node_id)
        .filter(|node| node.organization_id == organization_id)
        .map(|node| node.runs.keys().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    for run_id in run_ids {
        let command_id = format!("snapshot-{}", random_hex(12));
        let mut params = node_command_params(&state, &organization_id, &node_id, &command_id);
        params.insert("runId".into(), json!(run_id));
        let response = tokio::time::timeout(
            Duration::from_secs(30),
            state.command(&node_id, "run.snapshot", params),
        )
        .await;
        let Ok(Ok(response)) = response else {
            eprintln!(
                "agentux-command: cannot refresh run {run_id} after node {node_id} replay expiry"
            );
            continue;
        };
        if response.error.is_some() {
            eprintln!("agentux-command: node {node_id} refused snapshot for run {run_id}");
            continue;
        }
        if let Some(snapshot) = response.result {
            state
                .registry
                .snapshot(&node_id, &organization_id, &run_id, snapshot);
        }
    }
    eprintln!(
        "agentux-command: node {node_id} replay cursor expired; run snapshots refresh current node state, but do not recreate the missing Office timeline events"
    );
}

async fn message(State(s): AppState, peer: PeerInfo, headers: HeaderMap, body: Bytes) -> Response {
    if body.len() > MESSAGE_LIMIT {
        return error(StatusCode::BAD_REQUEST, "the message is too large");
    }
    let message = match protocol::read(&body) {
        Ok(message) => message,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e),
    };
    let p = &message.params;
    let mut accepted_capabilities = None;
    let auth = s
        .node_auth(
            &headers,
            peer_certificate(&peer),
            &p.node_id,
            &p.organization_id,
        )
        .await;
    if message.method == auxp::certificate::RENEW
        && matches!(auth.access, Access::Full | Access::RenewOnly)
    {
        return renew_certificate(&s, &message, &body, auth.certificate).await;
    }
    match auth.access {
        Access::None => return error(StatusCode::UNAUTHORIZED, "unknown node or token"),
        Access::RenewOnly => {
            return error(
                StatusCode::UNAUTHORIZED,
                "this certificate was replaced: renew with the pending request",
            );
        }
        Access::Pending => {
            // Until an operator approves it, a node may only say it exists.
            if message.method != "node.hello" && message.method != "node.heartbeat" {
                return reply(
                    StatusCode::FORBIDDEN,
                    json!({"error": "the node waits for an operator's approval", "instanceId": s.instance}),
                );
            }
            if message.method == "node.hello" {
                accepted_capabilities = Some(Vec::new());
                if let Some(pool) = &s.database
                    && nodes::persist::store_capabilities(pool, &p.node_id, &p.organization_id, &[])
                        .await
                        .is_err()
                {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "could not persist node capabilities",
                    );
                }
            }
            s.apply(&body, accepted_capabilities.clone());
            s.registry
                .heartbeat_with(&p.node_id, "pending_approval", None, &p.occurred_at);
        }
        Access::Full => {
            let authenticated_organization = s.node_organization(&p.node_id).await;
            if authenticated_organization.is_none()
                && !s.open_nodes
                && message.method != "node.hello"
            {
                return error(
                    StatusCode::UNAUTHORIZED,
                    "node must authenticate with node.hello first",
                );
            }
            let organization_id =
                authenticated_organization.unwrap_or_else(|| p.organization_id.clone());
            if message.method == "node.hello" {
                accepted_capabilities = Some(negotiate_node_capabilities(
                    &p.capabilities,
                    s.database.is_some(),
                    s.command_keys.is_some(),
                    s.node_ca.is_some(),
                ));
            }
            if message.method == "node.hello" {
                // A static per-node token authenticates the first hello; its
                // organization becomes the node's stored binding. Thereafter
                // requests use that binding, not the claimed organization.
                if let Some(pool) = &s.database
                    && nodes::persist::store_capabilities(
                        pool,
                        &p.node_id,
                        &organization_id,
                        accepted_capabilities.as_deref().unwrap_or_default(),
                    )
                    .await
                    .is_err()
                {
                    return error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "could not persist node capabilities",
                    );
                }
                s.apply(&body, accepted_capabilities.clone());
                schedule_node_keys(s.clone(), organization_id.clone(), p.node_id.clone());
                schedule_catalog_delivery(s.clone(), organization_id.clone(), p.node_id.clone());
            } else if protocol::is_event(&message.method) {
                match accept_node_event(s.clone(), &body, &message, &organization_id, &p.node_id)
                    .await
                {
                    Ok(_) => {}
                    Err(status) => {
                        let explanation = match status {
                            StatusCode::CONFLICT => {
                                "node event sequence or identity conflicts with the durable ledger"
                            }
                            StatusCode::SERVICE_UNAVAILABLE => "node event ledger is unavailable",
                            _ => "node event is invalid or its capability was not negotiated",
                        };
                        return error(status, explanation);
                    }
                }
            } else {
                s.apply(&body, accepted_capabilities.clone());
            }
        }
    }
    s.registry.authenticated(
        &p.node_id,
        auth.certificate.as_ref().map(|(_, held)| {
            held.not_after
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        }),
    );
    let mut result = json!({"accepted": "true", "instanceId": s.instance});
    if let Some(accepted) = accepted_capabilities {
        result["acceptedCapabilities"] = json!(accepted);
    }
    reply(
        StatusCode::ACCEPTED,
        json!({"jsonrpc": "2.0", "id": message.id, "result": result}),
    )
}

/// `node.certificate.renew` (agentux-protocol ADR 0023): the pending
/// request gets its certificate again; otherwise a node with its current
/// certificate, or with its bearer credential during the migration, gets a
/// new one for the request's key, which becomes current. The previous
/// certificate presented with another request is refused and audited.
async fn renew_certificate(
    s: &Arc<Inner>,
    message: &protocol::Message,
    body: &[u8],
    presented: Option<(certificates::Standing, certificates::Held)>,
) -> Response {
    let p = &message.params;
    let refuse = |reason: &str, detail: &str| {
        reply(
            StatusCode::OK,
            json!({"jsonrpc": "2.0", "id": message.id, "error": {
                "code": -32602, "message": reason, "data": {"reason": reason, "detail": detail}}}),
        )
    };
    let Some(ca) = s.node_ca.clone() else {
        return refuse(
            auxp::certificate::REASON_RENEWAL_REFUSED,
            "this Command issues no certificates",
        );
    };
    if !node_accepted(
        s,
        &p.organization_id,
        &p.node_id,
        auxp::certificate::CAPABILITY,
    ) {
        return refuse(
            auxp::certificate::REASON_RENEWAL_REFUSED,
            "node.certificates.v1 was not negotiated",
        );
    }
    let request = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v["params"]["certificateRequest"]
                .as_str()
                .map(str::to_string)
        })
        .and_then(|r| URL_SAFE_NO_PAD.decode(r).ok());
    let Some(request) = request else {
        return refuse(
            auxp::certificate::REASON_REQUEST_INVALID,
            "certificateRequest is not base64url",
        );
    };
    let request_sha256 = hex::encode(Sha256::digest(&request));
    let proof = match &presented {
        Some((standing, _)) => certificates::Proof::Certificate(*standing),
        None => certificates::Proof::Bearer,
    };
    let _deciding = s.certificate_decisions.lock().await;
    let record = match s.enroll.certificate_record(&p.node_id).await {
        Ok(record) => record.unwrap_or_default(),
        Err(e) => return error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    };
    let answer = |certificate: &str, not_after: chrono::DateTime<Utc>| {
        reply(
            StatusCode::OK,
            json!({"jsonrpc": "2.0", "id": message.id, "result": {
                "certificate": certificate,
                "certificateNotAfter": not_after.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            }}),
        )
    };
    match record.renewal(proof, &request_sha256) {
        Ok(Some(pending)) => return answer(&pending.certificate, pending.not_after),
        Ok(None) => {}
        Err(refusal) => {
            if refusal == certificates::Refusal::NotThePendingRequest {
                s.audit_as(
                    &p.organization_id,
                    "node.certificate.refused",
                    definitions::Actor {
                        kind: "node".into(),
                        id: p.node_id.clone(),
                    },
                    json!({"nodeId": p.node_id, "reason": "the previous certificate asked for a new request",
                           "serial": presented.as_ref().map(|(_, held)| held.serial.clone())}),
                )
                .await;
            }
            return refuse(
                auxp::certificate::REASON_RENEWAL_REFUSED,
                "this certificate may not renew with this request",
            );
        }
    }
    let Some(uri) = auxp::certificate::node_uri(&s.instance, &p.organization_id, &p.node_id) else {
        return refuse(
            auxp::certificate::REASON_RENEWAL_REFUSED,
            "no identity for this node",
        );
    };
    let now = Utc::now();
    let issued = match ca.issue(&request, &uri, now) {
        Ok(issued) => issued,
        Err(e) => return refuse(auxp::certificate::REASON_REQUEST_INVALID, &e),
    };
    let certificate = URL_SAFE_NO_PAD.encode(&issued.der);
    let held = certificates::Held {
        serial: issued.serial.clone(),
        issued_at: issued.not_before,
        not_after: issued.not_after,
    };
    let renewed = record.renewed(
        presented.as_ref().map(|(_, held)| held),
        held,
        certificates::Pending {
            request_sha256,
            certificate: certificate.clone(),
            not_after: issued.not_after,
        },
        now,
    );
    if let Err(e) = s
        .enroll
        .set_certificate_record(&p.node_id, &renewed, now)
        .await
    {
        return error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string());
    }
    s.audit_as(
        &p.organization_id,
        "node.certificate.issued",
        definitions::Actor {
            kind: "service".into(),
            id: "agentux-command".into(),
        },
        json!({"nodeId": p.node_id, "serial": issued.serial, "notAfter": issued.not_after,
               "by": if presented.is_some() { "renewal" } else { "bearer" }}),
    )
    .await;
    answer(&certificate, issued.not_after)
}

#[derive(Deserialize)]
struct ConnectQuery {
    #[serde(rename = "nodeId", default)]
    node_id: String,
}

/// Accepts a node's command connection.
async fn connect(
    State(s): AppState,
    peer: PeerInfo,
    Query(query): Query<ConnectQuery>,
    headers: HeaderMap,
    upgrade: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Response {
    let node_id = query.node_id;
    if node_id.is_empty() {
        return error(StatusCode::BAD_REQUEST, "nodeId is required");
    }
    let Some(organization_id) = s.node_organization(&node_id).await else {
        return error(StatusCode::UNAUTHORIZED, "unknown node or token");
    };
    match s
        .node_auth(
            &headers,
            peer_certificate(&peer),
            &node_id,
            &organization_id,
        )
        .await
        .access
    {
        Access::None | Access::RenewOnly => {
            return error(StatusCode::UNAUTHORIZED, "unknown node or token");
        }
        Access::Pending => {
            return error(
                StatusCode::FORBIDDEN,
                "the node waits for an operator's approval",
            );
        }
        Access::Full => {}
    }
    let upgrade = match upgrade {
        Ok(upgrade) => upgrade,
        Err(rejection) => return rejection.into_response(),
    };
    let state = s.clone();
    let resume_organization = organization_id.clone();
    let resume_node = node_id.clone();
    let mut response = upgrade
        .max_message_size(MESSAGE_LIMIT)
        .on_upgrade(move |ws| async move {
            let message_state = state.clone();
            let connection_organization = organization_id;
            let on_message = move |node: String, raw: Vec<u8>| {
                websocket_node_message(
                    message_state.clone(),
                    connection_organization.clone(),
                    node,
                    raw,
                )
            };
            let resume_state = state.clone();
            let on_connected = move || {
                schedule_node_keys(
                    resume_state.clone(),
                    resume_organization.clone(),
                    resume_node.clone(),
                );
                schedule_catalog_delivery(
                    resume_state.clone(),
                    resume_organization.clone(),
                    resume_node.clone(),
                );
                schedule_node_resume(resume_state, resume_organization, resume_node);
            };
            state
                .hub
                .serve_async_with(ws, &node_id, on_message, on_connected)
                .await;
        });
    // Nodes check they reached the Command server they enrolled with.
    if let Ok(value) = HeaderValue::from_str(&s.instance) {
        response.headers_mut().insert(auxp::INSTANCE_HEADER, value);
    }
    response
}

fn websocket_node_message(
    state: Arc<Inner>,
    connection_organization: String,
    node: String,
    raw: Vec<u8>,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>> {
    Box::pin(async move {
        // A node's own connection only speaks for that node.
        let speaks_for = serde_json::from_slice::<Value>(&raw).ok().and_then(|v| {
            v.pointer("/params/nodeId")
                .and_then(Value::as_str)
                .map(str::to_string)
        });
        if speaks_for.as_deref() != Some(node.as_str()) {
            return;
        }
        let Ok(message) = protocol::read(&raw) else {
            return;
        };
        // Identity and capability negotiation are established over the
        // authenticated HTTP hello. A WebSocket event cannot rewrite either.
        if message.method == "node.hello"
            || message.params.organization_id != connection_organization
        {
            return;
        }
        if protocol::is_event(&message.method) {
            let _ = accept_node_event(state, &raw, &message, &connection_organization, &node).await;
        } else {
            state.apply(&raw, None);
        }
    })
}

#[derive(Deserialize)]
struct CommandRequest {
    #[serde(default, deserialize_with = "crate::nullable")]
    method: String,
    #[serde(rename = "commandId", default, deserialize_with = "crate::nullable")]
    command_id: String,
    #[serde(default)]
    params: Option<Map<String, Value>>,
}

/// Sends an operator's command to a node and returns its answer.
async fn command(
    State(s): AppState,
    Path(node_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    if !operator.can_somewhere(auth::NODE_COMMAND) {
        return error(StatusCode::FORBIDDEN, "node.command capability required");
    }
    // Another organization's node is answered as unknown: its existence is
    // not the caller's to learn.
    let visible = |org: &str| {
        operator.can(org, auth::ORGANIZATION_READ) || operator.can(org, auth::NODE_COMMAND)
    };
    let Some(node) = s
        .registry
        .get(&node_id)
        .filter(|n| visible(&n.organization_id))
    else {
        return error(StatusCode::NOT_FOUND, "unknown node");
    };
    if !operator.can(&node.organization_id, auth::NODE_COMMAND) {
        return forbidden(auth::NODE_COMMAND, &node.organization_id);
    }
    let request =
        parse::<CommandRequest>(&body, 1 << 20).filter(|r| auxp::methods::is_command(&r.method));
    let Some(request) = request else {
        return error(
            StatusCode::BAD_REQUEST,
            "a known node command method and JSON params are required",
        );
    };
    if request.method == "catalog.apply" {
        return error(
            StatusCode::BAD_REQUEST,
            "catalogs are published with the organization's definition and delivered by Command (/v1/organizations/{org}/catalog)",
        );
    }
    if request.method == "artifact.get" {
        return error(
            StatusCode::BAD_REQUEST,
            "artifact content is downloaded from /v1/organizations/{org}/nodes/{node}/artifacts/{artifact}/{sha256}",
        );
    }
    if request.method == auxp::intake::METHOD {
        return error(
            StatusCode::BAD_REQUEST,
            "intake drafting runs through POST /v1/organizations/{org}/intake/draft so only designated nodes receive goal text",
        );
    }
    let mut params = request.params.unwrap_or_default();
    if params.contains_key("apiKey") || params.contains_key("providerToken") {
        return error(
            StatusCode::BAD_REQUEST,
            "provider credentials are not protocol payloads",
        );
    }
    let command_id = if request.command_id.is_empty() {
        format!("cmd-{}", random_hex(12))
    } else {
        request.command_id
    };
    let org = node.organization_id.clone();
    for (key, value) in [
        ("protocolVersion", "v1".to_string()),
        ("organizationId", node.organization_id),
        ("nodeId", node_id.clone()),
        ("messageId", command_id.clone()),
        ("commandId", command_id.clone()),
        (
            "occurredAt",
            Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ),
        ("commandInstanceId", s.instance.clone()),
    ] {
        params.insert(key.into(), Value::String(value));
    }
    // A caller may repeat a commandId: a signed one only within the resend
    // window, across restarts too (agentux-protocol ADR 0022).
    if let Some(pool) = &s.database
        && s.signing_for(&node_id).is_some()
        && let Err(response) = within_resend_window(pool, &org, &node_id, &command_id).await
    {
        return *response;
    }
    let answer = tokio::time::timeout(
        COMMAND_TIMEOUT,
        s.command(&node_id, &request.method, params),
    )
    .await;
    let outcome = match &answer {
        Err(_) => "timeout",
        Ok(Err(SendError::NotConnected)) => "unreachable",
        Ok(Err(SendError::ResendWindowClosed)) => "resend_window_closed",
        Ok(Err(SendError::Unsigned(_))) => "unsigned",
        Ok(Err(_)) => "disconnected",
        Ok(Ok(a)) if a.error.is_some() => "refused",
        Ok(Ok(_)) => "ok",
    };
    s.audit(
        &org,
        "node.command.sent",
        &operator,
        json!({"nodeId": node_id, "method": request.method, "commandId": command_id, "outcome": outcome}),
    )
    .await;
    match answer {
        Err(_) => reply(
            StatusCode::GATEWAY_TIMEOUT,
            json!({"error": "the node did not answer in time", "commandId": command_id}),
        ),
        Ok(Err(SendError::NotConnected)) => reply(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "the node is not connected", "commandId": command_id}),
        ),
        Ok(Err(e @ SendError::ResendWindowClosed)) => reply(
            StatusCode::CONFLICT,
            json!({"error": e.to_string(), "commandId": command_id}),
        ),
        Ok(Err(e @ SendError::Unsigned(_))) => reply(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": e.to_string(), "commandId": command_id}),
        ),
        Ok(Err(e)) => reply(
            StatusCode::GATEWAY_TIMEOUT,
            json!({"error": e.to_string(), "commandId": command_id}),
        ),
        Ok(Ok(answer)) => match answer.error {
            Some(e) => {
                // Held for confirmation at the node, or denied by its policy.
                let status = if auxp::codes::is_policy(e.code) {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_GATEWAY
                };
                reply(status, json!({"commandId": command_id, "error": e}))
            }
            None => reply(
                StatusCode::OK,
                json!({"commandId": command_id, "result": answer.result}),
            ),
        },
    }
}

/// Records when a signed commandId was first sent to a node, and refuses it
/// once [`crate::channel::RESEND_WINDOW`] has passed since then.
async fn within_resend_window(
    pool: &deadpool_postgres::Pool,
    organization_id: &str,
    node_id: &str,
    command_id: &str,
) -> Result<(), Box<Response>> {
    let unavailable = |_| {
        Box::new(error(
            StatusCode::SERVICE_UNAVAILABLE,
            "the record of sent commands is unavailable",
        ))
    };
    let client = pool.get().await.map_err(|e| unavailable(e.to_string()))?;
    let row = client
        .query_one(
            "INSERT INTO node_command_first_sent (organization_id, node_id, command_id, first_sent_at)
             VALUES ($1, $2, $3, now())
             ON CONFLICT (organization_id, node_id, command_id)
             DO UPDATE SET command_id = EXCLUDED.command_id
             RETURNING first_sent_at",
            &[&organization_id, &node_id, &command_id],
        )
        .await
        .map_err(|e| unavailable(e.to_string()))?;
    let first_sent_at: chrono::DateTime<Utc> = row.get(0);
    // Old rows go now and then; a failure here changes nothing.
    let _ = client
        .execute(
            "DELETE FROM node_command_first_sent WHERE first_sent_at < now() - interval '90 days'",
            &[],
        )
        .await;
    let window = chrono::Duration::from_std(crate::channel::RESEND_WINDOW).unwrap_or_default();
    if Utc::now() - first_sent_at >= window {
        return Err(Box::new(reply(
            StatusCode::CONFLICT,
            json!({"error": SendError::ResendWindowClosed.to_string(), "commandId": command_id}),
        )));
    }
    Ok(())
}

/// Issues an enrolled node its certificate and makes it the only one the
/// node may connect with: a node id enrolled again refuses the old node's
/// certificate at once (agentux ADR 0031).
async fn enrollment_certificate(
    s: &Arc<Inner>,
    ca: &crate::keys::NodeCa,
    request: &[u8],
    credential: &enroll::Credential,
) -> Result<crate::keys::Issued, String> {
    let uri = auxp::certificate::node_uri(
        &s.instance,
        &credential.organization_id,
        &credential.node_id,
    )
    .ok_or("no identity for this node")?;
    let now = Utc::now();
    let issued = ca.issue(request, &uri, now)?;
    let _deciding = s.certificate_decisions.lock().await;
    s.enroll
        .set_certificate_record(
            &credential.node_id,
            &certificates::Record::enrolled(certificates::Held {
                serial: issued.serial.clone(),
                issued_at: issued.not_before,
                not_after: issued.not_after,
            }),
            now,
        )
        .await
        .map_err(|e| e.to_string())?;
    s.audit_as(
        &credential.organization_id,
        "node.certificate.issued",
        definitions::Actor {
            kind: "service".into(),
            id: "agentux-command".into(),
        },
        json!({"nodeId": credential.node_id, "serial": issued.serial,
               "notAfter": issued.not_after, "by": "enrollment"}),
    )
    .await;
    Ok(issued)
}

/// Trades an enrollment token for the node's credential.
async fn redeem(State(s): AppState, peer: PeerInfo, body: Bytes) -> Response {
    let client_ip = peer
        .map(|axum::Extension(axum::extract::ConnectInfo(p))| p.address.ip().to_string())
        .unwrap_or_else(|| "unknown".into());
    if !s
        .enroll_rate_limit
        .allow(&client_ip, std::time::Instant::now())
    {
        let mut response = error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many enrollment requests; try again later",
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return response;
    }
    // The protocol's redemption: nodeName and hostname may be null.
    let Some(request) = parse::<enrollment::Redemption>(&body, 16 << 10) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    let node_name = request.node_name.unwrap_or_default();
    let hostname = request.hostname.unwrap_or_default();
    // An auxe2_ token names the keys the node will trust: only these
    // (agentux-protocol ADR 0022). Refused like an expired token, before it
    // is used.
    if let Some(carried) = enrollment::token_trust_anchor(request.token.trim())
        && s.command_keys.as_deref().map(|keys| keys.anchor()) != Some(carried)
    {
        return error(
            StatusCode::UNAUTHORIZED,
            "the token carries a trust anchor this Command does not hold; issue a new token",
        );
    }
    // A certificate request is checked before the token is spent
    // (agentux-protocol ADR 0023). A Command without its CA ignores it.
    let certificate_request = match (&request.certificate_request, &s.node_ca) {
        (Some(encoded), Some(_)) => match URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| e.to_string())
            .and_then(|der| crate::keys::check_request(&der).map(|_| der))
        {
            Ok(der) => Some(der),
            Err(detail) => {
                return reply(
                    StatusCode::BAD_REQUEST,
                    json!({"error": auxp::certificate::REASON_REQUEST_INVALID, "detail": detail}),
                );
            }
        },
        _ => None,
    };
    match s
        .enroll
        .redeem(&request.token, &node_name, &hostname, Utc::now())
        .await
    {
        Ok(r) => {
            let certificate = match (certificate_request, &s.node_ca) {
                (Some(der), Some(ca)) => {
                    match enrollment_certificate(&s, ca, &der, &r.credential).await {
                        Ok(issued) => Some(issued),
                        Err(e) => {
                            eprintln!(
                                "agentux-command: no certificate for node {}: {e}",
                                r.credential.node_id
                            );
                            None
                        }
                    }
                }
                _ => None,
            };
            if certificate.is_none() && s.node_ca.is_some() {
                // Enrolled without a certificate: the node id's previous
                // holder's certificate is refused from now on.
                let now = Utc::now();
                let _deciding = s.certificate_decisions.lock().await;
                if let Err(e) = s
                    .enroll
                    .set_certificate_record(
                        &r.credential.node_id,
                        &certificates::Record::enrolled_without_certificate(now),
                        now,
                    )
                    .await
                {
                    eprintln!(
                        "agentux-command: cannot reset the certificates of node {}: {e}",
                        r.credential.node_id
                    );
                }
            }
            let enrolled = enrollment::Enrolled {
                instance_id: s.instance.clone(),
                organization_id: r.credential.organization_id,
                node_id: r.credential.node_id,
                node_secret: r.secret,
                approved: r.credential.approved,
                // What the node trusts from now on; it checks an auxe2_
                // token's anchor against it (agentux-protocol ADR 0022).
                trust: s
                    .command_keys
                    .as_deref()
                    .map(|keys| keys.trust().clone())
                    .unwrap_or_default(),
                certificate: certificate
                    .as_ref()
                    .map(|issued| URL_SAFE_NO_PAD.encode(&issued.der)),
                certificate_not_after: certificate.as_ref().map(|issued| {
                    issued
                        .not_after
                        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                }),
            };
            reply(
                StatusCode::OK,
                serde_json::to_value(enrolled).unwrap_or_default(),
            )
        }
        Err(e @ enroll::Error::OtherInstance) => {
            let refused = enrollment::Refused {
                error: e.to_string(),
                instance_id: Some(s.instance.clone()),
            };
            reply(
                StatusCode::CONFLICT,
                serde_json::to_value(refused).unwrap_or_default(),
            )
        }
        Err(
            e @ (enroll::Error::InvalidToken
            | enroll::Error::UsedToken
            | enroll::Error::ExpiredToken),
        ) => error(StatusCode::UNAUTHORIZED, &e.to_string()),
        Err(e) => error(StatusCode::CONFLICT, &e.to_string()),
    }
}

/// What an operator wants in each machine's provision file.
#[derive(Deserialize)]
struct ProvisionTemplate {
    #[serde(default, deserialize_with = "crate::nullable")]
    profile: String,
    #[serde(default, deserialize_with = "crate::nullable")]
    user: String,
    #[serde(default)]
    policy: Option<Value>,
    #[serde(default)]
    preferences: Option<Value>,
}

impl ProvisionTemplate {
    /// The provision file for one token: auxp's type, the one `aux provision`
    /// reads.
    fn file(&self, url: &str, token: &str, node_name: &str) -> Provision {
        let node_name = (!node_name.is_empty()).then(|| node_name.to_string());
        Provision {
            version: auxp::provision::VERSION,
            profile: self.profile.clone(),
            hostname: node_name.clone(),
            user: Some(self.user.clone()),
            command: Some(CommandJoin {
                url: url.to_string(),
                enrollment_token: token.to_string(),
                node_name,
                trust_anchor: None,
            }),
            policy: self.policy.clone(),
            preferences: self.preferences.clone(),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct TokensRequest {
    #[serde(deserialize_with = "crate::nullable")]
    organization_id: String,
    #[serde(deserialize_with = "crate::nullable")]
    node_name: String,
    #[serde(deserialize_with = "crate::nullable")]
    count: i64,
    #[serde(deserialize_with = "crate::nullable")]
    ttl_minutes: i64,
    #[serde(deserialize_with = "crate::nullable")]
    require_approval: bool,
    /// With it, each token comes with a ready provision file.
    provision: Option<ProvisionTemplate>,
    /// 2: `auxe2_` tokens carrying the trust anchor of Command's keys
    /// (agentux-protocol ADR 0022), for nodes whose Core reads them.
    /// Otherwise `auxe1_`, which every node reads.
    #[serde(deserialize_with = "crate::nullable")]
    token_version: i64,
    /// When true, enrolled nodes are marked ephemeral and auto-archived when
    /// revoked (ADR 0032 Phase 3).
    #[serde(deserialize_with = "crate::nullable")]
    ephemeral: bool,
}

/// Creates enrollment tokens (operators with node.enroll).
async fn issue_tokens(State(s): AppState, headers: HeaderMap, body: Bytes) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    if !operator.can_somewhere(auth::NODE_ENROLL) {
        return error(StatusCode::FORBIDDEN, "node.enroll capability required");
    }
    let Some(request) = parse::<TokensRequest>(&body, 64 << 10) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    if !operator.can(&request.organization_id, auth::NODE_ENROLL) {
        return forbidden(auth::NODE_ENROLL, &request.organization_id);
    }
    let trust_anchor = match (request.token_version, s.command_keys.as_deref()) {
        (0 | 1, _) => None,
        (2, Some(keys)) => Some(keys.anchor().to_string()),
        (2, None) => {
            return error(
                StatusCode::BAD_REQUEST,
                "tokenVersion 2 needs Command's keys (deploy/scripts/keys.sh)",
            );
        }
        _ => return error(StatusCode::BAD_REQUEST, "tokenVersion is 1 or 2"),
    };
    let base = s.node_url(&headers);
    let (org, require_approval, ephemeral) = (
        request.organization_id.clone(),
        request.require_approval,
        request.ephemeral,
    );
    if let Some(template) = &request.provision {
        if template.user.trim().is_empty() {
            return error(
                StatusCode::BAD_REQUEST,
                "provision.user is required: the account whose agents run on the machine",
            );
        }
        // Checked before any token exists, with a token of the right shape.
        let secret = "0".repeat(enrollment::SECRET_HEX_LEN);
        let sample = match &trust_anchor {
            Some(anchor) => enrollment::token_v2(&s.instance, anchor, &secret),
            None => enrollment::token(&s.instance, &secret),
        };
        let node_name = request.node_name.trim().to_lowercase();
        if let Err(e) = template.file(&base, &sample, &node_name).validate() {
            return error(StatusCode::BAD_REQUEST, &format!("provision: {e}"));
        }
    }
    let tokens = s
        .enroll
        .issue_tokens(
            TokenRequest {
                organization_id: request.organization_id,
                node_name: request.node_name,
                count: request.count,
                ttl: chrono::Duration::minutes(request.ttl_minutes),
                require_approval: request.require_approval,
                created_by: operator.subject.clone(),
                trust_anchor,
                ephemeral,
            },
            Utc::now(),
        )
        .await;
    let tokens = match tokens {
        Ok(tokens) => tokens,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    let names: Vec<&str> = tokens.iter().map(|t| t.node_name.as_str()).collect();
    s.audit(
        &org,
        "node.enrollment_tokens.issued",
        &operator,
        json!({"count": tokens.len(), "nodeNames": names, "requireApproval": require_approval, "ephemeral": ephemeral}),
    )
    .await;
    let Some(template) = request.provision else {
        return reply(
            StatusCode::CREATED,
            json!({"instanceId": s.instance, "nodeUrl": base, "tokens": tokens}),
        );
    };
    let out: Vec<Value> = tokens
        .iter()
        .map(|token| {
            let file = template.file(&base, &token.token, &token.node_name);
            json!({"token": token.token, "expiresAt": token.expires_at, "nodeName": token.node_name, "provision": file})
        })
        .collect();
    reply(
        StatusCode::CREATED,
        json!({"instanceId": s.instance, "nodeUrl": base, "tokens": out}),
    )
}

/// Every enrolled node and its state (revoked ephemeral nodes are hidden
/// unless `?includeArchived=true`).
async fn list_enrollments(
    State(s): AppState,
    Query(query): Query<NodesQuery>,
    headers: HeaderMap,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    if !operator.can_somewhere(auth::ORGANIZATION_READ) {
        return error(
            StatusCode::FORBIDDEN,
            "organization.read capability required",
        );
    }
    match s.enroll.credentials().await {
        Ok(mut credentials) => {
            credentials.retain(|c| {
                operator.can(&c.organization_id, auth::ORGANIZATION_READ)
                    && (query.include_archived || !(c.ephemeral && c.revoked_at.is_some()))
            });
            reply(
                StatusCode::OK,
                json!({"instanceId": s.instance, "nodes": credentials}),
            )
        }
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "enrollment store unavailable",
        ),
    }
}

async fn approve_node(
    state: AppState,
    Path(node_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    decide_node(state, node_id, headers, "approve").await
}

async fn revoke_node(state: AppState, Path(node_id): Path<String>, headers: HeaderMap) -> Response {
    decide_node(state, node_id, headers, "revoke").await
}

/// Approves a node waiting for approval, or revokes a node.
async fn decide_node(
    State(s): AppState,
    node_id: String,
    headers: HeaderMap,
    action: &str,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    if !operator.can_somewhere(auth::NODE_ENROLL) {
        return error(StatusCode::FORBIDDEN, "node.enroll capability required");
    }
    let org = match s.node_organization(&node_id).await {
        Some(org) if operator.can(&org, auth::NODE_ENROLL) => org,
        Some(org) if operator.can(&org, auth::ORGANIZATION_READ) => {
            return forbidden(auth::NODE_ENROLL, &org);
        }
        _ => return error(StatusCode::NOT_FOUND, "unknown node"),
    };
    let result = if action == "approve" {
        s.enroll.approve(&node_id, Utc::now()).await
    } else {
        let result = s.enroll.revoke(&node_id, Utc::now()).await;
        if result.is_ok() {
            s.hub.disconnect(&node_id);
            let is_ephemeral = s
                .enroll
                .credentials()
                .await
                .map(|list| list.iter().any(|c| c.node_id == node_id && c.ephemeral))
                .unwrap_or(false);
            if is_ephemeral {
                s.registry.remove(&node_id);
            }
        }
        result
    };
    if result.is_ok() {
        let event_type = if action == "approve" {
            "node.approved"
        } else {
            "node.revoked"
        };
        s.audit(&org, event_type, &operator, json!({"nodeId": node_id}))
            .await;
    }
    match result {
        Ok(()) => reply(
            StatusCode::OK,
            json!({"nodeId": node_id, "status": format!("{action}d")}),
        ),
        Err(enroll::Error::UnknownNode) => error(StatusCode::NOT_FOUND, "unknown node"),
        Err(e) => error(StatusCode::SERVICE_UNAVAILABLE, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct ProjectionQuery {
    #[serde(rename = "organizationId", default)]
    organization_id: String,
}

async fn projection(
    State(s): AppState,
    Query(query): Query<ProjectionQuery>,
    headers: HeaderMap,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    // Without organizationId: the caller's one organization, or the demo's.
    let organization_id = match query.organization_id.as_str() {
        "" => match operator.organizations_with(auth::ORGANIZATION_READ) {
            None => "org-demo".to_string(),
            Some(orgs) if orgs.len() == 1 => orgs.into_iter().next().unwrap_or_default(),
            Some(_) => return error(StatusCode::BAD_REQUEST, "organizationId is required"),
        },
        id => id.to_string(),
    };
    if !operator.can(&organization_id, auth::ORGANIZATION_READ) {
        return forbidden(auth::ORGANIZATION_READ, &organization_id);
    }
    let organization_id = organization_id.as_str();
    match s.office.get_projection(organization_id).await {
        Ok(Some(mut projection)) => {
            let nodes = s
                .registry
                .list()
                .into_iter()
                .filter(|n| n.organization_id == organization_id)
                .filter_map(|n| {
                    let mut node = json!({
                        "id": n.id,
                        "status": n.status,
                        "presence": n.presence,
                        "connected": s.hub.connected(&n.id),
                        "agentuxVersion": n.agentux_version,
                    });
                    if !n.last_seen_at.is_empty() {
                        node["lastHeartbeatAt"] = Value::String(n.last_seen_at);
                    }
                    if let Some(trust) = n.command_trust {
                        node["commandTrust"] = trust;
                    }
                    if !n.signature_refused_at.is_empty() {
                        node["signatureRefusedAt"] = Value::String(n.signature_refused_at);
                    }
                    if !n.authentication.is_empty() {
                        node["authentication"] = Value::String(n.authentication);
                    }
                    if !n.certificate_not_after.is_empty() {
                        node["certificateNotAfter"] = Value::String(n.certificate_not_after);
                    }
                    if let Some(offset) = n.clock_offset_seconds {
                        node["clockOffsetSeconds"] = json!(offset);
                        node["clockStatus"] = Value::String(n.clock_status);
                    }
                    node.as_object().cloned()
                })
                .collect();
            office::with_nodes(&mut projection, nodes);
            let mut projection = serde_json::to_value(projection).unwrap_or_default();
            // Whether nodes get certificates here, and whether this
            // organization accepts nothing else (agentux ADR 0031).
            projection["nodeCertificates"] = json!({
                "issued": s.node_ca.is_some(),
                "required": s.node_certificates_required(organization_id).await,
            });
            reply(StatusCode::OK, projection)
        }
        Ok(None) => error(StatusCode::NOT_FOUND, "projection_not_found"),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "projection_unavailable"),
    }
}

async fn resolve_approval(
    State(s): AppState,
    Path(approval_id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    if !operator.can_somewhere(auth::APPROVAL_DECIDE) {
        return error(StatusCode::FORBIDDEN, "approval.decide capability required");
    }
    let Some(mut request) = parse::<ResolutionRequest>(&body, 64 << 10) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    let actor = Actor::of(&operator.subject);
    request.actor = serde_json::to_value(&actor).ok();
    // A human-required gate of a mission is decided by a person.
    let engine = s.engine();
    let policy = engine
        .gate_policy(&request.organization_id, &approval_id)
        .await;
    if policy.as_deref() == Some("human-required") && actor.kind == "service" {
        return error(
            StatusCode::FORBIDDEN,
            "this gate is human-required: a person decides it, not a service token",
        );
    }
    // The approval is scoped to the request's organization, so deciding
    // needs the capability there.
    if !operator.can(&request.organization_id, auth::APPROVAL_DECIDE) {
        return forbidden(auth::APPROVAL_DECIDE, &request.organization_id);
    }
    request.channel = Some(json!({"kind": "command"}));
    decide(&s, &approval_id, request).await
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A small HTML page for people who open an action link. It keeps the
/// link's token to itself: no referrer, no framing, no caching.
fn link_page(status: StatusCode, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
<title>{title} · AgentUX Command</title><style>body{{font:16px system-ui,sans-serif;max-width:36rem;margin:3rem auto;padding:0 1rem;color:#1d1d1f}}\
button{{font:inherit;padding:.6rem 1.2rem;border-radius:.4rem;border:1px solid #888;cursor:pointer}}.facts{{color:#555}}</style></head>\
<body><h1>{title}</h1>{body}</body></html>",
        title = html_escape(title),
    );
    let mut response = (status, html).into_response();
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, "text/html; charset=utf-8"),
        (header::CACHE_CONTROL, "no-store"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        ),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn unavailable_link() -> Response {
    link_page(
        StatusCode::SERVICE_UNAVAILABLE,
        "Try again",
        "<p>Command cannot check this link right now.</p>",
    )
}

fn refused_link(refusal: crate::notify::links::Refusal) -> Response {
    use crate::notify::links::Refusal;
    let status = match refusal {
        Refusal::Unknown => StatusCode::NOT_FOUND,
        Refusal::Expired | Refusal::Used => StatusCode::GONE,
    };
    link_page(
        status,
        "Link not usable",
        &format!("<p>{}</p>", refusal.message()),
    )
}

/// The signed-in person who opened an action link: links are for people,
/// so only an operator's session counts, not a bearer token.
async fn link_operator(
    s: &Arc<Inner>,
    headers: &HeaderMap,
    token: &str,
) -> Result<auth::Principal, Box<Response>> {
    if let Some(cookie) = session_cookie(headers)
        && let Some(principal) = s.sessions.resolve(cookie, Utc::now()).await
    {
        return Ok(principal);
    }
    if s.oidc.is_some() {
        let back = format!("/v1/approval-links/{token}");
        let mut login = url::Url::parse("http://command.invalid/v1/auth/login").expect("a URL");
        login.query_pairs_mut().append_pair("returnTo", &back);
        let location = format!("{}?{}", login.path(), login.query().unwrap_or_default());
        return Err(Box::new(redirect(&location, &[])));
    }
    Err(Box::new(link_page(
        StatusCode::UNAUTHORIZED,
        "Sign in first",
        "<p>Sign in to AgentUX Command, then open this link again.</p>",
    )))
}

/// The link, and the operator allowed to use it, or the page that says why
/// not. Nothing about the approval is shown before both are known.
async fn usable_link(
    s: &Arc<Inner>,
    headers: &HeaderMap,
    token: &str,
) -> Result<(crate::notify::links::Link, auth::Principal), Box<Response>> {
    let Some(pool) = &s.database else {
        return Err(Box::new(refused_link(
            crate::notify::links::Refusal::Unknown,
        )));
    };
    let client = pool.get().await.map_err(|_| Box::new(unavailable_link()))?;
    let link = match crate::notify::links::find(&client, token, Utc::now()).await {
        Ok(Ok(link)) => link,
        Ok(Err(refusal)) => return Err(Box::new(refused_link(refusal))),
        Err(_) => return Err(Box::new(unavailable_link())),
    };
    let operator = link_operator(s, headers, token).await?;
    if !operator.can(&link.organization_id, auth::APPROVAL_DECIDE) {
        return Err(Box::new(link_page(
            StatusCode::FORBIDDEN,
            "Not allowed",
            "<p>Your account cannot decide approvals in this organization.</p>",
        )));
    }
    Ok((link, operator))
}

/// What an action link opens: the decision to confirm. Following the link
/// (as mail scanners do) decides nothing.
async fn approval_link_page(
    State(s): AppState,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    let (link, _) = match usable_link(&s, &headers, &token).await {
        Ok(found) => found,
        Err(page) => return *page,
    };
    let approval = s
        .office
        .get_projection(&link.organization_id)
        .await
        .ok()
        .flatten()
        .and_then(|p| {
            p.approvals
                .into_iter()
                .find(|a| a.get("id").and_then(Value::as_str) == Some(link.approval_id.as_str()))
        });
    let field = |key: &str| {
        approval
            .as_ref()
            .and_then(|a| a.get(key))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    if !matches!(field("status").as_str(), "" | "pending") {
        return link_page(
            StatusCode::CONFLICT,
            "Already decided",
            "<p>This approval has already been decided.</p><p><a href=\"/office/\">Open in Office</a></p>",
        );
    }
    let verb = if link.decision == "approved" {
        "Approve"
    } else {
        "Reject"
    };
    let title = match field("title") {
        t if t.is_empty() => "this held step".to_string(),
        t => t,
    };
    link_page(
        StatusCode::OK,
        &format!("{verb}?"),
        &format!(
            "<p>{}</p><p class=\"facts\">Organization {} · run {} · from {}</p>\
<form method=\"post\"><button type=\"submit\">{verb}</button></form>\
<p><a href=\"/office/\">Open in Office</a> to see the full context first.</p>",
            html_escape(&title),
            html_escape(&link.organization_id),
            html_escape(&field("runId")),
            html_escape(&link.channel_kind),
        ),
    )
}

/// Decides through an action link: once, as the signed-in operator, with
/// their capability checked before the link is spent.
async fn approval_link_decide(
    State(s): AppState,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    // The same-origin layer already refused a post from another site: only
    // this server's own confirmation page posts here.
    let (_, operator) = match usable_link(&s, &headers, &token).await {
        Ok(found) => found,
        Err(page) => return *page,
    };
    let Some(pool) = &s.database else {
        return refused_link(crate::notify::links::Refusal::Unknown);
    };
    let Ok(mut client) = pool.get().await else {
        return unavailable_link();
    };
    let link =
        match crate::notify::links::consume(&mut client, &token, &operator.subject, Utc::now())
            .await
        {
            Ok(Ok(link)) => link,
            Ok(Err(refusal)) => return refused_link(refusal),
            Err(_) => return unavailable_link(),
        };
    drop(client);
    let actor = Actor::of(&operator.subject);
    let request = ResolutionRequest {
        organization_id: link.organization_id.clone(),
        decision: link.decision.clone(),
        reason: String::new(),
        idempotency_key: format!("link-{}", &crate::notify::links::hash(&token)[..32]),
        actor: serde_json::to_value(&actor).ok(),
        channel: Some(json!({"kind": link.channel_kind, "id": link.channel_id})),
    };
    let response = decide(&s, &link.approval_id, request).await;
    let verb = if link.decision == "approved" {
        "Approved"
    } else {
        "Rejected"
    };
    match response.status() {
        StatusCode::OK => link_page(
            StatusCode::OK,
            verb,
            "<p>Your decision was recorded.</p><p><a href=\"/office/\">Open in Office</a></p>",
        ),
        StatusCode::CONFLICT => link_page(
            StatusCode::CONFLICT,
            "Already decided",
            "<p>This approval had already been decided.</p><p><a href=\"/office/\">Open in Office</a></p>",
        ),
        StatusCode::FORBIDDEN => link_page(
            StatusCode::FORBIDDEN,
            "Not allowed",
            "<p>This approval cannot be decided this way.</p>",
        ),
        status => link_page(
            status,
            "Not recorded",
            "<p>The decision could not be recorded, and this link is spent. Decide in <a href=\"/office/\">Office</a>.</p>",
        ),
    }
}

/// Records a decision the caller may make, advances the mission waiting on
/// it, and sends a node's own approval back to the node: the same for a
/// decision made in Office, the console, the API or a channel's link.
async fn decide(s: &Arc<Inner>, approval_id: &str, request: ResolutionRequest) -> Response {
    let approval_id = approval_id.to_string();
    let engine = s.engine();
    let (org, decision, decider) = (
        request.organization_id.clone(),
        request.decision.clone(),
        request.actor.clone(),
    );
    // A node's own approval (a tool call, a plan) goes back to that node.
    let node_approval = s
        .office
        .get_projection(&org)
        .await
        .ok()
        .flatten()
        .and_then(|p| {
            p.approvals
                .into_iter()
                .find(|a| a.get("id").and_then(Value::as_str) == Some(approval_id.as_str()))
        })
        .filter(|a| {
            a.get("requestId").is_some()
                && a.get("nodeId")
                    .and_then(Value::as_str)
                    .is_some_and(|n| !n.starts_with("command"))
        });
    let reason = request.reason.clone();
    let key = request.idempotency_key.clone();
    let resolved = s.office.resolve_approval(&approval_id, request).await;
    if let Ok(response) = &resolved {
        if !response.idempotent_replay
            && let Err(e) = engine
                .decided(&org, &approval_id, &decision, decider, &NodesVia(s))
                .await
        {
            eprintln!("agentux-command: missions: {e}");
        }
        s.changed.notify_waiters();
    }
    match resolved {
        Ok(response) => {
            let mut body = serde_json::to_value(&response).unwrap_or_default();
            if let Some(approval) = node_approval
                && !response.idempotent_replay
            {
                body["delivery"] = deliver(s, &org, &approval, &decision, &reason, &key).await;
            }
            reply(StatusCode::OK, body)
        }
        Err(office::Error::Conflict(conflict)) => reply(
            StatusCode::CONFLICT,
            json!({"ok": false, "conflict": conflict}),
        ),
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "approval_store_unavailable",
        ),
    }
}

#[derive(Deserialize)]
struct ServiceTokensQuery {
    #[serde(rename = "organizationId", default)]
    organization_id: String,
}

/// Issues an operator service token (auth.admin in its organization). The
/// secret is in this answer only.
async fn issue_service_token(State(s): AppState, headers: HeaderMap, body: Bytes) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(mut request) = parse::<auth::TokenRequest>(&body, 16 << 10) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    if !operator.can(&request.organization_id, auth::AUTH_ADMIN) {
        return forbidden(auth::AUTH_ADMIN, &request.organization_id);
    }
    request.created_by = operator.subject.clone();
    let org = request.organization_id.clone();
    match s.service_tokens.issue(request, Utc::now()).await {
        Ok(issued) => {
            s.audit(
                &org,
                "auth.service_token.issued",
                &operator,
                json!({"tokenId": issued.token.id, "name": issued.token.name, "capabilities": issued.token.capabilities}),
            )
            .await;
            reply(
                StatusCode::CREATED,
                serde_json::to_value(issued).unwrap_or_default(),
            )
        }
        Err(auth::Error::Invalid(e)) => error(StatusCode::BAD_REQUEST, &e),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "token store unavailable"),
    }
}

/// An organization's service tokens, without their secrets.
async fn list_service_tokens(
    State(s): AppState,
    Query(query): Query<ServiceTokensQuery>,
    headers: HeaderMap,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    if !operator.can(&query.organization_id, auth::AUTH_ADMIN) {
        return forbidden(auth::AUTH_ADMIN, &query.organization_id);
    }
    match s.service_tokens.list(&query.organization_id).await {
        Ok(tokens) => reply(StatusCode::OK, json!({"tokens": tokens})),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "token store unavailable"),
    }
}

/// Revokes a service token at once.
async fn revoke_service_token(
    State(s): AppState,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let token = match s.service_tokens.get(&id).await {
        Ok(token) if operator.can(&token.organization_id, auth::AUTH_ADMIN) => token,
        Ok(_) | Err(auth::Error::NotFound) => {
            return error(StatusCode::NOT_FOUND, "unknown service token");
        }
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "token store unavailable"),
    };
    match s.service_tokens.revoke(&token.id, Utc::now()).await {
        Ok(()) => {
            s.audit(
                &token.organization_id,
                "auth.service_token.revoked",
                &operator,
                json!({"tokenId": token.id, "name": token.name}),
            )
            .await;
            reply(StatusCode::OK, json!({"id": token.id, "status": "revoked"}))
        }
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "token store unavailable"),
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    #[serde(rename = "returnTo", default)]
    return_to: String,
}

/// Starts a sign-in: sends the browser to the identity provider.
async fn login(
    State(s): AppState,
    Query(query): Query<LoginQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(provider) = &s.oidc else {
        return error(
            StatusCode::NOT_FOUND,
            "sign-in is not configured on this server",
        );
    };
    match provider.start(&query.return_to).await {
        Ok(started) => {
            let https = s.base_url(&headers).starts_with("https://");
            let keep = format!(
                "{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
                sign_in_cookie(&started.state, https),
                started.browser,
                oidc::PENDING_FOR.as_secs(),
                if https { "; Secure" } else { "" }
            );
            redirect(&started.url, &[keep])
        }
        Err(e) => error(StatusCode::BAD_GATEWAY, &e.to_string()),
    }
}

#[derive(Deserialize)]
struct CallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}

/// The provider sends the browser back here: checks the sign-in and that
/// this browser started it, starts a session and sets its cookie.
async fn callback(
    State(s): AppState,
    Query(query): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Response {
    let Some(provider) = &s.oidc else {
        return error(
            StatusCode::NOT_FOUND,
            "sign-in is not configured on this server",
        );
    };
    if !query.error.is_empty() {
        return error(
            StatusCode::UNAUTHORIZED,
            &format!("the identity provider refused the sign-in: {}", query.error),
        );
    }
    let https = s.base_url(&headers).starts_with("https://");
    let sign_in = sign_in_cookie(&query.state, https);
    let browser = cookie(&headers, &sign_in).unwrap_or("");
    let signed_in = match provider.callback(&query.code, &query.state, browser).await {
        Ok(signed_in) => signed_in,
        Err(e @ oidc::Error::UnknownState) => {
            return error(StatusCode::BAD_REQUEST, &e.to_string());
        }
        Err(e @ oidc::Error::InvalidToken(_)) => {
            return error(StatusCode::UNAUTHORIZED, &e.to_string());
        }
        Err(e @ oidc::Error::NoAccess(_)) => return error(StatusCode::FORBIDDEN, &e.to_string()),
        Err(e) => return error(StatusCode::BAD_GATEWAY, &e.to_string()),
    };
    let secret = match s.sessions.start(&signed_in.principal, Utc::now()).await {
        Ok(secret) => secret,
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "session store unavailable"),
    };
    let secure = if https { "; Secure" } else { "" };
    let session = format!(
        "{SESSION_COOKIE}={secret}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{secure}",
        auth::SESSION_HOURS * 3600
    );
    let done = format!("{sign_in}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure}");
    redirect(&signed_in.return_to, &[session, done])
}

/// Ends the caller's session and clears its cookie.
async fn logout(State(s): AppState, headers: HeaderMap) -> Response {
    let secret = match bearer(&headers) {
        "" => session_cookie(&headers).unwrap_or(""),
        given => given,
    };
    if secret.starts_with(auth::SESSION_PREFIX) {
        let _ = s.sessions.end(secret).await;
    }
    let mut response = reply(StatusCode::OK, json!({"status": "signed out"}));
    if let Ok(value) = HeaderValue::from_str(&format!(
        "{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
    )) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

/// Who the caller is and what it may do, for the console and the Office.
async fn me(State(s): AppState, headers: HeaderMap) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    reply(
        StatusCode::OK,
        json!({"subject": operator.subject, "organizations": operator.grants(), "signIn": s.oidc.is_some()}),
    )
}

/// A 303 to `location` that sets `cookies`.
fn redirect(location: &str, cookies: &[String]) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    for value in cookies.iter().filter_map(|c| HeaderValue::from_str(c).ok()) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

/// The 4xx/5xx answer for a definition store error.
fn definition_error(e: definitions::Error) -> Response {
    match e {
        definitions::Error::NotFound => error(StatusCode::NOT_FOUND, &e.to_string()),
        definitions::Error::Published => error(StatusCode::CONFLICT, &e.to_string()),
        definitions::Error::Invalid(problems) => reply(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error": "the definition does not validate", "problems": problems}),
        ),
        definitions::Error::Stale { current } => reply(
            StatusCode::CONFLICT,
            json!({"error": "stale_draft", "message": e.to_string(), "currentRevision": current}),
        ),
        definitions::Error::ReviewRequired => reply(
            StatusCode::CONFLICT,
            json!({"error": "review_required", "message": e.to_string()}),
        ),
        definitions::Error::OwnReview => error(StatusCode::FORBIDDEN, &e.to_string()),
        definitions::Error::Storage(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "definition store unavailable",
        ),
    }
}

/// The revision an `If-Match` header names (`"3"`, `3` or `W/"3"`).
fn if_match(headers: &HeaderMap) -> Option<i64> {
    let value = headers.get(header::IF_MATCH)?.to_str().ok()?.trim();
    value
        .trim_start_matches("W/")
        .trim_matches('"')
        .parse()
        .ok()
}

/// A definition, with its revision as the `ETag` editors send back in
/// `If-Match`.
fn definition_reply(status: StatusCode, definition: &definitions::Definition) -> Response {
    let mut response = reply(status, serde_json::to_value(definition).unwrap_or_default());
    if let Ok(tag) = HeaderValue::from_str(&format!("\"{}\"", definition.revision)) {
        response.headers_mut().insert(header::ETAG, tag);
    }
    response
}

/// The operator, when it holds `capability` in `org`; else the answer.
async fn operator_in(
    s: &Inner,
    headers: &HeaderMap,
    org: &str,
    capability: &str,
) -> Result<Principal, Box<Response>> {
    let operator = s.operator(headers).await?;
    if !operator.can(org, capability) {
        return Err(Box::new(forbidden(capability, org)));
    }
    Ok(operator)
}

/// Every version of an organization's definition (without documents).
async fn list_definitions(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    match s.definitions.list(&org).await {
        Ok(versions) => reply(
            StatusCode::OK,
            json!({"organizationId": org, "definitions": versions}),
        ),
        Err(e) => definition_error(e),
    }
}

/// One version, with its document and validation result.
async fn get_definition(
    State(s): AppState,
    Path((org, version)): Path<(String, i64)>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    match s.definitions.get(&org, version).await {
        Ok(definition) => definition_reply(StatusCode::OK, &definition),
        Err(e) => definition_error(e),
    }
}

/// A new draft, validated (the problems come back; it is kept either way).
#[derive(Deserialize)]
struct DraftQuery {
    /// Start from this version's document (a rollback, or the next change
    /// to the published one) instead of the body.
    #[serde(default)]
    from: Option<i64>,
}

async fn draft_definition(
    State(s): AppState,
    Path(org): Path<String>,
    Query(query): Query<DraftQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::ORGANIZATION_EDIT).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let document = match query.from {
        Some(version) => match s.definitions.get(&org, version).await {
            Ok(definition) => definition.document,
            Err(e) => return definition_error(e),
        },
        None => match parse::<Value>(&body, 1 << 20) {
            Some(document) => document,
            None => return error(StatusCode::BAD_REQUEST, "invalid JSON"),
        },
    };
    match s
        .definitions
        .draft(&org, document, &Actor::of(&operator.subject), Utc::now())
        .await
    {
        Ok(definition) => {
            s.audit(
                &org,
                "organization.definition.drafted",
                &operator,
                json!({"definitionVersion": definition.definition_version, "problems": definition.problems.len()}),
            )
            .await;
            definition_reply(StatusCode::CREATED, &definition)
        }
        Err(e) => definition_error(e),
    }
}

/// Replaces a draft; a published version answers 409.
async fn replace_definition(
    State(s): AppState,
    Path((org, version)): Path<(String, i64)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::ORGANIZATION_EDIT).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(document) = parse::<Value>(&body, 1 << 20) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    match s
        .definitions
        .replace_at(
            &org,
            version,
            document,
            &Actor::of(&operator.subject),
            Utc::now(),
            if_match(&headers),
        )
        .await
    {
        Ok(definition) => {
            s.audit(
                &org,
                "organization.definition.replaced",
                &operator,
                json!({"definitionVersion": definition.definition_version, "problems": definition.problems.len()}),
            )
            .await;
            definition_reply(StatusCode::OK, &definition)
        }
        Err(e) => definition_error(e),
    }
}

/// Publishes a draft that validates, and tells the Office projection.
async fn publish_definition(
    State(s): AppState,
    Path((org, version)): Path<(String, i64)>,
    headers: HeaderMap,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::ORGANIZATION_PUBLISH).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    // Requiring node certificates where Command issues none would lock
    // every node out.
    if s.node_ca.is_none()
        && let Ok(draft) = s.definitions.get(&org, version).await
        && definitions::requires_node_certificates(&draft.document)
    {
        return error(
            StatusCode::CONFLICT,
            "organization.node_authentication: certificate needs Command's node CA (AGENTUX_COMMAND_NODE_CA_KEY_FILE)",
        );
    }
    let was_required = s.node_certificates_required(&org).await;
    let published = match s
        .definitions
        .publish_at(
            &org,
            version,
            &Actor::of(&operator.subject),
            Utc::now(),
            if_match(&headers),
        )
        .await
    {
        Ok(definition) => definition,
        Err(e) => return definition_error(e),
    };
    // The PostgreSQL store took the event with the publication; taking it
    // again is a no-op there, and the memory store takes it here.
    let event = definitions::published_event(&published);
    if let Err(e) = s.office.apply_event(event).await {
        eprintln!(
            "agentux-command: definition {org} v{version} published, but the Office projection did not take it: {e}"
        );
    }
    if let Err(e) = assign_catalog(&s, &operator, &published, "published").await {
        eprintln!(
            "agentux-command: definition {org} v{version} published, but its catalog was not assigned: {e}"
        );
    }
    let required = definitions::requires_node_certificates(&published.document);
    s.node_certificates_required
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(org.clone(), required);
    if required != was_required {
        if required {
            // Command connections opened with a bearer credential end;
            // nodes with a certificate connect again with it.
            for node in s.registry.list() {
                if node.organization_id == org {
                    s.hub.disconnect(&node.id);
                }
            }
        }
        s.audit(
            &org,
            "organization.node_authentication.changed",
            &operator,
            json!({
                "nodeAuthentication": if required { "certificate" } else { "certificate-or-credential" },
                "definitionVersion": version,
            }),
        )
        .await;
    }
    s.changed.notify_waiters();
    reply(
        StatusCode::OK,
        serde_json::to_value(published).unwrap_or_default(),
    )
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default)]
    limit: Option<i64>,
}

/// The organization's audit log, newest first.
async fn organization_audit(
    State(s): AppState,
    Path(org): Path<String>,
    Query(query): Query<AuditQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    match s.definitions.audit(&org, limit).await {
        Ok(entries) => reply(
            StatusCode::OK,
            json!({"organizationId": org, "entries": entries}),
        ),
        Err(e) => definition_error(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AggregatesQuery {
    #[serde(default)]
    from: Option<String>,
    #[serde(default)]
    to: Option<String>,
    #[serde(default)]
    group_by: Option<String>,
    #[serde(default)]
    bucket: Option<String>,
}

/// Cost and incident totals of an organization over a window
/// (`office-aggregates.v1`, docs/aggregates.md).
async fn organization_aggregates(
    State(s): AppState,
    Path(org): Path<String>,
    Query(query): Query<AggregatesQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    let now = Utc::now();
    let window = match office::aggregates::Query::new(
        query.from.as_deref().filter(|v| !v.is_empty()),
        query.to.as_deref().filter(|v| !v.is_empty()),
        query.group_by.as_deref().filter(|v| !v.is_empty()),
        query.bucket.as_deref().filter(|v| !v.is_empty()),
        now,
    ) {
        Ok(window) => window,
        Err(e) => return error(StatusCode::BAD_REQUEST, &e.to_string()),
    };
    match s.office.aggregate_facts(&org, &window).await {
        Ok(facts) => reply(
            StatusCode::OK,
            serde_json::to_value(office::aggregates::report(&org, &window, facts, now))
                .unwrap_or_default(),
        ),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "aggregates unavailable"),
    }
}

#[derive(Deserialize)]
struct EventsQuery {
    #[serde(default)]
    after: Option<i64>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    until: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

/// Replays the organization's event log: after a cursor, within a time range
/// (`since` inclusive, `until` exclusive, RFC 3339), at most `limit` (100 by
/// default, 1000 at most). `next` is the cursor to continue from.
async fn organization_events(
    State(s): AppState,
    Path(org): Path<String>,
    Query(query): Query<EventsQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    let time = |value: &Option<String>| match value.as_deref() {
        None | Some("") => Ok(None),
        Some(text) => chrono::DateTime::parse_from_rfc3339(text)
            .map(|t| Some(t.with_timezone(&Utc)))
            .map_err(|_| ()),
    };
    let (Ok(since), Ok(until)) = (time(&query.since), time(&query.until)) else {
        return error(
            StatusCode::BAD_REQUEST,
            "since and until are RFC 3339 times",
        );
    };
    let replay = office::Replay {
        after: query.after.unwrap_or(0).max(0),
        since,
        until,
        limit: query.limit.unwrap_or(100).clamp(1, 1000),
        ..office::Replay::default()
    };
    match s.office.events(&org, &replay).await {
        Ok(events) => {
            let next = events.last().map_or(replay.after, |e| e.cursor);
            let mut body = json!({"organizationId": org, "events": events, "next": next});
            // Pruned events are in archives: the log here starts after them.
            if let Some(pool) = &s.database
                && let Ok(client) = pool.get().await
                && let Ok(Some((_, last))) = office::retention::checkpoint(&client, &org).await
            {
                body["prunedThrough"] = json!(last);
            }
            reply(StatusCode::OK, body)
        }
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "event log unavailable"),
    }
}

#[derive(Deserialize)]
struct ActivityQuery {
    #[serde(default)]
    after: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

/// A bounded, tenant-authorized activity stream for one run. The cursor is
/// the durable Office event-log cursor, so clients can reconnect with
/// `after` without skipping activities from this run.
async fn run_activity(
    State(s): AppState,
    Path((org, run)): Path<(String, String)>,
    Query(query): Query<ActivityQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    let replay = office::Replay {
        after: query.after.unwrap_or(0).max(0),
        limit: query.limit.unwrap_or(100).clamp(1, 1000),
        run_id: Some(run.clone()),
        event_type: Some("execution.activity".into()),
        ..office::Replay::default()
    };
    let events = match s.office.events(&org, &replay).await {
        Ok(events) => events,
        Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "activity_log_unavailable"),
    };
    let next = events.last().map_or(replay.after, |logged| logged.cursor);
    let mut activities = Vec::with_capacity(events.len());
    for logged in &events {
        let Some(activity) = logged
            .event
            .data
            .as_ref()
            .and_then(|data| data.get("activity"))
        else {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "activity_projection_unavailable",
            );
        };
        activities.push(json!({
            "cursor": logged.cursor,
            "eventId": logged.event.event_id,
            "sequence": logged.event.sequence,
            "nodeId": logged.event.node_id,
            "occurredAt": logged.event.occurred_at,
            "activity": activity,
        }));
    }

    let projection = match s.office.get_projection(&org).await {
        Ok(projection) => projection,
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "activity_projection_unavailable",
            );
        }
    };
    let projected_node = projection
        .as_ref()
        .and_then(|projection| {
            projection
                .runs
                .iter()
                .find(|item| item.get("id").and_then(Value::as_str) == Some(run.as_str()))
        })
        .and_then(|item| item.get("nodeId"))
        .and_then(Value::as_str);
    let node_id =
        projected_node.or_else(|| events.first().map(|logged| logged.event.node_id.as_str()));
    let (history_gap, checkpoint_gap) = if let Some(node_id) = node_id {
        match (
            s.office.node_event_history_gap(&org, node_id).await,
            s.office.node_checkpoint_gap(&org, node_id).await,
        ) {
            (Ok(gap), Ok(checkpoint)) => (gap, checkpoint),
            _ => return error(StatusCode::SERVICE_UNAVAILABLE, "activity_log_unavailable"),
        }
    } else {
        (None, None)
    };
    let node = node_id
        .and_then(|id| s.registry.get(id))
        .filter(|node| node.organization_id == org);
    let presence = node
        .as_ref()
        .map(|node| node.presence_at(Utc::now()))
        .unwrap_or("unknown");
    let freshness = match presence {
        "online" => "fresh",
        "degraded" => "degraded",
        "offline" => "stale",
        _ => "unknown",
    };
    let mut body = json!({
        "organizationId": org,
        "runId": run,
        "activities": activities,
        "next": next,
        "nodePresence": presence,
        "freshness": freshness,
    });
    if let Some(node) = node {
        body["nodeId"] = json!(node.id);
    }
    if let Some(through_sequence) = history_gap {
        // A snapshot checkpoint skipped a known interval; anything else is
        // history acknowledged before Command kept a verifiable ledger.
        body["historyGap"] = match checkpoint_gap {
            Some((from_sequence, through)) if through == through_sequence => json!({
                "kind": "snapshot_checkpoint",
                "fromSequence": from_sequence,
                "throughSequence": through_sequence,
            }),
            _ => json!({
                "kind": "unverified_legacy_prefix",
                "throughSequence": through_sequence,
            }),
        };
    }
    reply(StatusCode::OK, body)
}

#[derive(Deserialize)]
struct StreamQuery {
    #[serde(default)]
    after: Option<i64>,
}

/// Events taken from the log per read.
const STREAM_BATCH: i64 = 500;
/// How long a stream waits for a wake-up before it looks anyway: events
/// another Command instance took wake nobody here.
const STREAM_POLL: Duration = Duration::from_secs(5);

/// The organization's events, live, as server-sent events: the log after a
/// cursor (`after`, or the `Last-Event-ID` a reconnecting `EventSource`
/// sends), then each event as Command takes it. Each message is one event:
/// `id` its cursor, `event: office.event`, `data` the event (clients
/// deduplicate by `eventId`; delivery is at least once). `event: unavailable`
/// says the log cannot be read right now; the stream goes on trying. A slow
/// reader is never sent more than it reads.
async fn stream_events(
    State(s): AppState,
    Path(org): Path<String>,
    Query(query): Query<StreamQuery>,
    headers: HeaderMap,
) -> Response {
    use axum::response::sse::{Event as Sse, KeepAlive};
    use std::collections::VecDeque;
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    let after = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<i64>().ok())
        .or(query.after)
        .unwrap_or(0)
        .max(0);
    let start = (s, org, after, VecDeque::<Sse>::new());
    let stream =
        futures_util::stream::unfold(start, |(s, org, mut after, mut pending)| async move {
            loop {
                if let Some(next) = pending.pop_front() {
                    return Some((
                        Ok::<_, std::convert::Infallible>(next),
                        (s, org, after, pending),
                    ));
                }
                let unavailable = {
                    // Listen before reading, so an event taken in between
                    // wakes us.
                    let changed = s.changed.notified();
                    tokio::pin!(changed);
                    changed.as_mut().enable();
                    let replay = office::Replay {
                        after,
                        limit: STREAM_BATCH,
                        ..office::Replay::default()
                    };
                    match s.office.events(&org, &replay).await {
                        Ok(batch) if !batch.is_empty() => {
                            for logged in batch {
                                after = logged.cursor;
                                let message = Sse::default()
                                    .id(logged.cursor.to_string())
                                    .event("office.event")
                                    .json_data(&logged.event)
                                    .unwrap_or_default();
                                pending.push_back(message);
                            }
                            false
                        }
                        Ok(_) => {
                            tokio::select! {
                                _ = changed => {}
                                _ = tokio::time::sleep(STREAM_POLL) => {}
                            }
                            false
                        }
                        Err(_) => true,
                    }
                };
                if unavailable {
                    tokio::time::sleep(STREAM_POLL).await;
                    let message = Sse::default()
                        .event("unavailable")
                        .data("the event log is unavailable");
                    return Some((Ok(message), (s, org, after, pending)));
                }
            }
        });
    axum::response::sse::Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
        .into_response()
}

/// The engine's way to nodes: the command channel, with the AUXP envelope
/// every command carries.
struct NodesVia<'a>(&'a Inner);

/// How long the engine waits for a node to answer a command.
const ENGINE_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

#[async_trait::async_trait]
impl missions::Nodes for NodesVia<'_> {
    fn belongs_to(&self, organization_id: &str, node_id: &str) -> bool {
        self.0
            .registry
            .get(node_id)
            .is_some_and(|node| node.organization_id == organization_id)
    }

    fn place(
        &self,
        organization_id: &str,
        requirements: &missions::Requirements,
    ) -> Result<missions::Placement, String> {
        let (node_id, reason, slot) = self.0.registry.reserve(|nodes| {
            let connected = nodes
                .into_iter()
                .filter(|n| n.organization_id == organization_id && n.presence == "online")
                .filter(|n| self.0.hub.connected(&n.id))
                .collect();
            nodes::place_for(
                connected,
                &requirements.harnesses,
                requirements.node_kind.as_deref(),
            )
        })?;
        Ok(missions::Placement {
            node_id,
            reason,
            slot,
        })
    }

    fn suits(
        &self,
        organization_id: &str,
        node_id: &str,
        requirements: &missions::Requirements,
    ) -> Result<nodes::Slot, String> {
        let (_, (), slot) = self.0.registry.reserve(|nodes| {
            let node = nodes
                .into_iter()
                .find(|node| node.id == node_id && node.organization_id == organization_id)
                .ok_or_else(|| "is not available in the run organization".to_string())?;
            match node.unmet_for(&requirements.harnesses, requirements.node_kind.as_deref()) {
                Some(why) => Err(why),
                None => Ok((node.id, ())),
            }
        })?;
        Ok(slot)
    }

    fn occupy(&self, node_id: &str) -> nodes::Slot {
        if !self.0.hub.connected(node_id) {
            return nodes::Slot::default();
        }
        self.0
            .registry
            .reserve(|_| Ok((node_id.to_string(), ())))
            .map(|(_, (), slot)| slot)
            .unwrap_or_default()
    }

    async fn command(
        &self,
        organization_id: &str,
        node_id: &str,
        method: &str,
        mut params: Map<String, Value>,
    ) -> Result<Value, missions::NodeError> {
        use missions::NodeError;
        let s = self.0;
        let Some(node) = s.registry.get(node_id) else {
            return Err(NodeError::Refused(
                "node is not available in the run organization".into(),
            ));
        };
        if node.organization_id != organization_id {
            return Err(NodeError::Refused(
                "node is not available in the run organization".into(),
            ));
        }
        let organization = node.organization_id;
        let command_id = params
            .get("commandId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        for (key, value) in [
            ("protocolVersion", "v1".to_string()),
            ("organizationId", organization),
            ("nodeId", node_id.to_string()),
            ("messageId", command_id),
            (
                "occurredAt",
                Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ),
            ("commandInstanceId", s.instance.clone()),
        ] {
            params.insert(key.into(), Value::String(value));
        }
        let mut answer = tokio::time::timeout(
            ENGINE_COMMAND_TIMEOUT,
            s.command(node_id, method, params.clone()),
        )
        .await;
        // A connection that dropped mid-command: the node reconnects by
        // itself, and the same commandId gets the same answer, so send it
        // once more when it is back.
        if matches!(answer, Ok(Err(SendError::Disconnected))) {
            for _ in 0..50 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if s.hub.connected(node_id) {
                    answer = tokio::time::timeout(
                        ENGINE_COMMAND_TIMEOUT,
                        s.command(node_id, method, params),
                    )
                    .await;
                    break;
                }
            }
        }
        match answer {
            Err(_) => Err(NodeError::Unreachable(format!(
                "node {node_id} did not answer in time"
            ))),
            Ok(Err(e)) => Err(NodeError::Unreachable(format!("node {node_id}: {e}"))),
            Ok(Ok(answer)) => match answer.error {
                Some(e) if e.code == auxp::codes::HELD => Err(NodeError::Held(e.message)),
                Some(e) => Err(NodeError::Refused(e.message)),
                None => Ok(answer.result.unwrap_or(Value::Null)),
            },
        }
    }
}

/// The 4xx/5xx answer for a mission engine error.
fn mission_error(e: missions::Error) -> Response {
    match e {
        missions::Error::NotFound => error(StatusCode::NOT_FOUND, "run not found"),
        missions::Error::Invalid(m) => error(StatusCode::UNPROCESSABLE_ENTITY, &m),
        missions::Error::Conflict => {
            error(StatusCode::CONFLICT, "the run changed meanwhile; try again")
        }
        missions::Error::Storage(_) => {
            error(StatusCode::SERVICE_UNAVAILABLE, "run store unavailable")
        }
    }
}

/// Starts a mission (`node.command`, which covers `run.start` in ADR 0015's
/// mapping) under the organization's newest published definition.
async fn start_run(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::NODE_COMMAND).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(input) = parse::<missions::Input>(&body, 1 << 20) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    match s
        .engine()
        .start(&org, input, &Actor::of(&operator.subject), &NodesVia(&s))
        .await
    {
        Ok(run) => reply(
            StatusCode::CREATED,
            serde_json::to_value(run).unwrap_or_default(),
        ),
        Err(e) => mission_error(e),
    }
}

#[derive(Deserialize)]
struct IntakeDraftRequest {
    goal: String,
}

/// Asks an online designated node to draft a guided mission intake proposal
/// (agentux ADR 0028, option 1). Goal text is never persisted or audited.
async fn draft_intake(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::NODE_COMMAND).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(request) = parse::<IntakeDraftRequest>(&body, 64 * 1024) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    let goal = request.goal.trim();
    if goal.is_empty() {
        return error(StatusCode::BAD_REQUEST, "goal is required");
    }
    if request.goal.chars().count() > auxp::intake::MAX_GOAL_CHARS {
        return error(
            StatusCode::BAD_REQUEST,
            &format!(
                "goal must be at most {} characters",
                auxp::intake::MAX_GOAL_CHARS
            ),
        );
    }
    if !s
        .intake_rate_limit
        .allow(&org, &operator.subject, std::time::Instant::now())
    {
        s.audit(
            &org,
            "intake.draft",
            &operator,
            json!({"outcome": "rate_limited"}),
        )
        .await;
        return error(
            StatusCode::TOO_MANY_REQUESTS,
            "too many intake drafting requests; wait a moment and try again",
        );
    }
    let list = match s.definitions.list(&org).await {
        Ok(list) => list,
        Err(e) => return definition_error(e),
    };
    let Some(version) = list
        .into_iter()
        .filter(|d| d.status == "published")
        .map(|d| d.definition_version)
        .max()
    else {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "no published definition for this organization",
        );
    };
    let published = match s.definitions.get(&org, version).await {
        Ok(def) => def,
        Err(e) => return definition_error(e),
    };
    let doc = &published.document;
    let areas: HashMap<&str, &str> = doc["areas"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|a| {
                    let id = a["id"].as_str()?;
                    let name = a["name"].as_str().unwrap_or(id);
                    Some((id, name))
                })
                .collect()
        })
        .unwrap_or_default();
    let startable: std::collections::HashSet<&str> = doc["workflows"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter(|w| w["steps"].as_array().is_some_and(|steps| !steps.is_empty()))
                .filter_map(|w| w["mission_id"].as_str())
                .collect()
        })
        .unwrap_or_default();
    let missions: Vec<auxp::intake::DraftMission> = doc["missions"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|m| {
                    let id = m["id"].as_str()?.to_string();
                    if !startable.contains(id.as_str()) {
                        return None;
                    }
                    let name = m["name"].as_str().unwrap_or(&id).to_string();
                    let area = m["area_id"]
                        .as_str()
                        .map(|aid| areas.get(aid).copied().unwrap_or(aid).to_string());
                    let success_criteria = m["success_criteria"]
                        .as_array()
                        .map(|list| {
                            list.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let required_harnesses = m["node_requirements"]["harnesses"]
                        .as_array()
                        .map(|list| {
                            list.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(auxp::intake::DraftMission {
                        id,
                        name,
                        area,
                        success_criteria,
                        required_harnesses,
                    })
                })
                .take(auxp::intake::MAX_MISSIONS)
                .collect()
        })
        .unwrap_or_default();
    if missions.is_empty() {
        return error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "this organization has no startable missions",
        );
    }
    let designated = definitions::intake_drafting_nodes(doc);
    if designated.is_empty() {
        s.audit(
            &org,
            "intake.draft",
            &operator,
            json!({"outcome": "unavailable", "reason": "no_designated_nodes"}),
        )
        .await;
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "No node is designated for mission intake drafting in this organization's definition.",
        );
    }
    let all_nodes = s.registry.list();
    let online_nodes: Vec<String> = {
        let mut ids: Vec<String> = all_nodes
            .iter()
            .filter(|n| {
                n.organization_id == org
                    && n.presence == "online"
                    && s.hub.connected(&n.id)
                    && n.status != "draining"
                    && n.status != "error"
            })
            .map(|n| n.id.clone())
            .collect();
        ids.sort();
        ids.truncate(auxp::intake::MAX_NODES);
        ids
    };
    let selected = all_nodes
        .iter()
        .filter(|n| {
            n.organization_id == org
                && n.presence == "online"
                && s.hub.connected(&n.id)
                && n.status != "draining"
                && n.status != "error"
                && designated.iter().any(|d| d == &n.id)
                && n.accepted_capabilities
                    .iter()
                    .any(|c| c == auxp::intake::CAPABILITY)
        })
        .min_by(|a, b| a.active_runs().cmp(&b.active_runs()).then(a.id.cmp(&b.id)))
        .map(|n| n.id.clone());
    let Some(node_id) = selected else {
        s.audit(
            &org,
            "intake.draft",
            &operator,
            json!({"outcome": "unavailable", "reason": "no_designated_node_online"}),
        )
        .await;
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "No designated intake drafting node is online right now.",
        );
    };
    let repositories: Vec<String> = definitions::intake_repositories(doc)
        .into_iter()
        .take(auxp::intake::MAX_REPOSITORIES)
        .collect();
    let command_id = format!("cmd-{}", random_hex(12));
    let mut params = Map::new();
    for (key, value) in [
        ("protocolVersion", "v1".to_string()),
        ("organizationId", org.clone()),
        ("nodeId", node_id.clone()),
        ("messageId", command_id.clone()),
        ("commandId", command_id.clone()),
        (
            "occurredAt",
            Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ),
        ("commandInstanceId", s.instance.clone()),
    ] {
        params.insert(key.into(), Value::String(value));
    }
    params.insert("goal".into(), Value::String(request.goal));
    params.insert(
        "missions".into(),
        serde_json::to_value(&missions).unwrap_or_else(|_| json!([])),
    );
    if !repositories.is_empty() {
        params.insert(
            "repositories".into(),
            serde_json::to_value(&repositories).unwrap_or_else(|_| json!([])),
        );
    }
    if !online_nodes.is_empty() {
        params.insert(
            "nodes".into(),
            serde_json::to_value(&online_nodes).unwrap_or_else(|_| json!([])),
        );
    }
    let answer = tokio::time::timeout(
        INTAKE_DRAFT_TIMEOUT,
        s.command_uncached(&node_id, auxp::intake::METHOD, params),
    )
    .await;
    let response = match answer {
        Err(_) => {
            s.audit(
                &org,
                "intake.draft",
                &operator,
                json!({"nodeId": node_id, "outcome": "timeout"}),
            )
            .await;
            return error(
                StatusCode::GATEWAY_TIMEOUT,
                "The designated drafting node did not answer in time.",
            );
        }
        Ok(Err(e)) => {
            s.audit(
                &org,
                "intake.draft",
                &operator,
                json!({"nodeId": node_id, "outcome": "refused"}),
            )
            .await;
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                &format!("Could not reach the designated drafting node: {e}"),
            );
        }
        Ok(Ok(response)) => response,
    };
    if let Some(err) = response.error {
        s.audit(
            &org,
            "intake.draft",
            &operator,
            json!({"nodeId": node_id, "outcome": "refused"}),
        )
        .await;
        return error(
            StatusCode::BAD_GATEWAY,
            &format!("Drafting node refused: {}", err.message),
        );
    }
    let result: auxp::intake::DraftResult =
        match serde_json::from_value(response.result.unwrap_or(Value::Null)) {
            Ok(parsed) => parsed,
            Err(e) => {
                s.audit(
                    &org,
                    "intake.draft",
                    &operator,
                    json!({"nodeId": node_id, "outcome": "invalid_response"}),
                )
                .await;
                return error(
                    StatusCode::BAD_GATEWAY,
                    &format!("Invalid drafting response from node: {e}"),
                );
            }
        };
    let allowed_ids: Vec<&str> = missions.iter().map(|m| m.id.as_str()).collect();
    if let Err(reason) = auxp::intake::validate_result(&result, &allowed_ids) {
        s.audit(
            &org,
            "intake.draft",
            &operator,
            json!({"nodeId": node_id, "outcome": "invalid_response"}),
        )
        .await;
        return error(
            StatusCode::BAD_GATEWAY,
            &format!("Invalid drafting response from node: {reason}"),
        );
    }
    match result.status.as_str() {
        auxp::intake::STATUS_DRAFTED => {
            let mission_id = result
                .draft
                .as_ref()
                .map(|d| d.mission_id.clone())
                .unwrap_or_default();
            s.audit(
                &org,
                "intake.draft",
                &operator,
                json!({"nodeId": node_id, "outcome": "drafted", "missionId": mission_id}),
            )
            .await;
            reply(
                StatusCode::OK,
                json!({
                    "nodeId": node_id,
                    "status": result.status,
                    "draft": result.draft,
                    "harness": result.harness,
                }),
            )
        }
        _ => {
            s.audit(
                &org,
                "intake.draft",
                &operator,
                json!({"nodeId": node_id, "outcome": "no_mission_fits"}),
            )
            .await;
            reply(
                StatusCode::OK,
                json!({
                    "nodeId": node_id,
                    "status": result.status,
                    "reason": result.reason,
                    "harness": result.harness,
                }),
            )
        }
    }
}

/// The organization's runs, newest first.
async fn list_runs(State(s): AppState, Path(org): Path<String>, headers: HeaderMap) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    match s.runs.list(&org).await {
        Ok(runs) => reply(StatusCode::OK, json!({"organizationId": org, "runs": runs})),
        Err(e) => mission_error(e),
    }
}

async fn get_run(
    State(s): AppState,
    Path((org, run)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    match s.runs.get(&org, &run).await {
        Ok(run) => reply(
            StatusCode::OK,
            serde_json::to_value(run).unwrap_or_default(),
        ),
        Err(e) => mission_error(e),
    }
}

#[derive(Deserialize)]
struct SonarReportQuery {
    mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UnlockSonarReportBody {
    #[serde(default, alias = "unlock_token")]
    unlock_token: String,
}

async fn put_sonar_report(
    State(s): AppState,
    Path((org, run)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match s.operator(&headers).await {
        Ok(operator) => operator,
        Err(denied) => return *denied,
    };
    if !operator.can(&org, auth::NODE_COMMAND) && !operator.can(&org, auth::ORGANIZATION_PUBLISH) {
        return forbidden(auth::NODE_COMMAND, &org);
    }
    let Some(input) = parse::<sonar_reports::PublishReportInput>(&body, 4 << 20) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    // A report belongs to a mission run of the organization.
    if let Err(e) = s.runs.get(&org, &run).await {
        return mission_error(e);
    }
    let record = match s
        .sonar_reports
        .put(sonar_reports::SonarReportRecord::from_input(
            &org, &run, input,
        ))
        .await
    {
        Ok(record) => record,
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "sonar report store unavailable",
            );
        }
    };
    s.audit(
        &org,
        "sonar.report.published",
        &operator,
        json!({
            "runId": run,
            "digestSha256": record.digest_sha256,
            "findingsCount": record.findings.len(),
            "unlocked": record.unlocked,
        }),
    )
    .await;
    reply(StatusCode::OK, record.teaser_view())
}

async fn get_sonar_report(
    State(s): AppState,
    Path((org, run)): Path<(String, String)>,
    Query(query): Query<SonarReportQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    let record = match s.sonar_reports.get(&org, &run).await {
        Ok(Some(record)) => record,
        Ok(None) => return error(StatusCode::NOT_FOUND, "sonar report not found"),
        Err(_) => {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "sonar report store unavailable",
            );
        }
    };
    let mode = query.mode.as_deref().unwrap_or("teaser");
    match mode {
        "teaser" => reply(StatusCode::OK, record.teaser_view()),
        "full" => {
            if record.unlocked {
                reply(StatusCode::OK, record.full_view())
            } else {
                reply(
                    StatusCode::PAYMENT_REQUIRED,
                    json!({
                        "error": "report_locked",
                        "unlockRequired": true,
                        "teaser": record.teaser_view(),
                    }),
                )
            }
        }
        _ => error(StatusCode::BAD_REQUEST, "mode must be teaser or full"),
    }
}

async fn unlock_sonar_report(
    State(s): AppState,
    Path((org, run)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::ORGANIZATION_PUBLISH).await {
        Ok(operator) => operator,
        Err(denied) => return *denied,
    };
    let Some(keys) = s.sonar_unlock_keys.as_ref() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sonar report unlocking is not configured on this server",
        );
    };
    let Some(payload) = parse::<UnlockSonarReportBody>(&body, 16 << 10) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    let token = payload.unlock_token.trim();
    if token.is_empty() {
        return error(StatusCode::BAD_REQUEST, "unlockToken is required");
    }
    let unavailable = || {
        error(
            StatusCode::SERVICE_UNAVAILABLE,
            "sonar report store unavailable",
        )
    };
    let current = match s.sonar_reports.get(&org, &run).await {
        Ok(Some(record)) => record,
        Ok(None) => return error(StatusCode::NOT_FOUND, "sonar report not found"),
        Err(_) => return unavailable(),
    };
    let unlock_ref = match keys.verify(token, &org, &run, &current.digest_sha256) {
        Ok(reference) => reference,
        Err(sonar_reports::TokenError::Invalid(_)) => {
            return error(StatusCode::FORBIDDEN, "invalid unlock token");
        }
        Err(sonar_reports::TokenError::NotForThisReport(what)) => {
            return error(
                StatusCode::FORBIDDEN,
                &format!("the unlock token is for another {what}"),
            );
        }
    };
    let record = match s
        .sonar_reports
        .unlock(&org, &run, &current.digest_sha256, unlock_ref)
        .await
    {
        Ok(Some(record)) => record,
        // Published again meanwhile: the token was for the content before.
        Ok(None) => {
            return error(
                StatusCode::CONFLICT,
                "the report changed meanwhile; the unlock token is for its earlier content",
            );
        }
        Err(_) => return unavailable(),
    };
    if !current.unlocked {
        s.audit(
            &org,
            "sonar.report.unlocked",
            &operator,
            json!({
                "runId": run,
                "digestSha256": record.digest_sha256,
                "unlockRef": record.unlock_ref,
            }),
        )
        .await;
    }
    reply(
        StatusCode::OK,
        json!({
            "unlocked": record.unlocked,
            "unlockRef": record.unlock_ref,
            "unlockedAt": record.unlocked_at,
            "digestSha256": record.digest_sha256,
        }),
    )
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Downloads one exact artifact revision from the node that holds it
/// (Protocol ADR 0020): chunk by chunk over the node's command connection,
/// each chunk checked against what was asked, the whole checked against its
/// length and SHA-256 before a byte is returned. Served as an attachment.
async fn download_artifact(
    State(s): AppState,
    Path((org, node_id, artifact_id, sha256)): Path<(String, String, String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    if artifact_id.is_empty() || artifact_id.chars().count() > 128 || !is_sha256(&sha256) {
        return error(
            StatusCode::BAD_REQUEST,
            "an artifact id and its lowercase SHA-256 are required",
        );
    }
    if s.registry
        .get(&node_id)
        .filter(|node| node.organization_id == org)
        .is_none()
    {
        return error(StatusCode::NOT_FOUND, "unknown node");
    }
    if !node_accepted(&s, &org, &node_id, ARTIFACT_LIFECYCLE_CAPABILITY) {
        return error(
            StatusCode::CONFLICT,
            "the node has not negotiated artifact retrieval",
        );
    }
    let (media_type, bytes) = match fetch_artifact(&s, &org, &node_id, &artifact_id, &sha256).await
    {
        Ok(fetched) => fetched,
        Err(response) => return *response,
    };
    let file_name: String = artifact_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let mut response = Response::new(axum::body::Body::from(bytes));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(value) = HeaderValue::from_str(&format!("attachment; filename=\"{file_name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(value) = HeaderValue::from_str(&media_type) {
        headers.insert("x-artifact-media-type", value);
    }
    if let Ok(value) = HeaderValue::from_str(&sha256) {
        headers.insert("x-artifact-sha256", value);
    }
    response
}

/// The bytes and media type of one artifact revision, read from its node.
async fn fetch_artifact(
    s: &Inner,
    organization_id: &str,
    node_id: &str,
    artifact_id: &str,
    sha256: &str,
) -> Result<(String, Vec<u8>), Box<Response>> {
    let mut bytes = Vec::new();
    let mut declared: Option<(u64, String)> = None;
    loop {
        let offset = bytes.len() as u64;
        let command_id = format!("artifact-{}", random_hex(12));
        let mut params = node_command_params(s, organization_id, node_id, &command_id);
        params.insert("artifactId".into(), json!(artifact_id));
        params.insert("sha256".into(), json!(sha256));
        params.insert("offset".into(), json!(offset));
        params.insert("maxBytes".into(), json!(ARTIFACT_CHUNK_BYTES));
        let answer = tokio::time::timeout(
            Duration::from_secs(30),
            s.command_uncached(node_id, "artifact.get", params),
        )
        .await;
        let response = match answer {
            Ok(Ok(response)) => response,
            Ok(Err(SendError::NotConnected)) => {
                return Err(Box::new(error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "the node is not connected",
                )));
            }
            _ => {
                return Err(Box::new(error(
                    StatusCode::BAD_GATEWAY,
                    "the node did not answer the artifact request",
                )));
            }
        };
        if let Some(refused) = response.error {
            return Err(Box::new(if refused.message.contains("gone") {
                error(StatusCode::GONE, "the artifact revision is gone")
            } else {
                error(
                    StatusCode::NOT_FOUND,
                    "the artifact revision is not available",
                )
            }));
        }
        let invalid = || {
            error(
                StatusCode::BAD_GATEWAY,
                "the node sent an invalid artifact chunk",
            )
        };
        let chunk: auxp::artifact::ArtifactChunk = response
            .result
            .and_then(|result| serde_json::from_value(result).ok())
            .ok_or_else(|| Box::new(invalid()))?;
        let data = chunk
            .validate(artifact_id, sha256, offset, ARTIFACT_CHUNK_BYTES as usize)
            .map_err(|_| Box::new(invalid()))?;
        match &declared {
            None => declared = Some((chunk.byte_length, chunk.media_type.clone())),
            Some((length, media_type))
                if *length == chunk.byte_length && *media_type == chunk.media_type => {}
            Some(_) => {
                return Err(Box::new(error(
                    StatusCode::BAD_GATEWAY,
                    "the artifact changed while it was read",
                )));
            }
        }
        bytes.extend(data);
        if bytes.len() as u64 >= chunk.byte_length {
            break;
        }
    }
    let (length, media_type) = declared.unwrap_or_default();
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes));
    if bytes.len() as u64 != length || digest != sha256 {
        return Err(Box::new(error(
            StatusCode::BAD_GATEWAY,
            "the artifact bytes do not match their digest",
        )));
    }
    Ok((media_type, bytes))
}

/// `pause`, `resume` (a failed run retries its step) or `cancel`.
async fn control_run(
    State(s): AppState,
    Path((org, run, action)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let control = match action.as_str() {
        "pause" => missions::Control::Pause,
        "resume" => missions::Control::Resume,
        "cancel" => missions::Control::Cancel,
        _ => return error(StatusCode::NOT_FOUND, "unknown action"),
    };
    let operator = match operator_in(&s, &headers, &org, auth::NODE_COMMAND).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    match s
        .engine()
        .control(
            &org,
            &run,
            control,
            &Actor::of(&operator.subject),
            &NodesVia(&s),
        )
        .await
    {
        Ok(run) => reply(
            StatusCode::OK,
            serde_json::to_value(run).unwrap_or_default(),
        ),
        Err(missions::Error::Invalid(m)) => error(StatusCode::CONFLICT, &m),
        Err(e) => mission_error(e),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSchedule {
    expected_revision: i64,
    schedule: schedules::Create,
}

async fn list_schedules(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    match s.schedules.list(&org).await {
        Ok(schedules) => reply(
            StatusCode::OK,
            json!({"organizationId":org,"schedules":schedules}),
        ),
        Err(error) => schedule_error(error),
    }
}

async fn get_schedule(
    State(s): AppState,
    Path((org, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) = operator_in(&s, &headers, &org, auth::ORGANIZATION_READ).await {
        return *denied;
    }
    match s.schedules.get(&org, &id).await {
        Ok(schedule) => {
            let occurrences = match s.schedules.occurrences(&org, &id).await {
                Ok(occurrences) => occurrences,
                Err(error) => return schedule_error(error),
            };
            reply(
                StatusCode::OK,
                json!({"schedule":schedule,"occurrences":occurrences}),
            )
        }
        Err(error) => schedule_error(error),
    }
}

async fn create_schedule(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::NODE_COMMAND).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(input) = parse::<schedules::Create>(&body, 1 << 20) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    let next = match schedules::validate(&input) {
        Ok(next) => next,
        Err(e) => return schedule_error(e),
    };
    let now = Utc::now();
    let schedule = schedules::Schedule {
        schedule_id: format!("schedule-{}", random_hex(12)),
        organization_id: org.clone(),
        name: input.name.trim().to_string(),
        input: input.input,
        cron: input.cron,
        timezone: input.timezone,
        run_at: input.run_at,
        missed_policy: input.missed_policy,
        concurrency_policy: input.concurrency_policy,
        status: schedules::ACTIVE.into(),
        next_run_at: next,
        last_run_at: None,
        last_run_id: None,
        created_by: operator.subject.clone(),
        created_at: now,
        updated_at: now,
        revision: 1,
    };
    match s.schedules.create(&schedule).await {
        Ok(()) => {
            s.audit(
                &org,
                "mission.schedule.created",
                &operator,
                json!({"scheduleId":schedule.schedule_id,"name":schedule.name}),
            )
            .await;
            reply(StatusCode::CREATED, json!(schedule))
        }
        Err(e) => schedule_error(e),
    }
}

async fn update_schedule(
    State(s): AppState,
    Path((org, id)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::NODE_COMMAND).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(update) = parse::<UpdateSchedule>(&body, 1 << 20) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    let next = match schedules::validate(&update.schedule) {
        Ok(next) => next,
        Err(e) => return schedule_error(e),
    };
    let mut schedule = match s.schedules.get(&org, &id).await {
        Ok(s) => s,
        Err(e) => return schedule_error(e),
    };
    if schedule.revision != update.expected_revision {
        return schedule_error(schedules::Error::Conflict);
    }
    schedule.name = update.schedule.name.trim().to_string();
    schedule.input = update.schedule.input;
    schedule.cron = update.schedule.cron;
    schedule.timezone = update.schedule.timezone;
    schedule.run_at = update.schedule.run_at;
    schedule.missed_policy = update.schedule.missed_policy;
    schedule.concurrency_policy = update.schedule.concurrency_policy;
    if schedule.status != schedules::PAUSED {
        schedule.status = schedules::ACTIVE.into();
    }
    schedule.next_run_at = next;
    schedule.updated_at = Utc::now();
    schedule.revision += 1;
    match s.schedules.save(&schedule).await {
        Ok(()) => {
            s.audit(
                &org,
                "mission.schedule.updated",
                &operator,
                json!({"scheduleId":id,"revision":schedule.revision}),
            )
            .await;
            reply(StatusCode::OK, json!(schedule))
        }
        Err(e) => schedule_error(e),
    }
}

async fn control_schedule(
    State(s): AppState,
    Path((org, id, action)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::NODE_COMMAND).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let mut schedule = match s.schedules.get(&org, &id).await {
        Ok(s) => s,
        Err(e) => return schedule_error(e),
    };
    match action.as_str() {
        "pause" if schedule.status == schedules::ACTIVE => {
            schedule.status = schedules::PAUSED.into()
        }
        "resume" if schedule.status == schedules::PAUSED => {
            schedule.status = schedules::ACTIVE.into();
            schedule.next_run_at = match schedules::validate(&schedules::Create {
                name: schedule.name.clone(),
                input: schedule.input.clone(),
                cron: schedule.cron.clone(),
                timezone: schedule.timezone.clone(),
                run_at: schedule.run_at,
                missed_policy: schedule.missed_policy,
                concurrency_policy: schedule.concurrency_policy,
            }) {
                Ok(next) => next,
                Err(e) => return schedule_error(e),
            };
        }
        _ => return error(StatusCode::CONFLICT, "schedule cannot perform that action"),
    }
    schedule.updated_at = Utc::now();
    schedule.revision += 1;
    match s.schedules.save(&schedule).await {
        Ok(()) => {
            s.audit(
                &org,
                &format!("mission.schedule.{action}d"),
                &operator,
                json!({"scheduleId":id}),
            )
            .await;
            reply(StatusCode::OK, json!(schedule))
        }
        Err(e) => schedule_error(e),
    }
}

async fn delete_schedule(
    State(s): AppState,
    Path((org, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::NODE_COMMAND).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let mut schedule = match s.schedules.get(&org, &id).await {
        Ok(s) => s,
        Err(e) => return schedule_error(e),
    };
    schedule.status = schedules::DELETED.into();
    schedule.next_run_at = None;
    schedule.updated_at = Utc::now();
    schedule.revision += 1;
    match s.schedules.save(&schedule).await {
        Ok(()) => {
            s.audit(
                &org,
                "mission.schedule.deleted",
                &operator,
                json!({"scheduleId":id}),
            )
            .await;
            reply(StatusCode::OK, json!({"deleted":true,"scheduleId":id}))
        }
        Err(e) => schedule_error(e),
    }
}

fn schedule_error(e: schedules::Error) -> Response {
    match e {
        schedules::Error::NotFound => error(StatusCode::NOT_FOUND, "schedule not found"),
        schedules::Error::Invalid(message) => error(StatusCode::UNPROCESSABLE_ENTITY, &message),
        schedules::Error::Conflict => {
            error(StatusCode::CONFLICT, "schedule changed meanwhile; retry")
        }
        schedules::Error::Storage(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "schedule store unavailable",
        ),
    }
}

async fn tick_schedules(s: &Inner) {
    let now = Utc::now();
    let claimed = match s.schedules.claim_due(now, 50).await {
        Ok(items) => items,
        Err(error) => {
            eprintln!("agentux-command: schedule claim failed: {error}");
            return;
        }
    };
    for occurrence in claimed
        .iter()
        .filter(|item| item.status == schedules::SKIPPED)
    {
        audit_schedule_event(s, occurrence, "skipped").await;
    }
    let pending = match s.schedules.claim_pending(now, 50).await {
        Ok(items) => items,
        Err(error) => {
            eprintln!("agentux-command: schedule queue read failed: {error}");
            return;
        }
    };
    for mut occurrence in pending {
        let schedule = match s
            .schedules
            .get(&occurrence.organization_id, &occurrence.schedule_id)
            .await
        {
            Ok(schedule) => schedule,
            Err(_) => continue,
        };
        let active = match s.runs.active(Some(&occurrence.organization_id)).await {
            Ok(active) => active,
            Err(error) => {
                eprintln!("agentux-command: could not check schedule concurrency: {error}");
                occurrence.status = schedules::PENDING.into();
                let _ = s.schedules.set_occurrence(&occurrence).await;
                continue;
            }
        };
        let overlaps = active
            .iter()
            .any(|run| run.schedule_id.as_deref() == Some(&schedule.schedule_id));
        if overlaps && schedule.concurrency_policy == schedules::ConcurrencyPolicy::Queue {
            occurrence.status = schedules::PENDING.into();
            let _ = s.schedules.set_occurrence(&occurrence).await;
            continue;
        }
        if overlaps && schedule.concurrency_policy == schedules::ConcurrencyPolicy::Skip {
            occurrence.status = schedules::SKIPPED.into();
            if s.schedules.set_occurrence(&occurrence).await.is_ok() {
                audit_schedule_event(s, &occurrence, "skipped").await;
            }
            continue;
        }
        match s
            .engine()
            .start_with_id(
                &occurrence.organization_id,
                schedule.input.clone(),
                &Actor {
                    kind: "service".into(),
                    id: "command.schedule".into(),
                },
                &NodesVia(s),
                missions::RunIdentity {
                    run_id: occurrence.run_id.clone(),
                    schedule_id: Some(schedule.schedule_id.clone()),
                    scheduled_for: Some(occurrence.scheduled_for),
                },
            )
            .await
        {
            Ok(run) => {
                occurrence.status = schedules::DISPATCHED.into();
                occurrence.run = serde_json::to_value(run).ok();
            }
            Err(missions::Error::Storage(_)) => continue,
            Err(e) => {
                occurrence.status = schedules::FAILED.into();
                occurrence.error = e.to_string();
            }
        }
        if let Err(error) = s.schedules.set_occurrence(&occurrence).await {
            eprintln!("agentux-command: schedule occurrence update failed: {error}");
        } else {
            audit_schedule_event(s, &occurrence, &occurrence.status).await;
        }
    }
}

async fn audit_schedule_event(s: &Inner, occurrence: &schedules::Occurrence, outcome: &str) {
    let event_id = format!("audit-{}", random_hex(12));
    let event = office::Event {
        event_id: event_id.clone(),
        event_type: format!("mission.schedule.occurrence.{outcome}"),
        organization_id: occurrence.organization_id.clone(),
        node_id: "command.audit".into(),
        occurred_at: crate::now_rfc3339(),
        correlation_id: event_id,
        actor: Some(json!({"kind":"service","id":"command.schedule"})),
        data: Some(
            json!({"scheduleId":occurrence.schedule_id,"runId":occurrence.run_id,"scheduledFor":occurrence.scheduled_for}),
        ),
        ..office::Event::default()
    };
    if let Err(error) = s.office.apply_event(event).await {
        eprintln!("agentux-command: schedule audit event failed: {error}");
    } else {
        s.changed.notify_waiters();
    }
}

/// Fields of an event's data the audit export leaves out: what people and
/// agents wrote, which an audit needs to know happened, not to read.
const REDACTED: &[&str] = &["prompt", "detail", "message", "body", "answer", "reason"];

/// `event` as the audit export shows it.
fn redacted(mut event: office::Event) -> office::Event {
    if let Some(Value::Object(data)) = &mut event.data {
        for key in REDACTED {
            if let Some(value) = data.get_mut(*key)
                && !value.is_null()
            {
                *value = Value::String("[redacted]".into());
            }
        }
    }
    event
}

/// sha256 of `prev` and the compact JSON of `record`, in hex.
pub fn chain_hash(prev: &str, record: &Value) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(prev.as_bytes());
    hasher.update(b"\n");
    hasher.update(record.to_string().as_bytes());
    hex::encode(hasher.finalize())
}

#[derive(Deserialize)]
struct ExportQuery {
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    until: Option<String>,
}

/// The most events one export carries.
const EXPORT_LIMIT: usize = 100_000;

/// The organization's audit trail as NDJSON, tamper-evident: each line is
/// `{"cursor", "event", "prev", "hash"}` with `hash` = sha256(`prev` + "\n" +
/// the line's compact JSON without `hash`), `prev` the previous line's hash
/// (empty for the first); the last line is `{"organizationId", "count",
/// "digest", ...}`, `digest` the last hash. Prompts and other free text are
/// redacted. Needs `audit.read`; the export itself is audited.
async fn export_audit(
    State(s): AppState,
    Path(org): Path<String>,
    Query(query): Query<ExportQuery>,
    headers: HeaderMap,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::AUDIT_READ).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let time = |value: &Option<String>| match value.as_deref() {
        None | Some("") => Ok(None),
        Some(text) => chrono::DateTime::parse_from_rfc3339(text)
            .map(|t| Some(t.with_timezone(&Utc)))
            .map_err(|_| ()),
    };
    let (Ok(since), Ok(until)) = (time(&query.since), time(&query.until)) else {
        return error(
            StatusCode::BAD_REQUEST,
            "since and until are RFC 3339 times",
        );
    };
    let mut out = String::new();
    let (mut prev, mut count, mut after) = (String::new(), 0usize, 0i64);
    loop {
        let replay = office::Replay {
            after,
            since,
            until,
            limit: 1000,
            ..office::Replay::default()
        };
        let batch = match s.office.events(&org, &replay).await {
            Ok(batch) => batch,
            Err(_) => return error(StatusCode::SERVICE_UNAVAILABLE, "event log unavailable"),
        };
        if batch.is_empty() || count >= EXPORT_LIMIT {
            break;
        }
        for logged in batch {
            after = logged.cursor;
            let mut record =
                json!({"cursor": logged.cursor, "event": redacted(logged.event), "prev": prev});
            let hash = chain_hash(&prev, &record);
            record["hash"] = Value::String(hash.clone());
            out.push_str(&record.to_string());
            out.push('\n');
            prev = hash;
            count += 1;
        }
    }
    let summary = json!({
        "organizationId": org,
        "count": count,
        "digest": prev,
        "truncated": count >= EXPORT_LIMIT,
        "since": query.since,
        "until": query.until,
        "exportedAt": crate::now_rfc3339(),
    });
    out.push_str(&summary.to_string());
    out.push('\n');
    s.audit(
        &org,
        "audit.exported",
        &operator,
        json!({"count": count, "digest": prev, "since": query.since, "until": query.until}),
    )
    .await;
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/x-ndjson")],
        out,
    )
        .into_response()
}

#[derive(Deserialize)]
struct ReviewRequest {
    #[serde(default)]
    decision: String,
    #[serde(default)]
    comment: String,
}

/// Reviews a draft's current revision (`approval.decide`): `approved` or
/// `changes_requested`. Nobody reviews their own changes; `If-Match` makes
/// sure the reviewer saw the revision they decide on.
async fn review_definition(
    State(s): AppState,
    Path((org, version)): Path<(String, i64)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let operator = match operator_in(&s, &headers, &org, auth::APPROVAL_DECIDE).await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(request) = parse::<ReviewRequest>(&body, 64 << 10) else {
        return error(StatusCode::BAD_REQUEST, "invalid JSON");
    };
    let review = definitions::Review {
        reviewer: Actor::of(&operator.subject),
        decision: request.decision,
        comment: request.comment,
        revision: 0,
        reviewed_at: Utc::now(),
    };
    match s
        .definitions
        .review(&org, version, review, if_match(&headers))
        .await
    {
        Ok(definition) => {
            let last = definition.reviews.last();
            s.audit(
                &org,
                "organization.definition.reviewed",
                &operator,
                json!({
                    "definitionVersion": definition.definition_version,
                    "revision": definition.revision,
                    "decision": last.map(|r| r.decision.as_str()),
                    "comment": last.map(|r| r.comment.as_str()),
                }),
            )
            .await;
            definition_reply(StatusCode::OK, &definition)
        }
        Err(e) => definition_error(e),
    }
}

/// Sends a decision on a node's approval to that node (`request.resolve`):
/// what the delivery came to, for the decider.
async fn deliver(
    s: &Inner,
    organization_id: &str,
    approval: &Map<String, Value>,
    decision: &str,
    reason: &str,
    key: &str,
) -> Value {
    use missions::{NodeError, Nodes};
    let text = |k: &str| {
        approval
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let node = text("nodeId");
    let mut params = Map::new();
    for (k, v) in [
        ("commandId", format!("resolve-{}-{key}", text("id"))),
        ("runId", text("runId")),
        ("requestId", text("requestId")),
        (
            "resolution",
            if decision == "approved" {
                "approve"
            } else {
                "deny"
            }
            .to_string(),
        ),
    ] {
        params.insert(k.into(), Value::String(v));
    }
    if !reason.is_empty() {
        params.insert("answer".into(), Value::String(reason.into()));
    }
    match NodesVia(s)
        .command(organization_id, &node, "request.resolve", params)
        .await
    {
        Ok(_) => json!({"nodeId": node, "delivered": true}),
        Err(NodeError::Unreachable(e) | NodeError::Held(e) | NodeError::Refused(e)) => {
            json!({"nodeId": node, "delivered": false, "error": e})
        }
    }
}

/// `/office` → `/office/`, so Office's relative paths resolve under it.
async fn office_root(State(s): AppState) -> Response {
    if s.office_dir.is_none() {
        return error(StatusCode::NOT_FOUND, "Office is not served here");
    }
    (
        StatusCode::PERMANENT_REDIRECT,
        [(header::LOCATION, "/office/")],
    )
        .into_response()
}

async fn office_index(state: AppState, headers: HeaderMap) -> Response {
    office_file(state, Path("index.html".to_string()), headers).await
}

/// One of Office's files, or its `config.js`, made for the operator asking:
/// the organization to show and whether this server signs people in.
async fn office_file(State(s): AppState, Path(file): Path<String>, headers: HeaderMap) -> Response {
    let Some(dir) = &s.office_dir else {
        return error(StatusCode::NOT_FOUND, "Office is not served here");
    };
    if file == "config.js" {
        // Who is asking, if anyone: their organization, or the default one.
        let organization = match s.operator(&headers).await {
            Ok(operator) => match operator.organizations_with(auth::ORGANIZATION_READ) {
                Some(orgs) if orgs.len() == 1 => orgs.into_iter().next().unwrap_or_default(),
                Some(orgs)
                    if !s.office_organization.is_empty()
                        && orgs.contains(&s.office_organization) =>
                {
                    s.office_organization.clone()
                }
                Some(orgs) => orgs.into_iter().next().unwrap_or_default(),
                None => s.office_organization.clone(),
            },
            Err(_) => s.office_organization.clone(),
        };
        let organization = if organization.is_empty() {
            "org-demo".to_string()
        } else {
            organization
        };
        let config =
            json!({"command": true, "organizationId": organization, "signIn": s.oidc.is_some()});
        return office_reply(
            "text/javascript; charset=utf-8",
            format!("globalThis.AGENTUX_OFFICE_CONFIG = {config};\n").into_bytes(),
        );
    }
    bundle_asset(dir, &file).await
}

/// `/console` → `/console/`, so console assets resolve beside the page.
async fn console_root(State(s): AppState) -> Response {
    if s.console_dir.is_none() {
        return error(StatusCode::NOT_FOUND, "Command console is not served here");
    }
    (
        StatusCode::PERMANENT_REDIRECT,
        [(header::LOCATION, "/console/")],
    )
        .into_response()
}

async fn console_index(state: AppState, headers: HeaderMap) -> Response {
    console_file(state, Path("index.html".to_string()), headers).await
}

/// The console config contains public feature flags only; operator identity and
/// authorization are resolved through the same-origin session API.
async fn console_file(
    State(s): AppState,
    Path(file): Path<String>,
    _headers: HeaderMap,
) -> Response {
    let Some(dir) = &s.console_dir else {
        return error(StatusCode::NOT_FOUND, "Command console is not served here");
    };
    if file == "config.js" {
        let config = json!({"command": true, "signIn": s.oidc.is_some()});
        return office_reply(
            "text/javascript; charset=utf-8",
            format!("globalThis.AGENTUX_COMMAND_CONFIG = {config};\n").into_bytes(),
        );
    }
    bundle_asset(dir, &file).await
}

/// A static asset from an app bundle: only plain, visible file names and
/// supported web types are served.
async fn bundle_asset(dir: &std::path::Path, file: &str) -> Response {
    // Only plain file names from the bundle: nothing above it, no hidden files.
    let safe = !file.is_empty()
        && !file.starts_with('.')
        && file
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    let kind = match file.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("webp") => "image/webp",
        Some("woff2") => "font/woff2",
        _ => "",
    };
    if !safe || kind.is_empty() {
        return error(StatusCode::NOT_FOUND, "not found");
    }
    match tokio::fs::read(dir.join(file)).await {
        Ok(body) => office_reply(kind, body),
        Err(_) => error(StatusCode::NOT_FOUND, "not found"),
    }
}

/// A web app asset, with the headers a page served next to an API wants.
fn office_reply(kind: &str, body: Vec<u8>) -> Response {
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    let set = |headers: &mut HeaderMap, name: header::HeaderName, value: &str| {
        if let Ok(value) = HeaderValue::from_str(value) {
            headers.insert(name, value);
        }
    };
    set(headers, header::CONTENT_TYPE, kind);
    set(headers, header::CACHE_CONTROL, "no-cache");
    set(headers, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(headers, header::REFERRER_POLICY, "same-origin");
    set(
        headers,
        header::CONTENT_SECURITY_POLICY,
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'",
    );
    response
}

// A2A at Command's edge, inbound (command#71, agentux ADR 0025). The
// objects and rules are in [`a2a`]; here, who may call and what each call
// does to runs.

/// An answer in the binding's media type.
fn a2a_reply(status: StatusCode, body: Value) -> Response {
    let mut response = reply(status, body);
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(a2a::MEDIA_TYPE),
    );
    response
}

fn a2a_failure(failure: a2a::Failure) -> Response {
    a2a_reply(
        StatusCode::from_u16(failure.http).unwrap_or(StatusCode::BAD_REQUEST),
        failure.body(),
    )
}

fn a2a_version(headers: &HeaderMap) -> Result<(), Box<Response>> {
    a2a::check_version(headers.get("a2a-version").and_then(|v| v.to_str().ok()))
        .map_err(|f| Box::new(a2a_failure(f)))
}

/// The caller of an A2A operation: a bearer credential only, never a
/// browser session (no page may submit on a signed-in operator's behalf),
/// holding `capability` in `org`. A refusal to an authenticated caller goes
/// to the organization's audit trail.
async fn a2a_caller(
    s: &Inner,
    headers: &HeaderMap,
    org: &str,
    capability: &str,
    operation: &str,
) -> Result<Principal, Box<Response>> {
    let token = bearer(headers);
    if token.is_empty() || token.starts_with(auth::SESSION_PREFIX) {
        return Err(Box::new(a2a_failure(a2a::Failure::of(
            401,
            "UNAUTHENTICATED",
            "a bearer service token is required",
        ))));
    }
    let Ok(principal) = s.operator(headers).await else {
        return Err(Box::new(a2a_failure(a2a::Failure::of(
            401,
            "UNAUTHENTICATED",
            "invalid credentials",
        ))));
    };
    if !principal.can(org, capability) {
        s.audit_as(
            org,
            "a2a.request.denied",
            Actor::of(&principal.subject),
            json!({"operation": operation, "capability": capability}),
        )
        .await;
        return Err(Box::new(a2a_failure(a2a::Failure::of(
            403,
            "PERMISSION_DENIED",
            "not allowed",
        ))));
    }
    Ok(principal)
}

/// The organization's name and A2A skills, from its newest published
/// definition; none without one.
async fn a2a_published(s: &Inner, org: &str) -> Result<(String, Vec<a2a::Skill>), Box<Response>> {
    let unavailable = |_| {
        Box::new(a2a_failure(a2a::Failure::of(
            503,
            "UNAVAILABLE",
            "definitions unavailable",
        )))
    };
    let Some(published) = s
        .definitions
        .list(org)
        .await
        .map_err(unavailable)?
        .into_iter()
        .find(|d| d.status == "published")
    else {
        return Ok((org.to_string(), Vec::new()));
    };
    let document = s
        .definitions
        .get(org, published.definition_version)
        .await
        .map_err(unavailable)?
        .document;
    let name = document["organization"]["name"]
        .as_str()
        .unwrap_or(org)
        .to_string();
    Ok((name, a2a::skills(&document)))
}

/// The task as A2A shows it, latching a terminal state the first time it
/// is seen.
async fn a2a_project(s: &Inner, record: &mut a2a::TaskRecord, run: &missions::Run) -> Value {
    let state = a2a::current_state(record, run);
    if record.terminal_state.is_none() && a2a::terminal(&state) {
        if let Err(e) = s
            .a2a_tasks
            .latch(&record.organization_id, &record.task_id, &state, Utc::now())
            .await
        {
            eprintln!("agentux-command: a2a latch {}: {e}", record.task_id);
        }
        record.terminal_state = Some(state);
    }
    a2a::task_json(record, run)
}

async fn a2a_task(
    s: &Inner,
    org: &str,
    task: &str,
) -> Result<(a2a::TaskRecord, missions::Run), Box<Response>> {
    let unavailable = |e: String| {
        eprintln!("agentux-command: a2a {org}: {e}");
        Box::new(a2a_failure(a2a::Failure::of(
            503,
            "UNAVAILABLE",
            "tasks unavailable",
        )))
    };
    let not_found = || {
        Box::new(a2a_failure(a2a::Failure::a2a(
            "TASK_NOT_FOUND",
            "no such task",
        )))
    };
    let record = s.a2a_tasks.get(org, task).await.map_err(unavailable)?;
    let Some(record) = record else {
        return Err(not_found());
    };
    match s.runs.get(org, &record.run_id).await {
        Ok(run) => Ok((record, run)),
        Err(missions::Error::NotFound) => Err(not_found()),
        Err(e) => Err(unavailable(e.to_string())),
    }
}

/// `GET /a2a/<org>/.well-known/agent-card.json`: the organization's card,
/// for callers of the organization only (no public card).
async fn a2a_agent_card(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(denied) =
        a2a_caller(&s, &headers, &org, auth::ORGANIZATION_READ, "GetAgentCard").await
    {
        return *denied;
    }
    let (name, skills) = match a2a_published(&s, &org).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    if skills.is_empty() {
        return a2a_failure(a2a::Failure::of(
            404,
            "NOT_FOUND",
            "this organization offers no A2A skills",
        ));
    }
    let url = format!("{}/a2a/{org}", s.base_url(&headers));
    a2a_reply(StatusCode::OK, a2a::agent_card(&name, &url, &skills))
}

/// `POST /a2a/<org>/message:send`: admits a task as a mission run. The task
/// is answered as soon as it is admitted (a run may take hours); callers
/// follow it with `GetTask`.
async fn a2a_send_message(
    State(s): AppState,
    Path(org): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(refused) = a2a_version(&headers) {
        return *refused;
    }
    let principal = match a2a_caller(&s, &headers, &org, auth::NODE_COMMAND, "SendMessage").await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let Some(config) = s.a2a.clone() else {
        return not_found().await;
    };
    let media = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media != a2a::MEDIA_TYPE && media != "application/json" {
        return a2a_failure(a2a::Failure::of(
            415,
            "INVALID_ARGUMENT",
            "send application/a2a+json",
        ));
    }
    if body.len() > a2a::MAX_BODY {
        return a2a_failure(a2a::Failure::of(
            413,
            "INVALID_ARGUMENT",
            format!("the request is over {} bytes", a2a::MAX_BODY),
        ));
    }
    let Ok(request) = serde_json::from_slice::<Value>(&body) else {
        return a2a_failure(a2a::Failure::invalid("the body is not JSON"));
    };
    let submission = match a2a::submission(&request) {
        Ok(found) => found,
        Err(failure) => return a2a_failure(failure),
    };
    let (_, skills) = match a2a_published(&s, &org).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let skill = match a2a::choose(&skills, submission.skill_id.as_deref()) {
        Ok(skill) => skill.clone(),
        Err(failure) => return a2a_failure(failure),
    };
    let unavailable = |e: String| {
        eprintln!("agentux-command: a2a {org}: {e}");
        a2a_failure(a2a::Failure::of(503, "UNAVAILABLE", "tasks unavailable"))
    };
    // A resend of the same message is the same task.
    match s
        .a2a_tasks
        .by_message(&org, &principal.subject, &submission.message_id)
        .await
    {
        Ok(Some(mut record)) => {
            return match s.runs.get(&org, &record.run_id).await {
                Ok(run) => a2a_reply(
                    StatusCode::OK,
                    json!({"task": a2a_project(&s, &mut record, &run).await}),
                ),
                Err(e) => unavailable(e.to_string()),
            };
        }
        Ok(None) => {}
        Err(e) => return unavailable(e),
    }
    // A principal's unfinished tasks are bounded.
    let open = match s
        .a2a_tasks
        .open(&org, &principal.subject, s.runs.as_ref())
        .await
    {
        Ok(open) => open,
        Err(e) => return unavailable(e),
    };
    let mut active = 0;
    for (mut record, run) in open {
        a2a_project(&s, &mut record, &run).await;
        if record.terminal_state.is_none() {
            active += 1;
        }
    }
    if active >= config.max_active_per_principal {
        return a2a_failure(a2a::Failure::of(
            429,
            "RESOURCE_EXHAUSTED",
            format!(
                "at most {} unfinished tasks at once",
                config.max_active_per_principal
            ),
        ));
    }
    let run_id = a2a::run_id(&org, &principal.subject, &submission.message_id);
    let input = missions::Input {
        mission_id: skill.mission_id.clone(),
        repository: skill.repository.clone(),
        prompt: submission.prompt.clone(),
        title: skill.name.clone(),
        node_id: String::new(),
    };
    let run = match s
        .engine()
        .start_with_id(
            &org,
            input,
            &Actor::of(&principal.subject),
            &NodesVia(&s),
            missions::RunIdentity {
                run_id: run_id.clone(),
                schedule_id: None,
                scheduled_for: None,
            },
        )
        .await
    {
        Ok(run) => run,
        Err(missions::Error::Invalid(m)) => return a2a_failure(a2a::Failure::invalid(m)),
        Err(e) => return unavailable(e.to_string()),
    };
    let now = Utc::now();
    let record = a2a::TaskRecord {
        organization_id: org.clone(),
        task_id: format!("task-{}", crate::random_hex(16)),
        context_id: submission
            .context_id
            .clone()
            .unwrap_or_else(|| format!("ctx-{}", crate::random_hex(16))),
        run_id,
        principal: principal.subject.clone(),
        skill_id: skill.id.clone(),
        message_id: submission.message_id.clone(),
        terminal_state: None,
        created_at: now,
        updated_at: now,
    };
    let mut record = match s.a2a_tasks.insert(record).await {
        Ok(kept) => kept,
        Err(e) => return unavailable(e),
    };
    s.audit_as(
        &org,
        "a2a.task.submitted",
        Actor::of(&principal.subject),
        json!({
            "taskId": record.task_id, "contextId": record.context_id,
            "runId": record.run_id, "skillId": record.skill_id,
            "missionId": skill.mission_id,
        }),
    )
    .await;
    a2a_reply(
        StatusCode::OK,
        json!({"task": a2a_project(&s, &mut record, &run).await}),
    )
}

/// `GET /a2a/<org>/tasks/<task>`.
async fn a2a_get_task(
    State(s): AppState,
    Path((org, task)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if let Err(refused) = a2a_version(&headers) {
        return *refused;
    }
    if let Err(denied) = a2a_caller(&s, &headers, &org, auth::ORGANIZATION_READ, "GetTask").await {
        return *denied;
    }
    match a2a_task(&s, &org, &task).await {
        Ok((mut record, run)) => {
            a2a_reply(StatusCode::OK, a2a_project(&s, &mut record, &run).await)
        }
        Err(response) => *response,
    }
}

/// `POST /a2a/<org>/tasks/<task>:cancel`: cancels the run, as an operator's
/// cancel would (the node is asked to stop it; its policy still applies).
async fn a2a_cancel_task(
    State(s): AppState,
    Path((org, task)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let Some(task) = task.strip_suffix(":cancel") else {
        return not_found().await;
    };
    if let Err(refused) = a2a_version(&headers) {
        return *refused;
    }
    let principal = match a2a_caller(&s, &headers, &org, auth::NODE_COMMAND, "CancelTask").await {
        Ok(p) => p,
        Err(denied) => return *denied,
    };
    let (mut record, run) = match a2a_task(&s, &org, task).await {
        Ok(found) => found,
        Err(response) => return *response,
    };
    let not_cancelable = || {
        a2a_failure(a2a::Failure::a2a(
            "TASK_NOT_CANCELABLE",
            "the task has already ended",
        ))
    };
    a2a_project(&s, &mut record, &run).await;
    if record.terminal_state.is_some() {
        return not_cancelable();
    }
    let run = match s
        .engine()
        .control(
            &org,
            &record.run_id,
            missions::Control::Cancel,
            &Actor::of(&principal.subject),
            &NodesVia(&s),
        )
        .await
    {
        Ok(run) => run,
        Err(missions::Error::Invalid(_)) => return not_cancelable(),
        Err(e) => {
            eprintln!("agentux-command: a2a cancel {task}: {e}");
            return a2a_failure(a2a::Failure::of(503, "UNAVAILABLE", "tasks unavailable"));
        }
    };
    s.audit_as(
        &org,
        "a2a.task.cancel_requested",
        Actor::of(&principal.subject),
        json!({"taskId": record.task_id, "runId": record.run_id}),
    )
    .await;
    a2a_reply(StatusCode::OK, a2a_project(&s, &mut record, &run).await)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct A2aListQuery {
    context_id: Option<String>,
    status: Option<String>,
    page_size: Option<usize>,
    page_token: Option<String>,
    status_timestamp_after: Option<String>,
}

/// `GET /a2a/<org>/tasks`: the organization's tasks, newest status first,
/// a page at a time. The organization is the path's, which the caller must
/// hold: no parameter widens it.
async fn a2a_list_tasks(
    State(s): AppState,
    Path(org): Path<String>,
    Query(query): Query<A2aListQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(refused) = a2a_version(&headers) {
        return *refused;
    }
    if let Err(denied) = a2a_caller(&s, &headers, &org, auth::ORGANIZATION_READ, "ListTasks").await
    {
        return *denied;
    }
    let page_size = query.page_size.unwrap_or(a2a::PAGE_SIZE);
    if !(1..=a2a::MAX_PAGE_SIZE).contains(&page_size) {
        return a2a_failure(a2a::Failure::invalid(format!(
            "pageSize is 1 to {}",
            a2a::MAX_PAGE_SIZE
        )));
    }
    if let Some(state) = &query.status
        && !matches!(
            state.as_str(),
            a2a::SUBMITTED
                | a2a::WORKING
                | a2a::COMPLETED
                | a2a::FAILED
                | a2a::CANCELED
                | a2a::REJECTED
        )
    {
        return a2a_failure(a2a::Failure::invalid(format!(
            "status {state:?} is not a task state this agent reports"
        )));
    }
    let after = match query.status_timestamp_after.as_deref() {
        None | Some("") => None,
        Some(text) => match chrono::DateTime::parse_from_rfc3339(text) {
            Ok(t) => Some(t.with_timezone(&Utc)),
            Err(_) => {
                return a2a_failure(a2a::Failure::invalid(
                    "statusTimestampAfter is an ISO 8601 time",
                ));
            }
        },
    };
    let cursor = match query.page_token.as_deref() {
        None | Some("") => None,
        Some(token) => match a2a::parse_page_token(token) {
            Some(cursor) => Some(cursor),
            None => {
                return a2a_failure(a2a::Failure::invalid(
                    "pageToken is not one this agent gave",
                ));
            }
        },
    };
    let all = match s
        .a2a_tasks
        .list(&org, query.context_id.as_deref(), s.runs.as_ref())
        .await
    {
        Ok(all) => all,
        Err(e) => {
            eprintln!("agentux-command: a2a list {org}: {e}");
            return a2a_failure(a2a::Failure::of(503, "UNAVAILABLE", "tasks unavailable"));
        }
    };
    let mut matching = Vec::new();
    for (mut record, run) in all {
        let task = a2a_project(&s, &mut record, &run).await;
        if query
            .status
            .as_ref()
            .is_some_and(|st| task["status"]["state"] != *st)
            || after.is_some_and(|t| run.updated_at < t)
        {
            continue;
        }
        matching.push((run.updated_at, record.task_id.clone(), task));
    }
    let total = matching.len();
    let rest: Vec<_> = matching
        .into_iter()
        .filter(|(at, id, _)| {
            cursor.as_ref().is_none_or(|(micros, last)| {
                (at.timestamp_micros(), id.as_str()) < (*micros, last.as_str())
            })
        })
        .collect();
    let next = if rest.len() > page_size {
        let (at, id, _) = &rest[page_size - 1];
        a2a::page_token(*at, id)
    } else {
        String::new()
    };
    let tasks: Vec<Value> = rest
        .into_iter()
        .take(page_size)
        .map(|(_, _, t)| t)
        .collect();
    a2a_reply(
        StatusCode::OK,
        json!({"tasks": tasks, "nextPageToken": next, "pageSize": page_size, "totalSize": total}),
    )
}

#[cfg(test)]
mod enroll_rate_limit_tests {
    use super::*;

    #[test]
    fn enforces_per_ip_global_window_and_bounded_map() {
        let limiter = EnrollRateLimiter::new(2, 3);
        let t0 = std::time::Instant::now();
        assert!(limiter.allow("10.0.0.1", t0));
        assert!(limiter.allow("10.0.0.1", t0));
        assert!(!limiter.allow("10.0.0.1", t0));

        // Another IP still allowed until global cap (3) hits.
        assert!(limiter.allow("10.0.0.2", t0));
        assert!(!limiter.allow("10.0.0.3", t0));

        // After the 60s window expires, requests are accepted again.
        let t1 = t0 + ENROLL_WINDOW + std::time::Duration::from_secs(1);
        assert!(limiter.allow("10.0.0.1", t1));

        // Map stays bounded under unique IP flood.
        let flood = EnrollRateLimiter::new(100, ENROLL_MAX_TRACKED_IPS + 50);
        for i in 0..(ENROLL_MAX_TRACKED_IPS + 20) {
            assert!(flood.allow(&format!("192.0.2.{i}"), t0));
        }
        let state = flood.state.lock().unwrap();
        assert!(state.by_ip.len() <= ENROLL_MAX_TRACKED_IPS);
    }
}
