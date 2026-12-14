//! The command connections AgentUX nodes keep open to Command (AUXP over
//! WebSocket, opened by the node), and sending them commands.
//!
//! A node connects to /v1/protocol/connect. Command writes JSON-RPC requests
//! to it; the node answers each with a response carrying the same id (the
//! commandId). Anything else the node writes (events, heartbeats) goes to
//! the message callback, as if it had been POSTed.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use axum::extract::ws::{CloseFrame, Message, WebSocket, close_code};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::sync::{mpsc, oneshot};

/// A node's answer to one command.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Response {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
    /// The exact bytes of `result` as the node sent them, for answers whose
    /// encoding is part of the contract (`node.snapshot` pages).
    #[serde(skip)]
    pub raw_result: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    /// The node's `error.data` (a refused `catalog.apply`'s code).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SendError {
    /// The node has no command connection open.
    NotConnected,
    NoCommandId,
    /// The node went away before answering.
    Disconnected,
    /// The command can not be signed (agentux-protocol ADR 0022): an
    /// integer beyond what JCS keeps exact, or no timestamp.
    Unsigned(String),
    /// A signed command's commandId was first sent longer ago than
    /// [`RESEND_WINDOW`]: it is not sent again.
    ResendWindowClosed,
}

/// How long Command resends one commandId to a node that signs
/// (agentux-protocol ADR 0022). Nodes keep their record of a commandId
/// this long after its last `expiresAt`.
pub const RESEND_WINDOW: std::time::Duration = std::time::Duration::from_secs(24 * 3600);

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SendError::NotConnected => "the node is not connected",
            SendError::NoCommandId => "a command needs a commandId",
            SendError::Disconnected => "the node disconnected before answering",
            SendError::Unsigned(why) => return write!(f, "the command can not be signed: {why}"),
            SendError::ResendWindowClosed => {
                "the commandId was first sent more than 24 hours ago; use a new one"
            }
        })
    }
}

impl std::error::Error for SendError {}

enum Outgoing {
    Text(String),
    Close(&'static str),
}

struct Conn {
    id: u64,
    out: mpsc::UnboundedSender<Outgoing>,
    waiting: Mutex<HashMap<String, oneshot::Sender<Response>>>,
}

#[derive(Default)]
struct State {
    conns: HashMap<String, Arc<Conn>>,
    /// Answers by node and commandId: a command sent again gets the first
    /// answer without reaching the node twice.
    answers: HashMap<String, HashMap<String, Response>>,
    /// When each signed commandId was first sent, by node.
    first_sent: HashMap<String, HashMap<String, std::time::Instant>>,
}

/// The set of connected nodes.
#[derive(Default)]
pub struct Hub {
    state: Mutex<State>,
    next: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// `params` signed now: `occurredAt` is now, `expiresAt` the longest the
/// protocol allows after it.
fn sign(
    signing: &crate::keys::Signing,
    method: &str,
    mut params: Map<String, Value>,
) -> Result<Map<String, Value>, String> {
    let now = jiff::Timestamp::from_second(jiff::Timestamp::now().as_second())
        .map_err(|e| e.to_string())?;
    let expires_at = now
        .checked_add(auxp::signature::MAX_VALIDITY)
        .map_err(|e| e.to_string())?;
    params.remove("signature");
    params.remove("expiresAt");
    params.insert("occurredAt".into(), Value::String(now.to_string()));
    let mut message = json!({"method": method, "params": params});
    auxp::signature::sign_command(&mut message, signing.signer(), expires_at)?;
    match message["params"].take() {
        Value::Object(params) => Ok(params),
        _ => Err("params must be an object".into()),
    }
}

impl Hub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a node has a command connection.
    pub fn connected(&self, node_id: &str) -> bool {
        lock(&self.state).conns.contains_key(node_id)
    }

    /// Serves a node's connection until it closes. A node connecting again
    /// replaces its previous connection. `on_message` gets every message
    /// that is not an answer to a command.
    pub async fn serve(&self, ws: WebSocket, node_id: &str, on_message: impl Fn(&str, &[u8])) {
        self.serve_async(ws, node_id, move |node, raw| {
            on_message(&node, &raw);
            Box::pin(async {})
        })
        .await;
    }

    /// Async counterpart for message handlers that validate or persist node
    /// events before the connection reads its next frame.
    pub async fn serve_async<F>(&self, ws: WebSocket, node_id: &str, on_message: F)
    where
        F: Fn(String, Vec<u8>) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
    {
        self.serve_async_with(ws, node_id, on_message, || {}).await;
    }

    /// Async message handler with a hook that runs after the authenticated
    /// connection is registered and before its reader begins.
    pub async fn serve_async_with<F, C>(
        &self,
        ws: WebSocket,
        node_id: &str,
        on_message: F,
        on_connected: C,
    ) where
        F: Fn(String, Vec<u8>) -> Pin<Box<dyn Future<Output = ()> + Send + 'static>>,
        C: FnOnce(),
    {
        let (mut sink, mut stream) = ws.split();
        let (out, mut outgoing) = mpsc::unbounded_channel::<Outgoing>();
        let conn = Arc::new(Conn {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            out,
            waiting: Mutex::default(),
        });
        if let Some(previous) = lock(&self.state)
            .conns
            .insert(node_id.to_string(), conn.clone())
        {
            let _ = previous
                .out
                .send(Outgoing::Close("replaced by a new connection"));
        }
        let writer = tokio::spawn(async move {
            while let Some(message) = outgoing.recv().await {
                let frame = match message {
                    Outgoing::Text(text) => Message::Text(text.into()),
                    Outgoing::Close(reason) => {
                        let _ = sink
                            .send(Message::Close(Some(CloseFrame {
                                code: close_code::POLICY,
                                reason: reason.into(),
                            })))
                            .await;
                        return;
                    }
                };
                if sink.send(frame).await.is_err() {
                    return;
                }
            }
        });

        on_connected();
        let mut writer = writer;
        loop {
            let message = tokio::select! {
                message = stream.next() => message,
                // The writer ends when the connection was replaced or revoked.
                _ = &mut writer => None,
            };
            let data = match message {
                Some(Ok(Message::Text(text))) => text.as_bytes().to_vec(),
                Some(Ok(Message::Binary(bytes))) => bytes.to_vec(),
                Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                Some(Ok(_)) => continue,
            };
            let Ok(envelope) = serde_json::from_slice::<Value>(&data) else {
                continue;
            };
            let method = envelope.get("method").and_then(Value::as_str).unwrap_or("");
            if method.is_empty()
                && let Some(id) = envelope.get("id")
            {
                let Some(id) = id.as_str() else { continue };
                #[derive(Deserialize)]
                struct RawResult<'a> {
                    #[serde(borrow, default)]
                    result: Option<&'a serde_json::value::RawValue>,
                }
                let answer = Response {
                    result: envelope.get("result").cloned(),
                    error: envelope
                        .get("error")
                        .and_then(|e| serde_json::from_value(e.clone()).ok()),
                    raw_result: serde_json::from_slice::<RawResult>(&data)
                        .ok()
                        .and_then(|raw| raw.result)
                        .map(|raw| raw.get().to_string()),
                };
                if let Some(waiter) = lock(&conn.waiting).remove(id) {
                    let _ = waiter.send(answer);
                }
                continue;
            }
            on_message(node_id.to_string(), data).await;
        }

        {
            let mut state = lock(&self.state);
            if state.conns.get(node_id).is_some_and(|c| c.id == conn.id) {
                state.conns.remove(node_id);
            }
        }
        // Dropping the waiters tells each Send the node went away.
        lock(&conn.waiting).clear();
        writer.abort();
    }

    /// Closes a node's command connection (a revoked node).
    pub fn disconnect(&self, node_id: &str) {
        if let Some(conn) = lock(&self.state).conns.get(node_id) {
            let _ = conn.out.send(Outgoing::Close("revoked"));
        }
    }

    /// Writes a command to a node and waits for its answer. `params` must
    /// carry the commandId, which is also the request id. Callers bound the
    /// wait with a timeout.
    pub async fn send(
        &self,
        node_id: &str,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<Response, SendError> {
        self.send_with(node_id, method, params, true, None).await
    }

    /// Like [`Self::send`], for answers too large or too transient to keep
    /// (artifact chunks): nothing is remembered, so a resend of the same
    /// commandId asks the node again.
    pub async fn send_uncached(
        &self,
        node_id: &str,
        method: &str,
        params: Map<String, Value>,
    ) -> Result<Response, SendError> {
        self.send_with(node_id, method, params, false, None).await
    }

    /// [`Self::send`] or, with `remember` false, [`Self::send_uncached`].
    /// With `signing`, for a node that negotiated `command.signatures.v1`,
    /// every transmission is signed again with a fresh `occurredAt` and
    /// `expiresAt`, and a commandId is not sent again after
    /// [`RESEND_WINDOW`].
    pub async fn send_with(
        &self,
        node_id: &str,
        method: &str,
        mut params: Map<String, Value>,
        remember: bool,
        signing: Option<&crate::keys::Signing>,
    ) -> Result<Response, SendError> {
        let command_id = params
            .get("commandId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or(SendError::NoCommandId)?
            .to_string();
        let conn = {
            let mut state = lock(&self.state);
            if remember
                && let Some(answer) = state.answers.get(node_id).and_then(|a| a.get(&command_id))
            {
                return Ok(answer.clone());
            }
            let conn = state
                .conns
                .get(node_id)
                .cloned()
                .ok_or(SendError::NotConnected)?;
            if signing.is_some() {
                let now = std::time::Instant::now();
                let sent = state.first_sent.entry(node_id.to_string()).or_default();
                if sent.len() > 10_000 {
                    sent.retain(|_, at| now.duration_since(*at) < RESEND_WINDOW);
                }
                let first = *sent.entry(command_id.clone()).or_insert(now);
                if now.duration_since(first) >= RESEND_WINDOW {
                    return Err(SendError::ResendWindowClosed);
                }
            }
            conn
        };
        if let Some(signing) = signing {
            params = sign(signing, method, params).map_err(SendError::Unsigned)?;
        }

        let (tx, rx) = oneshot::channel();
        lock(&conn.waiting).insert(command_id.clone(), tx);
        let request =
            json!({"jsonrpc": "2.0", "id": command_id, "method": method, "params": params});
        if conn.out.send(Outgoing::Text(request.to_string())).is_err() {
            lock(&conn.waiting).remove(&command_id);
            return Err(SendError::Disconnected);
        }
        // Whatever ends the wait (an answer, a timeout dropping this future),
        // the waiter goes.
        struct Forget<'a>(&'a Conn, &'a str);
        impl Drop for Forget<'_> {
            fn drop(&mut self) {
                lock(&self.0.waiting).remove(self.1);
            }
        }
        let _forget = Forget(&conn, &command_id);
        let answer = rx.await.map_err(|_| SendError::Disconnected)?;
        if !remember {
            return Ok(answer);
        }

        let mut state = lock(&self.state);
        let answers = state.answers.entry(node_id.to_string()).or_default();
        if answers.len() > 10_000 {
            answers.clear();
        }
        answers.insert(command_id.clone(), answer.clone());
        Ok(answer)
    }
}
