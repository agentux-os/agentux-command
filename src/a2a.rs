//! A2A at Command's edge, inbound (agentux ADR 0025, command#71): external
//! agents submit, read, list and cancel tasks over A2A 1.0's HTTP+JSON
//! binding, and each admitted task is one mission run.
//!
//! What this module holds: the organization's A2A skills from its published
//! definition, the A2A objects Command answers with, the mapping from a run
//! to a task state, request validation, the binding's error shape, and the
//! task records that correlate a task with its run. The routes live in
//! [`server`](crate::server).
//!
//! - **Skills:** a definition's `a2a.skills` names which missions external
//!   agents may start and the repository each one works in. Nothing else is
//!   reachable: no node, step, tool or policy can be chosen over A2A.
//! - **Tasks:** a task's id and context are its own, never a run id. Its
//!   state is projected from the run; once terminal it is latched, so an
//!   operator resuming a failed run later does not reopen it.

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;

use crate::missions::{self, Run};

/// The protocol version this adapter speaks (`A2A-Version`).
pub const VERSION: &str = "1.0";
/// The media type of every request and answer.
pub const MEDIA_TYPE: &str = "application/a2a+json";
/// Largest request body taken.
pub const MAX_BODY: usize = 64 * 1024;
/// Largest prompt a message may carry, all its text parts together.
pub const MAX_PROMPT: usize = 32 * 1024;
/// Default and largest `pageSize` of `ListTasks`.
pub const PAGE_SIZE: usize = 50;
pub const MAX_PAGE_SIZE: usize = 100;
/// Tasks of an organization `ListTasks` looks at, newest first.
pub const LIST_SCAN: i64 = 10_000;

/// How the adapter is run: off unless an operator turns it on.
#[derive(Debug, Clone)]
pub struct Config {
    /// Tasks a principal may have unfinished in an organization at once.
    pub max_active_per_principal: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_active_per_principal: 10,
        }
    }
}

/// A mission an organization lets external agents start.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Skill {
    pub id: String,
    pub name: String,
    pub description: String,
    pub mission_id: String,
    pub repository: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub examples: Vec<String>,
}

/// The skills in a definition document (`a2a.skills`); none if the section
/// is absent or does not parse.
pub fn skills(document: &Value) -> Vec<Skill> {
    serde_json::from_value(document["a2a"]["skills"].clone()).unwrap_or_default()
}

/// What is wrong with a definition's `a2a` section, as draft problems.
pub fn problems(document: &Value) -> Vec<String> {
    let Some(section) = document.get("a2a") else {
        return Vec::new();
    };
    let list = match section.get("skills") {
        // Peers alone are checked by crate::delegation.
        None => return Vec::new(),
        Some(Value::Array(list)) => list,
        Some(_) => return vec!["a2a.skills must be a list".into()],
    };
    let missions: HashSet<&str> = document["missions"]
        .as_array()
        .map(|ms| ms.iter().filter_map(|m| m["id"].as_str()).collect())
        .unwrap_or_default();
    let flows: HashSet<&str> = document["workflows"]
        .as_array()
        .map(|ws| ws.iter().filter_map(|w| w["mission_id"].as_str()).collect())
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (i, raw) in list.iter().enumerate() {
        let Ok(skill) = serde_json::from_value::<Skill>(raw.clone()) else {
            out.push(format!(
                "a2a.skills[{i}] needs id, name, description, mission_id and repository"
            ));
            continue;
        };
        let at = format!("a2a.skills[{i}] ({})", skill.id);
        if skill.id.is_empty()
            || skill.id.len() > 64
            || !skill
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            out.push(format!(
                "{at}: id must be 1-64 letters, digits, '-', '_' or '.'"
            ));
        }
        if !seen.insert(skill.id.clone()) {
            out.push(format!("{at}: id is used twice"));
        }
        if skill.name.trim().is_empty() || skill.description.trim().is_empty() {
            out.push(format!("{at}: name and description are required"));
        }
        if skill.repository.trim().is_empty() {
            out.push(format!("{at}: repository is required"));
        }
        if !missions.contains(skill.mission_id.as_str()) {
            out.push(format!(
                "{at}: mission {:?} does not exist",
                skill.mission_id
            ));
        } else if !flows.contains(skill.mission_id.as_str()) {
            out.push(format!(
                "{at}: mission {:?} has no workflow",
                skill.mission_id
            ));
        }
    }
    out
}

/// One A2A task and the run it is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskRecord {
    pub organization_id: String,
    pub task_id: String,
    pub context_id: String,
    pub run_id: String,
    /// Who submitted it (the authenticated subject).
    pub principal: String,
    pub skill_id: String,
    /// The submitting message's `messageId`: a resend of it is this task.
    pub message_id: String,
    /// A terminal state once one was reported; it never changes after.
    pub terminal_state: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

pub const SUBMITTED: &str = "TASK_STATE_SUBMITTED";
pub const WORKING: &str = "TASK_STATE_WORKING";
pub const COMPLETED: &str = "TASK_STATE_COMPLETED";
pub const FAILED: &str = "TASK_STATE_FAILED";
pub const CANCELED: &str = "TASK_STATE_CANCELED";
pub const REJECTED: &str = "TASK_STATE_REJECTED";

pub fn terminal(state: &str) -> bool {
    matches!(state, COMPLETED | FAILED | CANCELED | REJECTED)
}

/// The task state of `run` (ADR 0025): queued, held at a node or waiting
/// for an approval is submitted; an agent step running on a node is
/// working; a refusal after admission is rejected.
pub fn state_of(run: &Run) -> &'static str {
    let step = run.steps.get(&run.step);
    match run.status.as_str() {
        missions::COMPLETED => COMPLETED,
        missions::CANCELLED => CANCELED,
        missions::FAILED if step.is_some_and(|s| s.status == "rejected") => REJECTED,
        missions::FAILED => FAILED,
        missions::RUNNING if step.is_some_and(|s| s.kind == "agent" && s.status == "waiting") => {
            WORKING
        }
        _ => SUBMITTED,
    }
}

/// The state a task reports: its latched terminal state, or its run's.
pub fn current_state(record: &TaskRecord, run: &Run) -> String {
    record
        .terminal_state
        .clone()
        .unwrap_or_else(|| state_of(run).to_string())
}

fn timestamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The A2A Task for `record`, whose run is `run`.
pub fn task_json(record: &TaskRecord, run: &Run) -> Value {
    let state = current_state(record, run);
    let mut status = json!({"state": state, "timestamp": timestamp(run.updated_at)});
    // A short, safe word on how it ended: never the run's own error text,
    // which may name nodes or paths.
    let note = match state.as_str() {
        FAILED => Some("The mission did not succeed."),
        REJECTED => Some("The mission was refused after it was admitted."),
        CANCELED => Some("The mission was cancelled."),
        _ => None,
    };
    if let Some(text) = note {
        status["message"] = json!({
            "messageId": format!("{}-status", record.task_id),
            "contextId": record.context_id,
            "taskId": record.task_id,
            "role": "ROLE_AGENT",
            "parts": [{"text": text, "mediaType": "text/plain"}],
        });
    }
    json!({
        "id": record.task_id,
        "contextId": record.context_id,
        "status": status,
        "metadata": {"skillId": record.skill_id},
    })
}

/// What an admitted message asks for.
#[derive(Debug, Clone, PartialEq)]
pub struct Submission {
    pub message_id: String,
    pub context_id: Option<String>,
    pub skill_id: Option<String>,
    pub prompt: String,
}

/// Why a request is refused, as the binding reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct Failure {
    pub http: u16,
    pub status: &'static str,
    /// The A2A error's reason (`TASK_NOT_FOUND`, ...), or none for a plain
    /// validation or access error.
    pub reason: Option<&'static str>,
    pub message: String,
}

impl Failure {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self {
            http: 400,
            status: "INVALID_ARGUMENT",
            reason: None,
            message: message.into(),
        }
    }
    pub fn a2a(reason: &'static str, message: impl Into<String>) -> Self {
        let (http, status) = match reason {
            "TASK_NOT_FOUND" => (404, "NOT_FOUND"),
            "CONTENT_TYPE_NOT_SUPPORTED" => (400, "INVALID_ARGUMENT"),
            _ => (400, "FAILED_PRECONDITION"),
        };
        Self {
            http,
            status,
            reason: Some(reason),
            message: message.into(),
        }
    }
    pub fn of(http: u16, status: &'static str, message: impl Into<String>) -> Self {
        Self {
            http,
            status,
            reason: None,
            message: message.into(),
        }
    }

    /// The binding's error body (A2A 1.0 section 11.6).
    pub fn body(&self) -> Value {
        let mut details = Vec::new();
        if let Some(reason) = self.reason {
            details.push(json!({
                "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                "reason": reason,
                "domain": "a2a-protocol.org",
            }));
        }
        json!({"error": {
            "code": self.http,
            "status": self.status,
            "message": self.message,
            "details": details,
        }})
    }
}

/// Checks a request's `A2A-Version`: only 1.0 is spoken, and a missing one
/// means 0.3 (section 3.6.2).
pub fn check_version(header: Option<&str>) -> Result<(), Failure> {
    match header.map(str::trim) {
        Some(VERSION) => Ok(()),
        other => Err(Failure::a2a(
            "VERSION_NOT_SUPPORTED",
            format!(
                "A2A-Version {} is not supported; this agent speaks {VERSION}",
                other.filter(|v| !v.is_empty()).unwrap_or("0.3 (none sent)")
            ),
        )),
    }
}

/// Reads a `SendMessage` request: one user message of text parts, no
/// continuation of an existing task.
pub fn submission(body: &Value) -> Result<Submission, Failure> {
    let message = body
        .get("message")
        .filter(|m| m.is_object())
        .ok_or_else(|| Failure::invalid("message is required"))?;
    let message_id = message["messageId"].as_str().unwrap_or_default().trim();
    if message_id.is_empty() || message_id.len() > 200 {
        return Err(Failure::invalid(
            "message.messageId is required (at most 200 characters)",
        ));
    }
    if message["role"] != "ROLE_USER" {
        return Err(Failure::invalid("message.role must be ROLE_USER"));
    }
    if message.get("taskId").is_some_and(|t| !t.is_null()) {
        return Err(Failure::a2a(
            "UNSUPPORTED_OPERATION",
            "continuing a task is not supported: send a new message without taskId",
        ));
    }
    if body["configuration"]
        .get("taskPushNotificationConfig")
        .is_some_and(|c| !c.is_null())
    {
        return Err(Failure::a2a(
            "PUSH_NOTIFICATION_NOT_SUPPORTED",
            "push notifications are not supported",
        ));
    }
    if let Some(modes) = body["configuration"]["acceptedOutputModes"].as_array()
        && !modes.is_empty()
        && !modes.iter().any(|m| m == "text/plain")
    {
        return Err(Failure::a2a(
            "CONTENT_TYPE_NOT_SUPPORTED",
            "this agent answers in text/plain only",
        ));
    }
    let parts = message["parts"]
        .as_array()
        .filter(|p| !p.is_empty())
        .ok_or_else(|| Failure::invalid("message.parts must list at least one part"))?;
    let mut texts = Vec::new();
    for part in parts {
        let Some(text) = part["text"].as_str() else {
            return Err(Failure::a2a(
                "CONTENT_TYPE_NOT_SUPPORTED",
                "only text parts are accepted",
            ));
        };
        if part["mediaType"]
            .as_str()
            .is_some_and(|m| m != "text/plain")
        {
            return Err(Failure::a2a(
                "CONTENT_TYPE_NOT_SUPPORTED",
                "only text/plain parts are accepted",
            ));
        }
        texts.push(text);
    }
    let prompt = texts.join("\n\n").trim().to_string();
    if prompt.is_empty() {
        return Err(Failure::invalid("the message has no text"));
    }
    if prompt.len() > MAX_PROMPT {
        return Err(Failure::invalid(format!(
            "the message's text is over {MAX_PROMPT} bytes"
        )));
    }
    let context_id = message["contextId"]
        .as_str()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(str::to_string);
    if context_id.as_ref().is_some_and(|c| c.len() > 200) {
        return Err(Failure::invalid("message.contextId is too long"));
    }
    let skill_id = message["metadata"]["skillId"]
        .as_str()
        .or_else(|| body["metadata"]["skillId"].as_str())
        .map(str::to_string);
    Ok(Submission {
        message_id: message_id.to_string(),
        context_id,
        skill_id,
        prompt,
    })
}

/// The skill a submission names, or the only one there is.
pub fn choose<'a>(skills: &'a [Skill], wanted: Option<&str>) -> Result<&'a Skill, Failure> {
    match wanted {
        Some(id) => skills
            .iter()
            .find(|s| s.id == id)
            .ok_or_else(|| Failure::invalid(format!("this agent has no skill {id:?}"))),
        None if skills.len() == 1 => Ok(&skills[0]),
        None => Err(Failure::invalid(
            "this agent has several skills: name one in message.metadata.skillId",
        )),
    }
}

/// The run id a submission gets: the same for a resend of the same message
/// by the same principal, so a retry after a crash finds its run.
pub fn run_id(org: &str, principal: &str, message_id: &str) -> String {
    let digest = Sha256::digest(format!("{org}\n{principal}\n{message_id}"));
    format!("run-a2a-{}", &hex::encode(digest)[..20])
}

/// A `ListTasks` page cursor: the status timestamp and task id of the last
/// task of the previous page.
pub fn page_token(at: DateTime<Utc>, task_id: &str) -> String {
    hex::encode(format!("{}|{task_id}", at.timestamp_micros()))
}

pub fn parse_page_token(token: &str) -> Option<(i64, String)> {
    let text = String::from_utf8(hex::decode(token).ok()?).ok()?;
    let (micros, id) = text.split_once('|')?;
    Some((micros.parse().ok()?, id.to_string()))
}

/// The Agent Card for an organization's skills, served at `url`.
pub fn agent_card(organization_name: &str, url: &str, skills: &[Skill]) -> Value {
    json!({
        "name": format!("{organization_name} on AgentUX Command"),
        "description": format!("Starts {organization_name}'s published missions as tasks. Each task is a mission run under the organization's policies and approvals."),
        "version": env!("CARGO_PKG_VERSION"),
        "supportedInterfaces": [{"url": url, "protocolBinding": "HTTP+JSON", "protocolVersion": VERSION}],
        "capabilities": {"streaming": false, "pushNotifications": false, "extendedAgentCard": false},
        "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer", "description": "An AgentUX Command service token of the organization"}}},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": skills.iter().map(|s| json!({
            "id": s.id,
            "name": s.name,
            "description": s.description,
            "tags": s.tags,
            "examples": s.examples,
            "inputModes": ["text/plain"],
            "outputModes": ["text/plain"],
        })).collect::<Vec<_>>(),
    })
}

pub type StoreResult<T> = std::result::Result<T, String>;

/// Where task records are kept.
#[async_trait]
pub trait Store: Send + Sync {
    /// Keeps `record`, unless its principal already sent its message: then
    /// the task kept for it.
    async fn insert(&self, record: TaskRecord) -> StoreResult<TaskRecord>;
    async fn get(&self, org: &str, task_id: &str) -> StoreResult<Option<TaskRecord>>;
    async fn by_message(
        &self,
        org: &str,
        principal: &str,
        message_id: &str,
    ) -> StoreResult<Option<TaskRecord>>;
    /// Latches a task's terminal state; the first one stays.
    async fn latch(
        &self,
        org: &str,
        task_id: &str,
        state: &str,
        at: DateTime<Utc>,
    ) -> StoreResult<()>;
    /// The principal's tasks without a terminal state yet, with their runs.
    async fn open(
        &self,
        org: &str,
        principal: &str,
        runs: &dyn missions::Store,
    ) -> StoreResult<Vec<(TaskRecord, Run)>>;
    /// The organization's tasks (in `context_id` if given) with their runs,
    /// by run update time and then task id, newest first; at most
    /// [`LIST_SCAN`].
    async fn list(
        &self,
        org: &str,
        context_id: Option<&str>,
        runs: &dyn missions::Store,
    ) -> StoreResult<Vec<(TaskRecord, Run)>>;
}

/// Task records in memory: the demo server and tests.
#[derive(Default)]
pub struct Memory {
    tasks: Mutex<BTreeMap<(String, String), TaskRecord>>,
}

impl Memory {
    fn all(&self, org: &str) -> Vec<TaskRecord> {
        let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        tasks
            .values()
            .filter(|t| t.organization_id == org)
            .cloned()
            .collect()
    }
}

async fn with_runs(
    records: Vec<TaskRecord>,
    runs: &dyn missions::Store,
) -> StoreResult<Vec<(TaskRecord, Run)>> {
    let mut out = Vec::new();
    for record in records {
        match runs.get(&record.organization_id, &record.run_id).await {
            Ok(run) => out.push((record, run)),
            Err(missions::Error::NotFound) => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(out)
}

fn newest_first(list: &mut [(TaskRecord, Run)]) {
    list.sort_by(|a, b| {
        b.1.updated_at
            .cmp(&a.1.updated_at)
            .then_with(|| b.0.task_id.cmp(&a.0.task_id))
    });
}

#[async_trait]
impl Store for Memory {
    async fn insert(&self, record: TaskRecord) -> StoreResult<TaskRecord> {
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(found) = tasks.values().find(|t| {
            t.organization_id == record.organization_id
                && t.principal == record.principal
                && t.message_id == record.message_id
        }) {
            return Ok(found.clone());
        }
        tasks.insert(
            (record.organization_id.clone(), record.task_id.clone()),
            record.clone(),
        );
        Ok(record)
    }

    async fn get(&self, org: &str, task_id: &str) -> StoreResult<Option<TaskRecord>> {
        let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        Ok(tasks.get(&(org.to_string(), task_id.to_string())).cloned())
    }

    async fn by_message(
        &self,
        org: &str,
        principal: &str,
        message_id: &str,
    ) -> StoreResult<Option<TaskRecord>> {
        Ok(self
            .all(org)
            .into_iter()
            .find(|t| t.principal == principal && t.message_id == message_id))
    }

    async fn latch(
        &self,
        org: &str,
        task_id: &str,
        state: &str,
        at: DateTime<Utc>,
    ) -> StoreResult<()> {
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(task) = tasks.get_mut(&(org.to_string(), task_id.to_string()))
            && task.terminal_state.is_none()
        {
            task.terminal_state = Some(state.to_string());
            task.updated_at = at;
        }
        Ok(())
    }

    async fn open(
        &self,
        org: &str,
        principal: &str,
        runs: &dyn missions::Store,
    ) -> StoreResult<Vec<(TaskRecord, Run)>> {
        let records = self
            .all(org)
            .into_iter()
            .filter(|t| t.principal == principal && t.terminal_state.is_none())
            .collect();
        with_runs(records, runs).await
    }

    async fn list(
        &self,
        org: &str,
        context_id: Option<&str>,
        runs: &dyn missions::Store,
    ) -> StoreResult<Vec<(TaskRecord, Run)>> {
        let records = self
            .all(org)
            .into_iter()
            .filter(|t| context_id.is_none_or(|c| t.context_id == c))
            .collect();
        let mut list = with_runs(records, runs).await?;
        newest_first(&mut list);
        list.truncate(LIST_SCAN as usize);
        Ok(list)
    }
}

/// Task records in PostgreSQL (migration 020), read with their runs.
pub struct Postgres {
    pool: deadpool_postgres::Pool,
}

impl Postgres {
    pub fn new(pool: deadpool_postgres::Pool) -> Self {
        Self { pool }
    }
}

const COLUMNS: &str = "t.organization_id, t.task_id, t.context_id, t.run_id, t.principal, t.skill_id, t.message_id, t.terminal_state, t.created_at, t.updated_at";

fn row_record(row: &tokio_postgres::Row) -> TaskRecord {
    TaskRecord {
        organization_id: row.get(0),
        task_id: row.get(1),
        context_id: row.get(2),
        run_id: row.get(3),
        principal: row.get(4),
        skill_id: row.get(5),
        message_id: row.get(6),
        terminal_state: row.get(7),
        created_at: row.get(8),
        updated_at: row.get(9),
    }
}

fn row_pair(row: &tokio_postgres::Row) -> StoreResult<(TaskRecord, Run)> {
    let doc: Value = row.get(10);
    let run: Run = serde_json::from_value(doc).map_err(|e| e.to_string())?;
    Ok((row_record(row), run))
}

fn storage(e: impl std::fmt::Display) -> String {
    format!("a2a task storage: {e}")
}

#[async_trait]
impl Store for Postgres {
    async fn insert(&self, record: TaskRecord) -> StoreResult<TaskRecord> {
        let client = self.pool.get().await.map_err(storage)?;
        client
            .execute(
                "INSERT INTO a2a_tasks (organization_id, task_id, context_id, run_id, principal, skill_id, message_id, terminal_state, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, $8, $8)
                 ON CONFLICT (organization_id, principal, message_id) DO NOTHING",
                &[
                    &record.organization_id,
                    &record.task_id,
                    &record.context_id,
                    &record.run_id,
                    &record.principal,
                    &record.skill_id,
                    &record.message_id,
                    &record.created_at,
                ],
            )
            .await
            .map_err(storage)?;
        drop(client);
        self.by_message(
            &record.organization_id,
            &record.principal,
            &record.message_id,
        )
        .await?
        .ok_or_else(|| storage("the task was not kept"))
    }

    async fn get(&self, org: &str, task_id: &str) -> StoreResult<Option<TaskRecord>> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_opt(
                &format!("SELECT {COLUMNS} FROM a2a_tasks t WHERE t.organization_id = $1 AND t.task_id = $2"),
                &[&org, &task_id],
            )
            .await
            .map_err(storage)?;
        Ok(row.as_ref().map(row_record))
    }

    async fn by_message(
        &self,
        org: &str,
        principal: &str,
        message_id: &str,
    ) -> StoreResult<Option<TaskRecord>> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_opt(
                &format!("SELECT {COLUMNS} FROM a2a_tasks t WHERE t.organization_id = $1 AND t.principal = $2 AND t.message_id = $3"),
                &[&org, &principal, &message_id],
            )
            .await
            .map_err(storage)?;
        Ok(row.as_ref().map(row_record))
    }

    async fn latch(
        &self,
        org: &str,
        task_id: &str,
        state: &str,
        at: DateTime<Utc>,
    ) -> StoreResult<()> {
        let client = self.pool.get().await.map_err(storage)?;
        client
            .execute(
                "UPDATE a2a_tasks SET terminal_state = $3, updated_at = $4
                  WHERE organization_id = $1 AND task_id = $2 AND terminal_state IS NULL",
                &[&org, &task_id, &state, &at],
            )
            .await
            .map_err(storage)?;
        Ok(())
    }

    async fn open(
        &self,
        org: &str,
        principal: &str,
        _runs: &dyn missions::Store,
    ) -> StoreResult<Vec<(TaskRecord, Run)>> {
        let client = self.pool.get().await.map_err(storage)?;
        let rows = client
            .query(
                &format!(
                    "SELECT {COLUMNS}, r.doc FROM a2a_tasks t
                       JOIN mission_runs r ON r.run_id = t.run_id AND r.organization_id = t.organization_id
                      WHERE t.organization_id = $1 AND t.principal = $2 AND t.terminal_state IS NULL"
                ),
                &[&org, &principal],
            )
            .await
            .map_err(storage)?;
        rows.iter().map(row_pair).collect()
    }

    async fn list(
        &self,
        org: &str,
        context_id: Option<&str>,
        _runs: &dyn missions::Store,
    ) -> StoreResult<Vec<(TaskRecord, Run)>> {
        let client = self.pool.get().await.map_err(storage)?;
        let rows = client
            .query(
                &format!(
                    "SELECT {COLUMNS}, r.doc FROM a2a_tasks t
                       JOIN mission_runs r ON r.run_id = t.run_id AND r.organization_id = t.organization_id
                      WHERE t.organization_id = $1 AND ($2::text IS NULL OR t.context_id = $2)
                      ORDER BY (r.doc->>'updatedAt')::timestamptz DESC, t.task_id DESC
                      LIMIT {LIST_SCAN}"
                ),
                &[&org, &context_id],
            )
            .await
            .map_err(storage)?;
        rows.iter().map(row_pair).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::definitions::Actor;
    use crate::missions::{Input, Step};

    fn run(status: &str, step: Option<(&str, &str)>) -> Run {
        let mut steps = std::collections::BTreeMap::new();
        if let Some((kind, s)) = step {
            steps.insert(
                "s".to_string(),
                Step {
                    kind: kind.into(),
                    status: s.into(),
                    ..Step::default()
                },
            );
        }
        Run {
            run_id: "r".into(),
            organization_id: "acme".into(),
            definition_version: 1,
            mission_id: "m".into(),
            workflow_id: "w".into(),
            status: status.into(),
            step: "s".into(),
            input: Input::default(),
            schedule_id: None,
            scheduled_for: None,
            steps,
            error: "node-7 at /home/x failed".into(),
            waiting_reason: String::new(),
            waiting_requirements: None,
            run_at: None,
            created_by: Actor::of("x"),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            revision: 1,
        }
    }

    #[test]
    fn runs_map_to_task_states() {
        use missions::*;
        assert_eq!(
            state_of(&run(RUNNING, Some(("agent", "dispatching")))),
            SUBMITTED
        );
        assert_eq!(state_of(&run(RUNNING, Some(("agent", "held")))), SUBMITTED);
        assert_eq!(state_of(&run(RUNNING, Some(("agent", "waiting")))), WORKING);
        assert_eq!(
            state_of(&run(RUNNING, Some(("gate", "waiting")))),
            SUBMITTED,
            "an approval"
        );
        assert_eq!(state_of(&run(WAITING, None)), SUBMITTED, "no node yet");
        assert_eq!(state_of(&run(PAUSED, None)), SUBMITTED);
        assert_eq!(state_of(&run(missions::COMPLETED, None)), super::COMPLETED);
        assert_eq!(state_of(&run(CANCELLED, None)), CANCELED);
        assert_eq!(
            state_of(&run(missions::FAILED, Some(("agent", "failed")))),
            super::FAILED
        );
        assert_eq!(
            state_of(&run(missions::FAILED, Some(("gate", "rejected")))),
            REJECTED
        );
    }

    #[test]
    fn a_latched_state_stays_and_errors_stay_inside() {
        let mut record = TaskRecord {
            organization_id: "acme".into(),
            task_id: "t".into(),
            context_id: "c".into(),
            run_id: "r".into(),
            principal: "p".into(),
            skill_id: "s".into(),
            message_id: "m".into(),
            terminal_state: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let failed = run(missions::FAILED, Some(("agent", "failed")));
        let task = task_json(&record, &failed);
        assert_eq!(task["status"]["state"], super::FAILED);
        assert!(!task.to_string().contains("node-7"), "{task}");
        assert_eq!(task["status"]["message"]["role"], "ROLE_AGENT");
        record.terminal_state = Some(super::FAILED.into());
        let resumed = run(missions::RUNNING, Some(("agent", "waiting")));
        assert_eq!(
            task_json(&record, &resumed)["status"]["state"],
            super::FAILED
        );
        assert!(
            task_json(&record, &resumed)["status"]["timestamp"]
                .as_str()
                .unwrap()
                .ends_with('Z')
        );
    }

    #[test]
    fn messages_are_checked_before_admission() {
        let ok = json!({"message": {"messageId": "m1", "role": "ROLE_USER", "contextId": "ctx",
            "parts": [{"text": "Fix the login"}, {"text": "on staging", "mediaType": "text/plain"}],
            "metadata": {"skillId": "fix"}}});
        assert_eq!(
            submission(&ok).unwrap(),
            Submission {
                message_id: "m1".into(),
                context_id: Some("ctx".into()),
                skill_id: Some("fix".into()),
                prompt: "Fix the login\n\non staging".into()
            }
        );
        let refused = |body: Value| submission(&body).unwrap_err();
        assert_eq!(refused(json!({})).http, 400);
        assert_eq!(
            refused(json!({"message": {"messageId": "m", "role": "ROLE_AGENT", "parts": [{"text": "x"}]}})).message,
            "message.role must be ROLE_USER"
        );
        let cont = refused(
            json!({"message": {"messageId": "m", "role": "ROLE_USER", "taskId": "t", "parts": [{"text": "x"}]}}),
        );
        assert_eq!(cont.reason, Some("UNSUPPORTED_OPERATION"));
        let file = refused(
            json!({"message": {"messageId": "m", "role": "ROLE_USER", "parts": [{"url": "https://x/y"}]}}),
        );
        assert_eq!(file.reason, Some("CONTENT_TYPE_NOT_SUPPORTED"));
        let modes = refused(
            json!({"message": {"messageId": "m", "role": "ROLE_USER", "parts": [{"text": "x"}]},
            "configuration": {"acceptedOutputModes": ["image/png"]}}),
        );
        assert_eq!(modes.reason, Some("CONTENT_TYPE_NOT_SUPPORTED"));
        let push = refused(
            json!({"message": {"messageId": "m", "role": "ROLE_USER", "parts": [{"text": "x"}]},
            "configuration": {"taskPushNotificationConfig": {"url": "https://x"}}}),
        );
        assert_eq!(push.reason, Some("PUSH_NOTIFICATION_NOT_SUPPORTED"));
        let big = "x".repeat(MAX_PROMPT + 1);
        assert_eq!(
            refused(json!({"message": {"messageId": "m", "role": "ROLE_USER", "parts": [{"text": big}]}})).http,
            400
        );
        assert_eq!(check_version(Some("1.0")), Ok(()));
        assert_eq!(
            check_version(None).unwrap_err().reason,
            Some("VERSION_NOT_SUPPORTED")
        );
        assert_eq!(check_version(Some("0.3")).unwrap_err().http, 400);
        let body = Failure::a2a("TASK_NOT_FOUND", "no").body();
        assert_eq!(body["error"]["code"], 404);
        assert_eq!(body["error"]["details"][0]["reason"], "TASK_NOT_FOUND");
        assert_eq!(body["error"]["details"][0]["domain"], "a2a-protocol.org");
    }

    #[test]
    fn skills_come_from_the_definition_and_are_checked() {
        let doc = json!({
            "missions": [{"id": "fix"}, {"id": "loose"}],
            "workflows": [{"id": "w", "mission_id": "fix", "steps": []}],
            "a2a": {"skills": [
                {"id": "fix-bug", "name": "Fix a bug", "description": "d", "mission_id": "fix", "repository": "https://git/x"},
                {"id": "fix-bug", "name": "n", "description": "d", "mission_id": "loose", "repository": ""},
                {"id": "bad id", "name": "n", "description": "d", "mission_id": "nope", "repository": "r"},
                {"id": "x"}
            ]}
        });
        let found = problems(&doc);
        assert!(
            found.iter().any(|p| p.contains("id is used twice")),
            "{found:?}"
        );
        assert!(found.iter().any(|p| p.contains("repository is required")));
        assert!(
            found
                .iter()
                .any(|p| p.contains("\"loose\" has no workflow"))
        );
        assert!(found.iter().any(|p| p.contains("\"nope\" does not exist")));
        assert!(found.iter().any(|p| p.contains("id must be")));
        assert!(found.iter().any(|p| p.contains("a2a.skills[3] needs")));
        assert!(
            problems(&json!({"missions": []})).is_empty(),
            "no section, no problem"
        );
        let ok = json!({"missions": [{"id": "fix"}], "workflows": [{"mission_id": "fix"}],
            "a2a": {"skills": [{"id": "fix-bug", "name": "Fix", "description": "d", "mission_id": "fix", "repository": "r"}]}});
        assert!(problems(&ok).is_empty());
        let listed = skills(&ok);
        assert_eq!(choose(&listed, None).unwrap().id, "fix-bug");
        assert!(choose(&listed, Some("other")).is_err());
        let card = agent_card("Acme", "https://c.example/a2a/acme", &listed);
        assert_eq!(
            card["supportedInterfaces"][0]["protocolBinding"],
            "HTTP+JSON"
        );
        assert_eq!(card["skills"][0]["id"], "fix-bug");
        assert!(
            card["skills"][0].get("repository").is_none(),
            "the repository stays inside"
        );
    }

    #[test]
    fn ids_and_cursors() {
        assert_eq!(run_id("a", "p", "m"), run_id("a", "p", "m"));
        assert_ne!(run_id("a", "p", "m"), run_id("a", "q", "m"));
        let at = Utc::now();
        let token = page_token(at, "task-1");
        assert_eq!(
            parse_page_token(&token),
            Some((at.timestamp_micros(), "task-1".into()))
        );
        assert_eq!(parse_page_token("zz"), None);
    }
}
