//! Organization tool catalogs and policies on nodes (command#57, protocol
//! ADR 0021).
//!
//! An organization's catalog is the optional `catalog` section of its
//! definition: `tools` (MCP servers, skills, instructions), `node_policy`
//! (`commands`) and `permissions`. It is drafted, reviewed, published and
//! audited with the definition. Publishing a version whose section differs
//! from the one in force **assigns** it: the bundle Command sends is built
//! from that version, and its `catalogVersion` is the definition version. A
//! rollback assigns an earlier published version's section again, as a new
//! assignment; nodes get it as a newer `applyRevision`.
//!
//! Every node of the organization that accepted `organization.catalog.v1`
//! is sent `catalog.apply` when the assignment changes and whenever it
//! connects behind it. Per node, Command keeps the latest delivery: its
//! revision, the version and digest it carried, and how the node answered.
//! Nodes without the capability are reported as such and sent nothing.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::definitions::Actor;

pub use auxp::catalog::CAPABILITY;

/// The definition's section names, as the contract spells them.
const SECTION_KEYS: [&str; 3] = ["tools", "node_policy", "permissions"];

/// A `sending` delivery older than this is taken as lost (Command stopped
/// while waiting) and may be sent again.
const SENDING_FOR: chrono::Duration = chrono::Duration::seconds(300);

/// The `catalog` section of a definition document, or `null`.
pub fn section(document: &Value) -> Value {
    document.get("catalog").cloned().unwrap_or(Value::Null)
}

/// The bundle Command sends for `section` as `catalog_version` of
/// `organization_id`, as JSON text: the exact bytes its digest covers.
pub fn bundle(organization_id: &str, catalog_version: i64, section: &Value) -> String {
    let mut bundle = Map::new();
    bundle.insert("schemaVersion".into(), json!("v1"));
    bundle.insert("organizationId".into(), json!(organization_id));
    bundle.insert("catalogVersion".into(), json!(catalog_version));
    if let Some(tools) = section.get("tools").filter(|v| !v.is_null()) {
        bundle.insert("tools".into(), tools.clone());
    }
    if let Some(policy) = section.get("node_policy").filter(|v| !v.is_null()) {
        bundle.insert("nodePolicy".into(), policy.clone());
    }
    if let Some(permissions) = section.get("permissions").filter(|v| !v.is_null()) {
        bundle.insert("permissions".into(), permissions.clone());
    }
    Value::Object(bundle).to_string()
}

/// What keeps a definition's `catalog` section from being published.
pub fn problems(document: &Value, organization_id: &str) -> Vec<String> {
    let section = section(document);
    if section.is_null() {
        return Vec::new();
    }
    let Some(object) = section.as_object() else {
        return vec!["catalog must be an object".into()];
    };
    let mut problems: Vec<String> = object
        .keys()
        .filter(|key| !SECTION_KEYS.contains(&key.as_str()))
        .map(|key| {
            format!("catalog.{key} is not a catalog section (tools, node_policy, permissions)")
        })
        .collect();
    if !problems.is_empty() {
        return problems;
    }
    let content = bundle(organization_id, 1, &section);
    if content.len() > auxp::catalog::MAX_CONTENT_BYTES {
        problems.push(format!(
            "catalog is {} bytes as a bundle; at most {} are sent to a node",
            content.len(),
            auxp::catalog::MAX_CONTENT_BYTES
        ));
        return problems;
    }
    match serde_json::from_str::<auxp::catalog::Bundle>(&content) {
        Err(e) => problems.push(format!("catalog: {e}")),
        Ok(bundle) => {
            if let Err(e) = bundle.validate() {
                problems.push(format!("catalog: {e}"));
            }
        }
    }
    problems
}

/// The catalog in force for an organization: which published version, and
/// the bundle nodes are sent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assignment {
    pub organization_id: String,
    /// 1, 2, … per organization.
    pub assignment: i64,
    pub catalog_version: i64,
    pub sha256: String,
    #[serde(skip_serializing)]
    pub content: String,
    #[serde(skip_serializing)]
    pub section: Value,
    /// `published` or `rollback`.
    pub reason: String,
    pub assigned_by: Actor,
    pub assigned_at: DateTime<Utc>,
}

impl Assignment {
    /// A new assignment of `section` as `catalog_version` (its number is
    /// the store's to give).
    pub fn of(
        organization_id: &str,
        catalog_version: i64,
        section: Value,
        reason: &str,
        actor: &Actor,
        now: DateTime<Utc>,
    ) -> Self {
        let content = bundle(organization_id, catalog_version, &section);
        Self {
            organization_id: organization_id.into(),
            assignment: 0,
            catalog_version,
            sha256: auxp::catalog::digest(&content),
            content,
            section,
            reason: reason.into(),
            assigned_by: actor.clone(),
            assigned_at: now,
        }
    }
}

/// The latest `catalog.apply` Command sent a node, and its answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delivery {
    pub organization_id: String,
    pub node_id: String,
    pub apply_revision: i64,
    pub catalog_version: i64,
    pub sha256: String,
    pub command_id: String,
    /// `sending`, `awaiting_confirmation`, `applied`, `denied`, `failed` or
    /// `unreachable`.
    pub status: String,
    /// Where the node's own policy overrode the organization's.
    pub conflicts: Value,
    /// For `failed`: the node's `error.data` (`code`, `retryable`) and
    /// message.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
    pub updated_at: DateTime<Utc>,
}

/// What a node reported applying in `node.hello`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Applied {
    pub organization_id: String,
    pub apply_revision: i64,
    pub catalog_version: i64,
    pub sha256: String,
}

impl Applied {
    pub fn from_node(node: &crate::nodes::Node) -> Option<Self> {
        let applied: Self = serde_json::from_value(node.applied_catalog.clone()?).ok()?;
        (applied.organization_id == node.organization_id).then_some(applied)
    }
}

/// What to do for one node about the assignment in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// It holds the assignment already.
    Applied,
    /// A delivery of it is on its way, waits at the node, or was refused
    /// for good.
    Wait,
    /// Send it with an `applyRevision` above this one.
    Send { above: i64 },
}

/// What to do for a node that accepted the capability.
pub fn next(
    current: &Assignment,
    applied: Option<&Applied>,
    delivery: Option<&Delivery>,
    now: DateTime<Utc>,
) -> Next {
    if applied.is_some_and(|a| a.sha256 == current.sha256) {
        return Next::Applied;
    }
    if let Some(d) = delivery.filter(|d| d.sha256 == current.sha256) {
        let settled = match d.status.as_str() {
            "sending" => now - d.updated_at < SENDING_FOR,
            "awaiting_confirmation" | "denied" => true,
            // Applied, yet the node reports something else: send it again.
            "applied" => false,
            "failed" => {
                let error = d.error.as_ref();
                let retryable = error.and_then(|e| e["retryable"].as_bool()).unwrap_or(true);
                let stale = error.and_then(|e| e["code"].as_str()) == Some("catalog_stale");
                !retryable && !stale
            }
            _ => false,
        };
        if settled {
            return Next::Wait;
        }
    }
    let above = delivery
        .map(|d| d.apply_revision)
        .into_iter()
        .chain(applied.map(|a| a.apply_revision))
        .max()
        .unwrap_or(0);
    Next::Send { above }
}

/// How one node stands, for the console: `unsupported`, `none` (nothing
/// assigned), `applied`, `pending` (nothing answered yet) or its latest
/// delivery's status.
pub fn node_status(
    capable: bool,
    current: Option<&Assignment>,
    applied: Option<&Applied>,
    delivery: Option<&Delivery>,
) -> &'static str {
    if !capable {
        return "unsupported";
    }
    let Some(current) = current else {
        return "none";
    };
    if applied.is_some_and(|a| a.sha256 == current.sha256) {
        return "applied";
    }
    match delivery.filter(|d| d.sha256 == current.sha256) {
        Some(d) => match d.status.as_str() {
            "sending" => "sending",
            "awaiting_confirmation" => "awaiting_confirmation",
            "applied" => "applied",
            "denied" => "denied",
            "failed" => "failed",
            "unreachable" => "unreachable",
            _ => "pending",
        },
        None => "pending",
    }
}

/// A node's answer to `catalog.apply`, as a delivery's status, conflicts
/// and error.
pub fn outcome(answer: &crate::channel::Response) -> (&'static str, Value, Option<Value>) {
    if let Some(result) = &answer.result {
        let conflicts = result.get("conflicts").cloned().unwrap_or(json!([]));
        return ("applied", conflicts, None);
    }
    match &answer.error {
        Some(e) if e.code == auxp::codes::HELD => ("awaiting_confirmation", json!([]), None),
        Some(e) if e.code == auxp::codes::DENIED => ("denied", json!([]), None),
        Some(e) => {
            let mut error = e.data.clone().unwrap_or_else(|| json!({}));
            error["message"] = json!(e.message);
            ("failed", json!([]), Some(error))
        }
        None => (
            "failed",
            json!([]),
            Some(json!({"message": "empty answer"})),
        ),
    }
}

/// A held `catalog.apply` the node decided (`command.completed`), as a
/// delivery's status, conflicts and error.
pub fn completed(data: &Value) -> (&'static str, Value, Option<Value>) {
    if data["ok"].as_bool() == Some(true) {
        let conflicts = data["result"]["conflicts"].clone();
        let conflicts = if conflicts.is_array() {
            conflicts
        } else {
            json!([])
        };
        return ("applied", conflicts, None);
    }
    let error = &data["error"];
    if error["code"].as_i64() == Some(auxp::codes::DENIED) {
        return ("denied", json!([]), None);
    }
    let mut detail = error.get("data").cloned().unwrap_or_else(|| json!({}));
    detail["message"] = error["message"].clone();
    ("failed", json!([]), Some(detail))
}

pub type Result<T> = std::result::Result<T, String>;

/// Keeps assignments and deliveries.
#[async_trait]
pub trait Store: Send + Sync {
    /// The assignment in force, if any.
    async fn current(&self, organization_id: &str) -> Result<Option<Assignment>>;
    /// Makes `assignment` the one in force, numbering it.
    async fn assign(&self, assignment: Assignment) -> Result<Assignment>;
    /// Records that `command_id` sends `current` to a node, with a
    /// revision above both `above` and the node's last delivery; returns
    /// that revision.
    async fn begin(
        &self,
        node_id: &str,
        current: &Assignment,
        command_id: &str,
        above: i64,
        now: DateTime<Utc>,
    ) -> Result<i64>;
    /// Records how the node answered `command_id`; nothing if a later
    /// delivery replaced it. Returns the updated delivery.
    #[allow(clippy::too_many_arguments)]
    async fn finish(
        &self,
        organization_id: &str,
        node_id: &str,
        command_id: &str,
        status: &str,
        conflicts: Value,
        error: Option<Value>,
        now: DateTime<Utc>,
    ) -> Result<Option<Delivery>>;
    async fn delivery(&self, organization_id: &str, node_id: &str) -> Result<Option<Delivery>>;
    async fn deliveries(&self, organization_id: &str) -> Result<Vec<Delivery>>;
}

type MemoryState = (
    BTreeMap<String, Vec<Assignment>>,
    BTreeMap<(String, String), Delivery>,
);

/// Assignments and deliveries in memory: the demo server and tests.
#[derive(Default)]
pub struct Memory {
    state: Mutex<MemoryState>,
}

impl Memory {
    fn lock(&self) -> MutexGuard<'_, MemoryState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[async_trait]
impl Store for Memory {
    async fn current(&self, organization_id: &str) -> Result<Option<Assignment>> {
        Ok(self
            .lock()
            .0
            .get(organization_id)
            .and_then(|list| list.last())
            .cloned())
    }

    async fn assign(&self, mut assignment: Assignment) -> Result<Assignment> {
        let mut state = self.lock();
        let list = state
            .0
            .entry(assignment.organization_id.clone())
            .or_default();
        assignment.assignment = list.len() as i64 + 1;
        list.push(assignment.clone());
        Ok(assignment)
    }

    async fn begin(
        &self,
        node_id: &str,
        current: &Assignment,
        command_id: &str,
        above: i64,
        now: DateTime<Utc>,
    ) -> Result<i64> {
        let mut state = self.lock();
        let key = (current.organization_id.clone(), node_id.to_string());
        let previous = state.1.get(&key).map_or(0, |d| d.apply_revision);
        let revision = previous.max(above) + 1;
        state.1.insert(
            key,
            Delivery {
                organization_id: current.organization_id.clone(),
                node_id: node_id.into(),
                apply_revision: revision,
                catalog_version: current.catalog_version,
                sha256: current.sha256.clone(),
                command_id: command_id.into(),
                status: "sending".into(),
                conflicts: json!([]),
                error: None,
                updated_at: now,
            },
        );
        Ok(revision)
    }

    async fn finish(
        &self,
        organization_id: &str,
        node_id: &str,
        command_id: &str,
        status: &str,
        conflicts: Value,
        error: Option<Value>,
        now: DateTime<Utc>,
    ) -> Result<Option<Delivery>> {
        let mut state = self.lock();
        let key = (organization_id.to_string(), node_id.to_string());
        Ok(state
            .1
            .get_mut(&key)
            .filter(|d| d.command_id == command_id)
            .map(|d| {
                d.status = status.into();
                d.conflicts = conflicts;
                d.error = error;
                d.updated_at = now;
                d.clone()
            }))
    }

    async fn delivery(&self, organization_id: &str, node_id: &str) -> Result<Option<Delivery>> {
        Ok(self
            .lock()
            .1
            .get(&(organization_id.to_string(), node_id.to_string()))
            .cloned())
    }

    async fn deliveries(&self, organization_id: &str) -> Result<Vec<Delivery>> {
        Ok(self
            .lock()
            .1
            .values()
            .filter(|d| d.organization_id == organization_id)
            .cloned()
            .collect())
    }
}

/// Assignments and deliveries in PostgreSQL (migration 019).
pub struct Postgres {
    pool: deadpool_postgres::Pool,
}

impl Postgres {
    pub fn new(pool: deadpool_postgres::Pool) -> Self {
        Self { pool }
    }
}

use tokio_postgres::types::Json;

fn storage(e: impl std::fmt::Display) -> String {
    format!("catalog storage: {e}")
}

const ASSIGNMENT_COLUMNS: &str = "organization_id, assignment, catalog_version, sha256, content, section, reason, assigned_by, assigned_at";
const DELIVERY_COLUMNS: &str = "organization_id, node_id, apply_revision, catalog_version, sha256, command_id, status, conflicts, error, updated_at";

fn row_assignment(row: &tokio_postgres::Row) -> Assignment {
    Assignment {
        organization_id: row.get(0),
        assignment: row.get(1),
        catalog_version: row.get(2),
        sha256: row.get(3),
        content: row.get(4),
        section: row.get::<_, Json<Value>>(5).0,
        reason: row.get(6),
        assigned_by: row.get::<_, Json<Actor>>(7).0,
        assigned_at: row.get(8),
    }
}

fn row_delivery(row: &tokio_postgres::Row) -> Delivery {
    Delivery {
        organization_id: row.get(0),
        node_id: row.get(1),
        apply_revision: row.get(2),
        catalog_version: row.get(3),
        sha256: row.get(4),
        command_id: row.get(5),
        status: row.get(6),
        conflicts: row.get::<_, Json<Value>>(7).0,
        error: row.get::<_, Option<Json<Value>>>(8).map(|j| j.0),
        updated_at: row.get(9),
    }
}

#[async_trait]
impl Store for Postgres {
    async fn current(&self, organization_id: &str) -> Result<Option<Assignment>> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_opt(
                &format!("SELECT {ASSIGNMENT_COLUMNS} FROM organization_catalog_assignments WHERE organization_id = $1 ORDER BY assignment DESC LIMIT 1"),
                &[&organization_id],
            )
            .await
            .map_err(storage)?;
        Ok(row.as_ref().map(row_assignment))
    }

    async fn assign(&self, assignment: Assignment) -> Result<Assignment> {
        let mut client = self.pool.get().await.map_err(storage)?;
        let tx = client.transaction().await.map_err(storage)?;
        // One numbering per organization, whoever publishes at once.
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtext('organization_catalog:' || $1))",
            &[&assignment.organization_id],
        )
        .await
        .map_err(storage)?;
        let row = tx
            .query_one(
                &format!(
                    "INSERT INTO organization_catalog_assignments ({ASSIGNMENT_COLUMNS})
                     SELECT $1, COALESCE(MAX(assignment), 0) + 1, $2, $3, $4, $5, $6, $7, $8
                       FROM organization_catalog_assignments WHERE organization_id = $1
                     RETURNING {ASSIGNMENT_COLUMNS}"
                ),
                &[
                    &assignment.organization_id,
                    &assignment.catalog_version,
                    &assignment.sha256,
                    &assignment.content,
                    &Json(&assignment.section),
                    &assignment.reason,
                    &Json(&assignment.assigned_by),
                    &assignment.assigned_at,
                ],
            )
            .await
            .map_err(storage)?;
        tx.commit().await.map_err(storage)?;
        Ok(row_assignment(&row))
    }

    async fn begin(
        &self,
        node_id: &str,
        current: &Assignment,
        command_id: &str,
        above: i64,
        now: DateTime<Utc>,
    ) -> Result<i64> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_one(
                "INSERT INTO node_catalog_deliveries
                   (organization_id, node_id, apply_revision, catalog_version, sha256, command_id, status, conflicts, error, updated_at)
                 VALUES ($1, $2, $3::bigint + 1, $4, $5, $6, 'sending', '[]'::jsonb, NULL, $7)
                 ON CONFLICT (organization_id, node_id) DO UPDATE SET
                   apply_revision = GREATEST(node_catalog_deliveries.apply_revision, $3::bigint) + 1,
                   catalog_version = EXCLUDED.catalog_version, sha256 = EXCLUDED.sha256,
                   command_id = EXCLUDED.command_id, status = 'sending',
                   conflicts = '[]'::jsonb, error = NULL, updated_at = EXCLUDED.updated_at
                 RETURNING apply_revision",
                &[
                    &current.organization_id,
                    &node_id,
                    &above,
                    &current.catalog_version,
                    &current.sha256,
                    &command_id,
                    &now,
                ],
            )
            .await
            .map_err(storage)?;
        Ok(row.get(0))
    }

    async fn finish(
        &self,
        organization_id: &str,
        node_id: &str,
        command_id: &str,
        status: &str,
        conflicts: Value,
        error: Option<Value>,
        now: DateTime<Utc>,
    ) -> Result<Option<Delivery>> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_opt(
                &format!(
                    "UPDATE node_catalog_deliveries
                        SET status = $4, conflicts = $5, error = $6, updated_at = $7
                      WHERE organization_id = $1 AND node_id = $2 AND command_id = $3
                      RETURNING {DELIVERY_COLUMNS}"
                ),
                &[
                    &organization_id,
                    &node_id,
                    &command_id,
                    &status,
                    &Json(&conflicts),
                    &error.as_ref().map(Json),
                    &now,
                ],
            )
            .await
            .map_err(storage)?;
        Ok(row.as_ref().map(row_delivery))
    }

    async fn delivery(&self, organization_id: &str, node_id: &str) -> Result<Option<Delivery>> {
        let client = self.pool.get().await.map_err(storage)?;
        let row = client
            .query_opt(
                &format!("SELECT {DELIVERY_COLUMNS} FROM node_catalog_deliveries WHERE organization_id = $1 AND node_id = $2"),
                &[&organization_id, &node_id],
            )
            .await
            .map_err(storage)?;
        Ok(row.as_ref().map(row_delivery))
    }

    async fn deliveries(&self, organization_id: &str) -> Result<Vec<Delivery>> {
        let client = self.pool.get().await.map_err(storage)?;
        let rows = client
            .query(
                &format!("SELECT {DELIVERY_COLUMNS} FROM node_catalog_deliveries WHERE organization_id = $1 ORDER BY node_id"),
                &[&organization_id],
            )
            .await
            .map_err(storage)?;
        Ok(rows.iter().map(row_delivery).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section() -> Value {
        json!({
            "tools": {"mcp": [{"name": "github", "command": "github-mcp-server",
                "env": {"TOKEN": {"secret": "GITHUB_TOKEN"}}}]},
            "node_policy": {"commands": {"run.start": "confirm"}},
            "permissions": {"default": "ask"},
        })
    }

    fn assignment(version: i64) -> Assignment {
        Assignment::of(
            "acme",
            version,
            section(),
            "published",
            &Actor::of("oidc:ana"),
            Utc::now(),
        )
    }

    #[test]
    fn the_bundle_is_the_protocol_s_with_the_definition_version() {
        let content = bundle("acme", 4, &section());
        let parsed: auxp::catalog::Bundle = serde_json::from_str(&content).unwrap();
        parsed.validate().unwrap();
        assert_eq!(parsed.catalog_version, 4);
        assert_eq!(parsed.organization_id, "acme");
        assert!(parsed.node_policy.is_some());
        assert_eq!(bundle("acme", 4, &section()), content, "the same bytes");
        assert_eq!(
            bundle("acme", 1, &Value::Null),
            r#"{"schemaVersion":"v1","organizationId":"acme","catalogVersion":1}"#
        );
    }

    #[test]
    fn a_section_the_protocol_refuses_does_not_publish() {
        let doc = |catalog: Value| json!({ "catalog": catalog });
        assert!(problems(&json!({}), "acme").is_empty());
        assert!(problems(&doc(section()), "acme").is_empty());
        assert!(!problems(&doc(json!({"nodes": []})), "acme").is_empty());
        assert!(!problems(&doc(json!("x")), "acme").is_empty());
        let selfish = doc(json!({"node_policy": {"commands": {"catalog.apply": "allow"}}}));
        assert!(problems(&selfish, "acme")[0].contains("catalog.apply"));
        let path = doc(json!({"tools": {"skills": [{"name": "s", "path": "/etc"}]}}));
        assert!(!problems(&path, "acme").is_empty());
        let huge = doc(json!({"tools": {"instructions": (0..40)
            .map(|i| json!({"name": format!("i{i}"), "text": "x".repeat(16_000)}))
            .collect::<Vec<_>>()}}));
        assert!(problems(&huge, "acme")[0].contains("bytes"));
    }

    #[test]
    fn what_to_send_follows_what_the_node_holds_and_answered() {
        let now = Utc::now();
        let current = assignment(4);
        let applied = |sha: &str, revision| Applied {
            organization_id: "acme".into(),
            apply_revision: revision,
            catalog_version: 3,
            sha256: sha.into(),
        };
        let delivery = |status: &str, error: Option<Value>, age: i64| Delivery {
            organization_id: "acme".into(),
            node_id: "n".into(),
            apply_revision: 6,
            catalog_version: 4,
            sha256: current.sha256.clone(),
            command_id: "c".into(),
            status: status.into(),
            conflicts: json!([]),
            error,
            updated_at: now - chrono::Duration::seconds(age),
        };
        assert_eq!(next(&current, None, None, now), Next::Send { above: 0 });
        assert_eq!(
            next(&current, Some(&applied(&current.sha256, 6)), None, now),
            Next::Applied
        );
        assert_eq!(
            next(
                &current,
                Some(&applied("old", 9)),
                Some(&delivery("sending", None, 1)),
                now
            ),
            Next::Wait
        );
        assert_eq!(
            next(
                &current,
                Some(&applied("old", 9)),
                Some(&delivery("sending", None, 900)),
                now
            ),
            Next::Send { above: 9 },
            "a send Command lost is sent again, above what the node holds"
        );
        assert_eq!(
            next(
                &current,
                None,
                Some(&delivery("awaiting_confirmation", None, 1)),
                now
            ),
            Next::Wait
        );
        let invalid = json!({"code": "catalog_invalid", "retryable": false});
        assert_eq!(
            next(
                &current,
                None,
                Some(&delivery("failed", Some(invalid), 1)),
                now
            ),
            Next::Wait
        );
        let stale = json!({"code": "catalog_stale", "retryable": false});
        assert_eq!(
            next(
                &current,
                Some(&applied("newer", 8)),
                Some(&delivery("failed", Some(stale), 1)),
                now
            ),
            Next::Send { above: 8 }
        );
        let unavailable = json!({"code": "catalog_unavailable", "retryable": true});
        assert_eq!(
            next(
                &current,
                None,
                Some(&delivery("failed", Some(unavailable), 1)),
                now
            ),
            Next::Send { above: 6 }
        );
    }

    #[test]
    fn a_node_s_status_says_why_it_is_behind() {
        let current = assignment(4);
        assert_eq!(
            node_status(false, Some(&current), None, None),
            "unsupported"
        );
        assert_eq!(node_status(true, None, None, None), "none");
        assert_eq!(node_status(true, Some(&current), None, None), "pending");
        let applied = Applied {
            organization_id: "acme".into(),
            apply_revision: 1,
            catalog_version: 4,
            sha256: current.sha256.clone(),
        };
        assert_eq!(
            node_status(true, Some(&current), Some(&applied), None),
            "applied"
        );
    }

    #[test]
    fn answers_become_delivery_states() {
        use crate::channel::{Response, RpcError};
        let held = Response {
            error: Some(RpcError {
                code: auxp::codes::HELD,
                message: "awaiting_local_confirmation".into(),
                data: None,
            }),
            ..Response::default()
        };
        assert_eq!(outcome(&held).0, "awaiting_confirmation");
        let stale = Response {
            error: Some(RpcError {
                code: auxp::codes::INVALID_PARAMS,
                message: "catalog_stale: revision 4".into(),
                data: Some(
                    json!({"code": "catalog_stale", "applyRevision": 4, "retryable": false}),
                ),
            }),
            ..Response::default()
        };
        let (status, _, error) = outcome(&stale);
        assert_eq!(status, "failed");
        assert_eq!(error.unwrap()["code"], "catalog_stale");
        let applied = Response {
            result: Some(json!({"status": "applied", "conflicts": [{"key": "run.start"}]})),
            ..Response::default()
        };
        assert_eq!(outcome(&applied).1[0]["key"], "run.start");

        assert_eq!(
            completed(&json!({"ok": true, "result": {"conflicts": []}})).0,
            "applied"
        );
        assert_eq!(
            completed(&json!({"ok": false, "error": {"code": auxp::codes::DENIED, "message": "rejected at the node"}})).0,
            "denied"
        );
        let (status, _, error) = completed(&json!({"ok": false, "error": {"code": -32602,
            "message": "catalog_invalid: x", "data": {"code": "catalog_invalid", "retryable": false}}}));
        assert_eq!(
            (status, error.unwrap()["code"].clone()),
            ("failed", json!("catalog_invalid"))
        );
    }

    #[tokio::test]
    async fn revisions_only_go_up() {
        let store = Memory::default();
        let current = store.assign(assignment(4)).await.unwrap();
        assert_eq!(current.assignment, 1);
        let now = Utc::now();
        assert_eq!(store.begin("n", &current, "c1", 0, now).await.unwrap(), 1);
        assert_eq!(store.begin("n", &current, "c2", 0, now).await.unwrap(), 2);
        assert_eq!(store.begin("n", &current, "c3", 9, now).await.unwrap(), 10);
        assert!(
            store
                .finish("acme", "n", "c2", "applied", json!([]), None, now)
                .await
                .unwrap()
                .is_none(),
            "an answer to a replaced delivery changes nothing"
        );
        let done = store
            .finish("acme", "n", "c3", "applied", json!([]), None, now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((done.status.as_str(), done.apply_revision), ("applied", 10));
        assert!(store.deliveries("other").await.unwrap().is_empty());
        assert!(store.current("other").await.unwrap().is_none());
    }
}
