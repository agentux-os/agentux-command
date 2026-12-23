//! The read model in PostgreSQL: an append-only event log, per-node cursors,
//! the materialized projection and approval idempotency, updated together.

use std::str::FromStr;

use async_trait::async_trait;
use deadpool_postgres::GenericClient;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio_postgres::NoTls;
use tokio_postgres::types::Json;

use super::{
    CheckpointReceipt, Error, Event, Logged, NodeCheckpoint, NodeEvent, NodeEventReceipt,
    OfficeRepository, PendingCheckpointAck, Projection, Replay, ResolutionRequest,
    ResolutionResponse, aggregates, apply_projection_event, empty_projection, migrate, prepare,
    stamp_definition, validate_event, validate_resolution,
};
use crate::now_rfc3339;

/// A run's typed activity, page by page from a cursor: the query behind
/// `GET /v1/organizations/<org>/runs/<run>/activity`. The event type is in
/// the text, not a parameter, so that the predicate matches the partial
/// index `office_events_activity_run_idx` (migration 012) whatever plan
/// PostgreSQL chooses: a generic plan of the general replay query cannot use
/// that index and filters the organization's whole log instead.
pub const RUN_ACTIVITY_SQL: &str = "SELECT ingest_id, payload FROM office_events
     WHERE organization_id = $1 AND payload->>'eventType' = 'execution.activity'
       AND payload->>'runId' = $2 AND ingest_id > $3
     ORDER BY ingest_id LIMIT $4";

fn storage(what: &str) -> impl Fn(tokio_postgres::Error) -> Error + '_ {
    move |e| Error::Storage(format!("{what}: {e}"))
}

impl From<deadpool_postgres::PoolError> for Error {
    fn from(e: deadpool_postgres::PoolError) -> Self {
        Error::Storage(format!("database connection: {e}"))
    }
}

/// A connection pool for `config` (no TLS: Command reaches its database on
/// the pod's own network).
pub fn pool(config: tokio_postgres::Config) -> Pool {
    let manager = Manager::from_config(
        config,
        NoTls,
        ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        },
    );
    Pool::builder(manager)
        .max_size(20)
        .build()
        .expect("a pool without a runtime-specific setting")
}

/// Takes the password from `PGPASSWORD` when the URL has none: the Quadlet
/// keeps it out of the URL and hands it over from a Podman secret, as libpq
/// tools expect.
pub fn with_env_password(config: &mut tokio_postgres::Config, password: Option<String>) {
    if config.get_password().is_none()
        && let Some(password) = password.filter(|p| !p.is_empty())
    {
        config.password(password);
    }
}

/// Connects to `database_url` and applies the migrations.
pub async fn open_postgres(database_url: &str) -> Result<Pool, Error> {
    if database_url.trim().is_empty() {
        return Err(Error::Invalid(
            "AGENTUX_COMMAND_DATABASE_URL is required".into(),
        ));
    }
    let mut config = tokio_postgres::Config::from_str(database_url).map_err(|_| {
        Error::Invalid("AGENTUX_COMMAND_DATABASE_URL is not a PostgreSQL URL".into())
    })?;
    let password = crate::secrets::resolve_pgpassword().map_err(Error::Invalid)?;
    with_env_password(&mut config, password);
    let pool = pool(config);
    let mut client = pool
        .get()
        .await
        .map_err(|e| Error::Storage(format!("connect to PostgreSQL: {e:?}")))?;
    migrate(&mut client)
        .await
        .map_err(|e| Error::Storage(format!("migrate PostgreSQL database: {e}")))?;
    drop(client);
    Ok(pool)
}

pub struct PostgresStore {
    pool: Pool,
}

impl PostgresStore {
    pub fn new(pool: Pool) -> Self {
        Self { pool }
    }

    /// Rebuilds an organization's projection from its event log (from its
    /// checkpoint, when events were pruned) and checks it matches the stored
    /// one.
    pub async fn verify_projection(&self, organization_id: &str) -> Result<(), Error> {
        let stored = self
            .get_projection(organization_id)
            .await?
            .ok_or_else(|| Error::conflict("not_found", "projection not found"))?;
        let client = self.pool.get().await?;
        let (mut rebuilt, after) = super::retention::checkpoint(&client, organization_id)
            .await?
            .unwrap_or_else(|| (empty_projection(organization_id), 0));
        let rows = client
            .query(
                "SELECT payload FROM office_events WHERE organization_id=$1 AND ingest_id > $2 ORDER BY ingest_id",
                &[&organization_id, &after],
            )
            .await
            .map_err(storage("read event log for replay"))?;
        for row in rows {
            let Json(event): Json<Event> = row.get(0);
            apply_projection_event(&mut rebuilt, &event)?;
        }
        if stored != rebuilt {
            return Err(Error::Invalid(format!(
                "materialized projection for organization {organization_id} differs from event replay"
            )));
        }
        Ok(())
    }
}

async fn save_projection(
    client: &impl GenericClient,
    projection: &Projection,
) -> Result<(), Error> {
    client
        .execute(
            "UPDATE office_projections SET schema_version=$2,definition_version=$3,projected_at=$4::text::timestamptz,source=$5,freshness=$6,last_event_id=$7,last_node_id=$8,last_sequence=$9,payload=$10 WHERE organization_id=$1",
            &[
                &projection.organization_id,
                &projection.schema_version,
                &projection.definition_version,
                &projection.projected_at,
                &projection.source,
                &projection.freshness,
                &projection.last_event_id,
                &projection.last_node_id,
                &projection.last_sequence,
                &Json(projection),
            ],
        )
        .await
        .map_err(storage("save office projection"))?;
    Ok(())
}

/// Takes `event` into the log within `tx`: the log row, the node's cursor,
/// the projection and the outbox row commit together with whatever else
/// `tx` changes. `false` when the event was taken before (by event id).
pub async fn append_event(
    tx: &deadpool_postgres::Transaction<'_>,
    mut event: Event,
) -> Result<bool, Error> {
    validate_event(&event)?;
    prepare(&mut event);
    let initial = empty_projection(&event.organization_id);
    tx.execute(
        "INSERT INTO office_projections (organization_id, schema_version, definition_version, projected_at, source, freshness, last_event_id, last_node_id, last_sequence, payload) VALUES ($1,$2,$3,$4::text::timestamptz,$5,$6,$7,$8,$9,$10) ON CONFLICT (organization_id) DO NOTHING",
        &[
            &initial.organization_id,
            &initial.schema_version,
            &initial.definition_version,
            &event.received_at,
            &initial.source,
            &initial.freshness,
            &initial.last_event_id,
            &initial.last_node_id,
            &initial.last_sequence,
            &Json(&initial),
        ],
    )
    .await
    .map_err(storage("initialize office projection"))?;
    let Json(mut projection): Json<Projection> = tx
        .query_one(
            "SELECT payload FROM office_projections WHERE organization_id = $1 FOR UPDATE",
            &[&event.organization_id],
        )
        .await
        .map_err(storage("lock office projection"))?
        .get(0);
    let exists: bool = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM office_events WHERE organization_id = $1 AND event_id = $2)",
            &[&event.organization_id, &event.event_id],
        )
        .await
        .map_err(storage("check duplicate office event"))?
        .get(0);
    if exists {
        return Ok(false);
    }
    stamp_definition(&mut event, &projection);
    let last: i64 = tx
        .query_opt(
            "SELECT sequence FROM office_event_cursors WHERE organization_id = $1 AND node_id = $2 FOR UPDATE",
            &[&event.organization_id, &event.node_id],
        )
        .await
        .map_err(storage("read office event cursor"))?
        .map(|row| row.get(0))
        .unwrap_or(0);
    if event.sequence == 0 {
        event.sequence = last + 1;
    }
    if event.sequence <= last {
        return Err(Error::conflict(
            "stale_version",
            format!(
                "event sequence {} is not after {last} for organization {} node {}",
                event.sequence, event.organization_id, event.node_id
            ),
        ));
    }
    tx.execute(
        "INSERT INTO office_events (organization_id, event_id, node_id, sequence, payload) VALUES ($1,$2,$3,$4,$5)",
        &[&event.organization_id, &event.event_id, &event.node_id, &event.sequence, &Json(&event)],
    )
    .await
    .map_err(storage("append office event"))?;
    enqueue(tx, &event).await?;
    tx.execute(
        "INSERT INTO office_event_cursors (organization_id, node_id, sequence, last_event_id) VALUES ($1,$2,$3,$4) ON CONFLICT (organization_id,node_id) DO UPDATE SET sequence=EXCLUDED.sequence, last_event_id=EXCLUDED.last_event_id, updated_at=now()",
        &[&event.organization_id, &event.node_id, &event.sequence, &event.event_id],
    )
    .await
    .map_err(storage("advance office event cursor"))?;
    apply_projection_event(&mut projection, &event)?;
    fold_aggregates(tx, &event).await?;
    crate::notify::worker::enqueue(tx, &event).await?;
    if event.event_type == "approval.requested" {
        let approval = event.data.clone().unwrap_or(Value::Null);
        let approval_id = approval
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        tx.execute(
            "INSERT INTO office_approval_state (organization_id, approval_id, status, payload) VALUES ($1,$2,'pending',$3) ON CONFLICT (organization_id,approval_id) DO NOTHING",
            &[&event.organization_id, &approval_id, &Json(&approval)],
        )
        .await
        .map_err(storage("record requested approval"))?;
    }
    save_projection(tx, &projection).await?;
    Ok(true)
}

async fn save_run_fact(
    tx: &tokio_postgres::Transaction<'_>,
    organization_id: &str,
    fact: &aggregates::RunFact,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO office_run_facts (organization_id,node_id,run_id,started_at,fact) VALUES ($1,$2,$3,$4::text::timestamptz,$5)
         ON CONFLICT (organization_id,node_id,run_id) DO UPDATE SET started_at=EXCLUDED.started_at,fact=EXCLUDED.fact,updated_at=now()",
        &[&organization_id, &fact.node_id, &fact.run_id, &fact.started_at, &Json(fact)],
    )
    .await
    .map_err(storage("save run fact"))?;
    Ok(())
}

async fn save_incident(
    tx: &tokio_postgres::Transaction<'_>,
    organization_id: &str,
    incident: &aggregates::Incident,
) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO office_incidents (organization_id,incident_id,node_id,opened_at,resolved_at,incident) VALUES ($1,$2,$3,$4::text::timestamptz,$5::text::timestamptz,$6)
         ON CONFLICT (organization_id,incident_id) DO UPDATE SET resolved_at=EXCLUDED.resolved_at,incident=EXCLUDED.incident,updated_at=now()",
        &[&organization_id, &incident.incident_id, &incident.node_id, &incident.opened_at, &incident.resolved_at, &Json(incident)],
    )
    .await
    .map_err(storage("save incident"))?;
    Ok(())
}

/// Folds `event` into the aggregate facts (migration 017), in the
/// transaction that appends it.
async fn fold_aggregates(tx: &tokio_postgres::Transaction<'_>, event: &Event) -> Result<(), Error> {
    let org = &event.organization_id;
    if let Some(run_id) = aggregates::run_of(event) {
        let previous = tx
            .query_opt(
                "SELECT fact FROM office_run_facts WHERE organization_id=$1 AND node_id=$2 AND run_id=$3 FOR UPDATE",
                &[org, &event.node_id, &run_id],
            )
            .await
            .map_err(storage("read run fact"))?
            .map(|row| row.get::<_, Json<aggregates::RunFact>>(0).0);
        if let Some(fact) = aggregates::fold_run(previous, event) {
            save_run_fact(tx, org, &fact).await?;
        }
    }
    if let Some(alert_id) = aggregates::removed_alert(event) {
        let prefix = aggregates::alert_prefix(&event.node_id, &alert_id);
        let open: Vec<aggregates::Incident> = tx
            .query(
                "SELECT incident FROM office_incidents WHERE organization_id=$1 AND left(incident_id, length($2)) = $2 AND resolved_at IS NULL FOR UPDATE",
                &[org, &prefix],
            )
            .await
            .map_err(storage("read open incidents"))?
            .into_iter()
            .map(|row| row.get::<_, Json<aggregates::Incident>>(0).0)
            .collect();
        for incident in aggregates::close_removed(open, event) {
            save_incident(tx, org, &incident).await?;
        }
    } else if let Some(candidate) = aggregates::fold_incident(|_| None, event) {
        let current = tx
            .query_opt(
                "SELECT incident FROM office_incidents WHERE organization_id=$1 AND incident_id=$2 FOR UPDATE",
                &[org, &candidate.incident_id],
            )
            .await
            .map_err(storage("read incident"))?
            .map(|row| row.get::<_, Json<aggregates::Incident>>(0).0);
        if let Some(incident) = aggregates::fold_incident(|_| current, event) {
            save_incident(tx, org, &incident).await?;
        }
    }
    Ok(())
}

/// Folds the retained event log into the aggregate facts, when migration
/// 017 creates them. Events pruned by retention before then are not in them.
pub(crate) async fn backfill_aggregates(tx: &tokio_postgres::Transaction<'_>) -> Result<(), Error> {
    let mut folded = aggregates::Folded::default();
    let mut after = 0_i64;
    loop {
        let rows = tx
            .query(
                "SELECT ingest_id, payload FROM office_events
                 WHERE ingest_id > $1 AND payload->>'eventType' IN ('run.accepted','run.started','run.updated','run.completed','run.failed','node.alert')
                 ORDER BY ingest_id LIMIT 5000",
                &[&after],
            )
            .await
            .map_err(storage("read events to backfill aggregates"))?;
        let Some(last) = rows.last() else { break };
        after = last.get(0);
        for row in rows {
            folded.fold(&row.get::<_, Json<Event>>(1).0);
        }
    }
    for ((org, _, _), fact) in &folded.runs {
        save_run_fact(tx, org, fact).await?;
    }
    for ((org, _), incident) in &folded.incidents {
        save_incident(tx, org, incident).await?;
    }
    Ok(())
}

/// Queues `event` for delivery (migration 007), once per event id.
async fn enqueue(client: &impl GenericClient, event: &Event) -> Result<(), Error> {
    client
        .execute(
            "INSERT INTO office_outbox (organization_id, event_id, payload) VALUES ($1, $2, $3) ON CONFLICT (organization_id, event_id) DO NOTHING",
            &[&event.organization_id, &event.event_id, &Json(event)],
        )
        .await
        .map_err(storage("queue office event"))?;
    Ok(())
}

#[async_trait]
impl OfficeRepository for PostgresStore {
    async fn ping(&self) -> Result<(), Error> {
        let client = self.pool.get().await?;
        client
            .simple_query("SELECT 1")
            .await
            .map_err(storage("ping"))?;
        Ok(())
    }

    async fn get_projection(&self, organization_id: &str) -> Result<Option<Projection>, Error> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT payload FROM office_projections WHERE organization_id = $1",
                &[&organization_id],
            )
            .await
            .map_err(storage("load office projection"))?;
        Ok(row.map(|row| row.get::<_, Json<Projection>>(0).0))
    }

    async fn apply_event(&self, event: Event) -> Result<(), Error> {
        let mut client = self.pool.get().await?;
        let tx = client
            .transaction()
            .await
            .map_err(storage("begin event transaction"))?;
        append_event(&tx, event).await?;
        tx.commit().await.map_err(storage("commit office event"))?;
        Ok(())
    }

    async fn record_node_event(
        &self,
        event: NodeEvent,
        projection: Option<Event>,
        require_contiguous: bool,
    ) -> Result<NodeEventReceipt, Error> {
        if event.organization_id.is_empty()
            || event.node_id.is_empty()
            || event.event_id.is_empty()
            || event.sequence < 1
        {
            return Err(Error::Invalid(
                "node event requires authenticated identity, eventId and positive sequence".into(),
            ));
        }
        let mut client = self.pool.get().await?;
        let tx = client
            .transaction()
            .await
            .map_err(storage("begin node event transaction"))?;
        tx.execute(
            "INSERT INTO command_node_event_cursors (organization_id,node_id) VALUES ($1,$2) ON CONFLICT DO NOTHING",
            &[&event.organization_id, &event.node_id],
        )
        .await
        .map_err(storage("initialize node event cursor"))?;
        let cursor: i64 = tx
            .query_one(
                "SELECT contiguous_sequence FROM command_node_event_cursors WHERE organization_id=$1 AND node_id=$2 FOR UPDATE",
                &[&event.organization_id, &event.node_id],
            )
            .await
            .map_err(storage("lock node event cursor"))?
            .get(0);

        let by_sequence = tx
            .query_opt(
                "SELECT event_id,method,payload_sha256 FROM command_node_events WHERE organization_id=$1 AND node_id=$2 AND sequence=$3",
                &[&event.organization_id, &event.node_id, &event.sequence],
            )
            .await
            .map_err(storage("check node event sequence"))?;
        if let Some(row) = by_sequence {
            let previous_id: String = row.get(0);
            let previous_method: String = row.get(1);
            let previous_digest: String = row.get(2);
            if previous_id == event.event_id
                && previous_method == event.method
                && previous_digest == event.payload_digest
            {
                let mut contiguous = cursor;
                loop {
                    let next = contiguous.saturating_add(1);
                    let present: bool = tx
                        .query_one(
                            "SELECT EXISTS (SELECT 1 FROM command_node_events WHERE organization_id=$1 AND node_id=$2 AND sequence=$3)",
                            &[&event.organization_id, &event.node_id, &next],
                        )
                        .await
                        .map_err(storage("advance contiguous duplicate node event"))?
                        .get(0);
                    if !present {
                        break;
                    }
                    contiguous = next;
                }
                if contiguous > cursor {
                    tx.execute(
                        "UPDATE command_node_event_cursors SET contiguous_sequence=$3,updated_at=now() WHERE organization_id=$1 AND node_id=$2",
                        &[&event.organization_id, &event.node_id, &contiguous],
                    )
                    .await
                    .map_err(storage("save contiguous duplicate node event cursor"))?;
                }
                tx.commit()
                    .await
                    .map_err(storage("commit duplicate node event"))?;
                return Ok(NodeEventReceipt {
                    contiguous_sequence: contiguous,
                    duplicate: true,
                });
            }
            return Err(Error::conflict(
                "event_identity_conflict",
                "node event sequence was reused with different content",
            ));
        }
        let by_id = tx
            .query_opt(
                "SELECT sequence FROM command_node_events WHERE organization_id=$1 AND node_id=$2 AND event_id=$3",
                &[&event.organization_id, &event.node_id, &event.event_id],
            )
            .await
            .map_err(storage("check node event ID"))?;
        if by_id.is_some() {
            return Err(Error::conflict(
                "event_identity_conflict",
                "node event ID was reused at a different sequence",
            ));
        }
        // A cursor seeded by migration can cover old rows whose payloads were
        // not retained. New rows are always checked by both unique identities.
        if event.sequence <= cursor {
            tx.commit()
                .await
                .map_err(storage("commit previously acknowledged node event"))?;
            return Ok(NodeEventReceipt {
                contiguous_sequence: cursor,
                duplicate: true,
            });
        }
        if require_contiguous && event.sequence != cursor.saturating_add(1) {
            return Err(Error::conflict(
                "event_sequence_gap",
                format!(
                    "expected node event sequence {}, received {}",
                    cursor + 1,
                    event.sequence
                ),
            ));
        }
        tx.execute(
            "INSERT INTO command_node_events (organization_id,node_id,sequence,event_id,method,payload_sha256) VALUES ($1,$2,$3,$4,$5,$6)",
            &[&event.organization_id, &event.node_id, &event.sequence, &event.event_id, &event.method, &event.payload_digest],
        )
        .await
        .map_err(storage("persist node event"))?;

        if let Some(projection) = projection {
            let last_projected: i64 = tx
                .query_opt(
                    "SELECT sequence FROM office_event_cursors WHERE organization_id=$1 AND node_id=$2",
                    &[&event.organization_id, &event.node_id],
                )
                .await
                .map_err(storage("read Office node cursor"))?
                .map(|row| row.get(0))
                .unwrap_or(0);
            // Legacy peers may report a later sequence before an earlier one.
            // Keep the old projection semantics while retaining the raw event.
            if projection.sequence > last_projected {
                append_event(&tx, projection).await?;
            }
        }

        let mut contiguous = cursor;
        loop {
            let next = contiguous.saturating_add(1);
            let present: bool = tx
                .query_one(
                    "SELECT EXISTS (SELECT 1 FROM command_node_events WHERE organization_id=$1 AND node_id=$2 AND sequence=$3)",
                    &[&event.organization_id, &event.node_id, &next],
                )
                .await
                .map_err(storage("advance contiguous node event cursor"))?
                .get(0);
            if !present {
                break;
            }
            contiguous = next;
        }
        let verified: i64 = tx
            .query_one(
                "SELECT COALESCE(
                    (SELECT first_gap.ordinal - 1
                     FROM (
                         SELECT sequence, row_number() OVER (ORDER BY sequence) AS ordinal
                         FROM command_node_events
                         WHERE organization_id=$1 AND node_id=$2
                     ) first_gap
                     WHERE first_gap.sequence <> first_gap.ordinal
                     ORDER BY first_gap.ordinal
                     LIMIT 1),
                    (SELECT COALESCE(MAX(sequence), 0)
                     FROM command_node_events
                     WHERE organization_id=$1 AND node_id=$2))",
                &[&event.organization_id, &event.node_id],
            )
            .await
            .map_err(storage("derive verified node event prefix"))?
            .get(0);
        tx.execute(
            "UPDATE command_node_event_cursors
             SET contiguous_sequence=$3,
                 verified_sequence=$4,
                 history_gap_through_sequence=CASE
                     WHEN history_gap_through_sequence IS NOT NULL AND $4 >= history_gap_through_sequence THEN NULL
                     ELSE history_gap_through_sequence
                 END,
                 updated_at=now()
             WHERE organization_id=$1 AND node_id=$2",
            &[&event.organization_id, &event.node_id, &contiguous, &verified],
        )
        .await
        .map_err(storage("save contiguous node event cursor"))?;
        tx.commit()
            .await
            .map_err(storage("commit node event transaction"))?;
        Ok(NodeEventReceipt {
            contiguous_sequence: contiguous,
            duplicate: false,
        })
    }

    async fn apply_node_checkpoint(
        &self,
        checkpoint: NodeCheckpoint,
    ) -> Result<CheckpointReceipt, Error> {
        let bytes = serde_json::to_vec(&checkpoint).map_err(|e| Error::Invalid(e.to_string()))?;
        let digest = hex::encode(Sha256::digest(bytes));
        let mut client = self.pool.get().await?;
        let tx = client
            .transaction()
            .await
            .map_err(storage("begin node checkpoint transaction"))?;
        tx.execute("INSERT INTO command_node_event_cursors (organization_id,node_id) VALUES ($1,$2) ON CONFLICT DO NOTHING",
            &[&checkpoint.organization_id,&checkpoint.node_id]).await.map_err(storage("initialize checkpoint cursor"))?;
        let cursor: i64 = tx.query_one("SELECT contiguous_sequence FROM command_node_event_cursors WHERE organization_id=$1 AND node_id=$2 FOR UPDATE",
            &[&checkpoint.organization_id,&checkpoint.node_id]).await.map_err(storage("lock checkpoint cursor"))?.get(0);
        let prior = tx.query_opt("SELECT checkpoint_id,high_water_sequence,content_sha256 FROM command_node_checkpoints WHERE organization_id=$1 AND node_id=$2 FOR UPDATE",
            &[&checkpoint.organization_id,&checkpoint.node_id]).await.map_err(storage("read checkpoint identity"))?;
        if let Some(row) = prior {
            let id: String = row.get(0);
            let high: i64 = row.get(1);
            let previous_digest: String = row.get(2);
            if id == checkpoint.checkpoint_id {
                if high == checkpoint.high_water_sequence && previous_digest == digest {
                    tx.commit()
                        .await
                        .map_err(storage("commit checkpoint retry"))?;
                    return Ok(CheckpointReceipt {
                        contiguous_sequence: high,
                        duplicate: true,
                    });
                }
                return Err(Error::conflict(
                    "checkpoint_identity_conflict",
                    "checkpoint ID was reused with different content",
                ));
            }
        }
        if cursor != checkpoint.requested_after_sequence {
            return Err(Error::conflict(
                "checkpoint_cursor_conflict",
                "checkpoint starting cursor is stale",
            ));
        }
        tx.execute("DELETE FROM command_node_checkpoint_projections WHERE organization_id=$1 AND node_id=$2",
            &[&checkpoint.organization_id,&checkpoint.node_id]).await.map_err(storage("replace checkpoint projections"))?;
        for entry in &checkpoint.entries {
            tx.execute("INSERT INTO command_node_checkpoint_projections (organization_id,node_id,projection_type,entry_id,state,removed_at_sequence,run_id,checkpoint_id) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
                &[&checkpoint.organization_id,&checkpoint.node_id,&entry.projection.as_str(),&entry.entry_id,&entry.state.as_ref().map(Json),&entry.removed_at_sequence,&entry.run_id,&checkpoint.checkpoint_id])
                .await.map_err(storage("persist checkpoint projection"))?;
        }
        tx.execute("INSERT INTO command_node_checkpoints (organization_id,node_id,checkpoint_id,snapshot_id,requested_after_sequence,high_water_sequence,content_sha256) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (organization_id,node_id) DO UPDATE SET checkpoint_id=EXCLUDED.checkpoint_id,snapshot_id=EXCLUDED.snapshot_id,requested_after_sequence=EXCLUDED.requested_after_sequence,high_water_sequence=EXCLUDED.high_water_sequence,content_sha256=EXCLUDED.content_sha256,applied_at=now(),acknowledged_at=NULL",
            &[&checkpoint.organization_id,&checkpoint.node_id,&checkpoint.checkpoint_id,&checkpoint.snapshot_id,&checkpoint.requested_after_sequence,&checkpoint.high_water_sequence,&digest]).await.map_err(storage("persist checkpoint identity"))?;
        if checkpoint.high_water_sequence > checkpoint.requested_after_sequence {
            tx.execute("INSERT INTO command_node_history_gaps (organization_id,node_id,checkpoint_id,from_sequence,through_sequence) VALUES ($1,$2,$3,$4,$5)",
                &[&checkpoint.organization_id,&checkpoint.node_id,&checkpoint.checkpoint_id,&(checkpoint.requested_after_sequence+1),&checkpoint.high_water_sequence]).await.map_err(storage("record checkpoint history gap"))?;
        }
        tx.execute("UPDATE command_node_event_cursors SET contiguous_sequence=$3,verified_sequence=$3,history_gap_through_sequence=NULL,updated_at=now() WHERE organization_id=$1 AND node_id=$2",
            &[&checkpoint.organization_id,&checkpoint.node_id,&checkpoint.high_water_sequence]).await.map_err(storage("advance checkpoint cursor"))?;
        tx.commit()
            .await
            .map_err(storage("commit node checkpoint"))?;
        Ok(CheckpointReceipt {
            contiguous_sequence: checkpoint.high_water_sequence,
            duplicate: false,
        })
    }

    async fn node_event_cursor(&self, organization_id: &str, node_id: &str) -> Result<i64, Error> {
        let client = self.pool.get().await?;
        Ok(client
            .query_opt(
                "SELECT contiguous_sequence FROM command_node_event_cursors WHERE organization_id=$1 AND node_id=$2",
                &[&organization_id, &node_id],
            )
            .await
            .map_err(storage("read contiguous node event cursor"))?
            .map(|row| row.get(0))
            .unwrap_or(0))
    }

    async fn node_event_history_gap(
        &self,
        organization_id: &str,
        node_id: &str,
    ) -> Result<Option<i64>, Error> {
        let client = self.pool.get().await?;
        Ok(client
            .query_one(
                "SELECT CASE WHEN EXISTS (SELECT 1 FROM command_node_history_gaps WHERE organization_id=$1 AND node_id=$2)
                                  OR EXISTS (SELECT 1 FROM command_node_event_cursors WHERE organization_id=$1 AND node_id=$2 AND history_gap_through_sequence IS NOT NULL)
                            THEN GREATEST(
                                COALESCE((SELECT MAX(through_sequence) FROM command_node_history_gaps WHERE organization_id=$1 AND node_id=$2), 0),
                                COALESCE((SELECT history_gap_through_sequence FROM command_node_event_cursors WHERE organization_id=$1 AND node_id=$2), 0)
                            )
                            ELSE NULL END",
                &[&organization_id, &node_id],
            )
            .await
            .map_err(storage("read node event history gap"))?
            .get(0))
    }

    async fn node_checkpoint_gap(
        &self,
        organization_id: &str,
        node_id: &str,
    ) -> Result<Option<(i64, i64)>, Error> {
        let client = self.pool.get().await?;
        Ok(client
            .query_opt(
                "SELECT from_sequence, through_sequence FROM command_node_history_gaps
                  WHERE organization_id=$1 AND node_id=$2
                  ORDER BY through_sequence DESC LIMIT 1",
                &[&organization_id, &node_id],
            )
            .await
            .map_err(storage("read node checkpoint gap"))?
            .map(|row| (row.get(0), row.get(1))))
    }

    async fn pending_checkpoint_ack(
        &self,
        organization_id: &str,
        node_id: &str,
    ) -> Result<Option<PendingCheckpointAck>, Error> {
        let client = self.pool.get().await?;
        Ok(client
            .query_opt(
                "SELECT checkpoint_id, requested_after_sequence, high_water_sequence
                   FROM command_node_checkpoints
                  WHERE organization_id=$1 AND node_id=$2 AND acknowledged_at IS NULL",
                &[&organization_id, &node_id],
            )
            .await
            .map_err(storage("read pending checkpoint acknowledgement"))?
            .map(|row| PendingCheckpointAck {
                checkpoint_id: row.get(0),
                requested_after_sequence: row.get(1),
                high_water_sequence: row.get(2),
            }))
    }

    async fn mark_checkpoint_acknowledged(
        &self,
        organization_id: &str,
        node_id: &str,
        checkpoint_id: &str,
    ) -> Result<(), Error> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE command_node_checkpoints SET acknowledged_at=now()
                  WHERE organization_id=$1 AND node_id=$2 AND checkpoint_id=$3
                    AND acknowledged_at IS NULL",
                &[&organization_id, &node_id, &checkpoint_id],
            )
            .await
            .map_err(storage("record checkpoint acknowledgement"))?;
        Ok(())
    }

    async fn aggregate_facts(
        &self,
        organization_id: &str,
        query: &aggregates::Query,
    ) -> Result<aggregates::Facts, Error> {
        let client = self.pool.get().await?;
        let (from, to) = (query.from, query.to);
        let runs = client
            .query(
                "SELECT fact FROM office_run_facts WHERE organization_id=$1 AND started_at >= $2 AND started_at < $3",
                &[&organization_id, &from, &to],
            )
            .await
            .map_err(storage("read run facts"))?
            .into_iter()
            .map(|row| row.get::<_, Json<aggregates::RunFact>>(0).0)
            .collect();
        let incidents = client
            .query(
                "SELECT incident FROM office_incidents WHERE organization_id=$1 AND opened_at < $3 AND (resolved_at IS NULL OR resolved_at >= $2)",
                &[&organization_id, &from, &to],
            )
            .await
            .map_err(storage("read incidents"))?
            .into_iter()
            .map(|row| row.get::<_, Json<aggregates::Incident>>(0).0)
            .collect();
        let freshness = client
            .query_one(
                "SELECT (SELECT max(received_at) FROM office_events WHERE organization_id=$1),
                        ARRAY(SELECT DISTINCT node_id FROM command_node_history_gaps WHERE organization_id=$1
                              UNION SELECT node_id FROM command_node_event_cursors WHERE organization_id=$1 AND history_gap_through_sequence IS NOT NULL)",
                &[&organization_id],
            )
            .await
            .map_err(storage("read aggregate freshness"))?;
        Ok(aggregates::Facts {
            runs,
            incidents,
            last_event_received_at: freshness
                .get::<_, Option<chrono::DateTime<chrono::Utc>>>(0)
                .map(aggregates::format),
            nodes_with_history_gaps: freshness.get(1),
        })
    }

    async fn events(&self, organization_id: &str, replay: &Replay) -> Result<Vec<Logged>, Error> {
        let client = self.pool.get().await?;
        let run_activity = match (
            &replay.run_id,
            replay.event_type.as_deref(),
            replay.since,
            replay.until,
        ) {
            (Some(run_id), Some("execution.activity"), None, None) => Some(run_id),
            _ => None,
        };
        let rows = if let Some(run_id) = run_activity {
            client
                .query(
                    RUN_ACTIVITY_SQL,
                    &[&organization_id, run_id, &replay.after, &replay.limit],
                )
                .await
                .map_err(storage("replay run activity"))?
        } else {
            client
                .query(
                    "SELECT ingest_id, payload FROM office_events
                 WHERE organization_id = $1 AND ingest_id > $2
                   AND ($3::timestamptz IS NULL OR received_at >= $3)
                   AND ($4::timestamptz IS NULL OR received_at < $4)
                   AND ($6::text IS NULL OR payload->>'runId' = $6)
                   AND ($7::text IS NULL OR payload->>'eventType' = $7)
                 ORDER BY ingest_id LIMIT $5",
                    &[
                        &organization_id,
                        &replay.after,
                        &replay.since,
                        &replay.until,
                        &replay.limit,
                        &replay.run_id,
                        &replay.event_type,
                    ],
                )
                .await
                .map_err(storage("replay office events"))?
        };
        Ok(rows
            .iter()
            .map(|row| Logged {
                cursor: row.get(0),
                event: row.get::<_, Json<Event>>(1).0,
            })
            .collect())
    }

    async fn resolve_approval(
        &self,
        approval_id: &str,
        request: ResolutionRequest,
    ) -> Result<ResolutionResponse, Error> {
        validate_resolution(&request)?;
        let org = &request.organization_id;
        let mut client = self.pool.get().await?;
        let tx = client
            .transaction()
            .await
            .map_err(storage("begin approval transaction"))?;
        let Json(mut projection): Json<Projection> = tx
            .query_opt(
                "SELECT payload FROM office_projections WHERE organization_id=$1 FOR UPDATE",
                &[org],
            )
            .await
            .map_err(storage("lock approval projection"))?
            .ok_or_else(|| Error::conflict("not_found", "approval not found"))?
            .get(0);
        let state = tx
            .query_opt(
                "SELECT status,payload FROM office_approval_state WHERE organization_id=$1 AND approval_id=$2 FOR UPDATE",
                &[org, &approval_id],
            )
            .await
            .map_err(storage("lock approval state"))?
            .ok_or_else(|| Error::conflict("not_found", "approval not found"))?;
        let status: String = state.get(0);
        let Json(mut approval): Json<Value> = state.get(1);
        let previous = tx
            .query_opt(
                "SELECT response FROM office_approval_idempotency WHERE organization_id=$1 AND approval_id=$2 AND idempotency_key=$3",
                &[org, &approval_id, &request.idempotency_key],
            )
            .await
            .map_err(storage("read approval idempotency record"))?;
        if let Some(row) = previous {
            let Json(mut response): Json<ResolutionResponse> = row.get(0);
            response.idempotent_replay = true;
            tx.commit()
                .await
                .map_err(storage("finish approval replay"))?;
            return Ok(response);
        }
        if status != "pending" {
            return Err(Error::conflict(
                "already_decided",
                "approval already decided",
            ));
        }
        let response = ResolutionResponse {
            ok: true,
            organization_id: org.clone(),
            approval_id: approval_id.to_string(),
            decision: request.decision.clone(),
            idempotency_key: request.idempotency_key.clone(),
            idempotent_replay: false,
        };
        tx.execute(
            "INSERT INTO office_approval_idempotency (organization_id,approval_id,idempotency_key,response) VALUES ($1,$2,$3,$4)",
            &[org, &approval_id, &request.idempotency_key, &Json(&response)],
        )
        .await
        .map_err(storage("persist approval idempotency response"))?;
        let decision = json!({"decision": request.decision, "reason": request.reason, "idempotencyKey": request.idempotency_key});
        tx.execute(
            "UPDATE office_approval_state SET status=$3, decision=$4, updated_at=now() WHERE organization_id=$1 AND approval_id=$2",
            &[org, &approval_id, &request.decision, &Json(&decision)],
        )
        .await
        .map_err(storage("persist approval decision"))?;
        let command_sequence: i64 = tx
            .query_opt(
                "SELECT sequence FROM office_event_cursors WHERE organization_id=$1 AND node_id='command' FOR UPDATE",
                &[org],
            )
            .await
            .map_err(storage("read command event cursor"))?
            .map(|row| row.get(0))
            .unwrap_or(0)
            + 1;
        let identity =
            Sha256::digest(format!("{org}\0{approval_id}\0{}", request.idempotency_key).as_bytes());
        let now = now_rfc3339();
        let text = |key: &str| {
            approval
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        let correlation_id = Some(text("correlationId"))
            .filter(|c| !c.is_empty())
            .unwrap_or_else(|| approval_id.to_string());
        let resolution = Event {
            event_id: format!("approval-resolved-{}", hex::encode(identity)),
            event_type: "approval.resolved".into(),
            organization_id: org.clone(),
            node_id: "command".into(),
            run_id: text("runId"),
            occurred_at: now.clone(),
            received_at: now,
            sequence: command_sequence,
            correlation_id,
            actor: request.actor.clone(),
            definition_version: projection.definition_version.clone(),
            data: Some(super::resolution_data(approval_id, &request)),
            ..Event::default()
        };
        apply_projection_event(&mut projection, &resolution)?;
        tx.execute(
            "INSERT INTO office_events (organization_id,event_id,node_id,sequence,payload) VALUES ($1,$2,$3,$4,$5)",
            &[org, &resolution.event_id, &resolution.node_id, &resolution.sequence, &Json(&resolution)],
        )
        .await
        .map_err(storage("append approval resolution event"))?;
        enqueue(&tx, &resolution).await?;
        tx.execute(
            "INSERT INTO office_event_cursors (organization_id,node_id,sequence,last_event_id) VALUES ($1,$2,$3,$4) ON CONFLICT (organization_id,node_id) DO UPDATE SET sequence=EXCLUDED.sequence,last_event_id=EXCLUDED.last_event_id,updated_at=now()",
            &[org, &resolution.node_id, &resolution.sequence, &resolution.event_id],
        )
        .await
        .map_err(storage("advance approval event cursor"))?;
        if let Some(object) = approval.as_object_mut() {
            object.insert("status".into(), Value::String(request.decision.clone()));
            if let Some(channel) = &request.channel {
                object.insert("decidedThrough".into(), channel.clone());
            }
        }
        tx.execute(
            "UPDATE office_approval_state SET payload=$3 WHERE organization_id=$1 AND approval_id=$2",
            &[org, &approval_id, &Json(&approval)],
        )
        .await
        .map_err(storage("update approval payload"))?;
        save_projection(&tx, &projection).await?;
        tx.commit()
            .await
            .map_err(storage("commit approval decision"))?;
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_comes_from_pgpassword_when_the_url_has_none() {
        let mut config =
            tokio_postgres::Config::from_str("postgres://agentux@db:5432/agentux").unwrap();
        with_env_password(&mut config, Some("secret".into()));
        assert_eq!(config.get_password(), Some(&b"secret"[..]));

        let mut config =
            tokio_postgres::Config::from_str("postgres://agentux:inline@db/agentux").unwrap();
        with_env_password(&mut config, Some("secret".into()));
        assert_eq!(config.get_password(), Some(&b"inline"[..]));

        let mut config = tokio_postgres::Config::from_str("postgres://agentux@db/agentux").unwrap();
        with_env_password(&mut config, Some(String::new()));
        assert_eq!(config.get_password(), None);
    }
}
