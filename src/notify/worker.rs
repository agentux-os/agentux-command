//! Moves notifications from the event log to the channels (PostgreSQL).
//!
//! 1. The log's transaction puts every event a route may send into
//!    `notification_inbox` ([`enqueue`]), so none is lost to a crash.
//! 2. [`Worker::route`] reads the organization's published definition and
//!    turns each inbox event into one delivery per channel its routes name,
//!    scheduled for quiet hours and digests. An approval request's delivery
//!    carries freshly minted action links.
//! 3. [`Worker::send`] sends what is due, one message per delivery or per
//!    digest, at least once: a delivery is claimed with a lease, marked sent
//!    after the channel took it, and retried with a backoff (5 s doubling to
//!    10 min) for a day before it is given up.
//!
//! A node that goes offline is noticed by [`Worker::watch_presence`], which
//! puts a `node.offline` event in the inbox.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use deadpool_postgres::Pool;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio_postgres::types::Json;

use super::channels::Sender;
use super::{Action, Config, EVENTS, Notice, approval_of, links, notice_of};
use crate::definitions;
use crate::office::Event;

/// How long a claimed delivery is left to its sender before another try.
const LEASE_SECONDS: i64 = 300;
/// How long a delivery is retried.
const GIVE_UP_AFTER_HOURS: i64 = 24;
/// One router at a time per schema, as for the event outbox.
const ADVISORY_LOCK: i32 = 842_123;

/// Puts `event` in the notification inbox, in the transaction that logs it,
/// when a route may send its kind.
pub async fn enqueue(
    tx: &tokio_postgres::Transaction<'_>,
    event: &Event,
) -> Result<(), crate::office::Error> {
    if !EVENTS.contains(&event.event_type.as_str()) {
        return Ok(());
    }
    tx.execute(
        "INSERT INTO notification_inbox (organization_id,event_id,event) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
        &[&event.organization_id, &event.event_id, &Json(event)],
    )
    .await
    .map_err(|e| crate::office::Error::Storage(format!("queue notification: {e}")))?;
    Ok(())
}

/// A node as the presence watch sees it.
#[derive(Debug, Clone, PartialEq)]
pub struct Presence {
    pub organization_id: String,
    pub node_id: String,
    /// `online`, `degraded` or `offline`.
    pub presence: String,
    pub last_seen_at: String,
}

pub type PresenceSource = Arc<dyn Fn(DateTime<Utc>) -> Vec<Presence> + Send + Sync>;

pub struct Worker {
    pool: Pool,
    definitions: Arc<dyn definitions::Store>,
    sender: Arc<dyn Sender>,
    public_url: String,
    presence: PresenceSource,
}

fn id_of(parts: &[&str]) -> String {
    hex::encode(&Sha256::digest(parts.join("\0").as_bytes())[..20])
}

fn backoff(attempts: i32) -> Duration {
    let seconds = 5_i64.saturating_mul(1 << attempts.clamp(0, 20));
    Duration::seconds(seconds.min(600))
}

impl Worker {
    pub fn new(
        pool: Pool,
        definitions: Arc<dyn definitions::Store>,
        sender: Arc<dyn Sender>,
        public_url: &str,
        presence: PresenceSource,
    ) -> Self {
        Self {
            pool,
            definitions,
            sender,
            public_url: public_url.trim_end_matches('/').to_string(),
            presence,
        }
    }

    /// Runs [`Worker::tick`] every `every`, for the life of the process.
    pub fn spawn(self, every: StdDuration) {
        tokio::spawn(async move {
            loop {
                if let Err(e) = self.tick(Utc::now()).await {
                    eprintln!("agentux-command: notifications: {e}");
                }
                tokio::time::sleep(every).await;
            }
        });
    }

    /// One pass: presence, routing, sending.
    pub async fn tick(&self, now: DateTime<Utc>) -> Result<(), String> {
        let mut configs = HashMap::new();
        self.watch_presence(now).await?;
        self.route(now, &mut configs).await?;
        self.send(now, &mut configs).await
    }

    /// The organization's notification settings, from its published
    /// definition, once per pass.
    async fn config(
        &self,
        configs: &mut HashMap<String, Option<Config>>,
        organization_id: &str,
    ) -> Option<Config> {
        if let Some(config) = configs.get(organization_id) {
            return config.clone();
        }
        let published = self
            .definitions
            .list(organization_id)
            .await
            .ok()
            .and_then(|all| all.into_iter().find(|d| d.status == "published"));
        let config = match published {
            Some(definition) => self
                .definitions
                .get(organization_id, definition.definition_version)
                .await
                .ok()
                .and_then(|d| Config::of(&d.document).ok().flatten()),
            None => None,
        };
        configs.insert(organization_id.to_string(), config.clone());
        config
    }

    /// Notes each node's presence, and queues `node.offline` when one that
    /// was online or degraded is no longer heard.
    pub async fn watch_presence(&self, now: DateTime<Utc>) -> Result<(), String> {
        let nodes = (self.presence)(now);
        if nodes.is_empty() {
            return Ok(());
        }
        let mut client = self.pool.get().await.map_err(|e| e.to_string())?;
        let tx = client.transaction().await.map_err(|e| e.to_string())?;
        for node in nodes {
            if node.organization_id.is_empty() {
                continue;
            }
            let previous: Option<String> = tx
                .query_opt(
                    "SELECT presence FROM notification_node_presence WHERE organization_id=$1 AND node_id=$2 FOR UPDATE",
                    &[&node.organization_id, &node.node_id],
                )
                .await
                .map_err(|e| e.to_string())?
                .map(|row| row.get(0));
            if previous.as_deref() == Some(node.presence.as_str()) {
                continue;
            }
            tx.execute(
                "INSERT INTO notification_node_presence (organization_id,node_id,presence,changed_at) VALUES ($1,$2,$3,$4)
                 ON CONFLICT (organization_id,node_id) DO UPDATE SET presence=EXCLUDED.presence, changed_at=EXCLUDED.changed_at",
                &[&node.organization_id, &node.node_id, &node.presence, &now],
            )
            .await
            .map_err(|e| e.to_string())?;
            // The first sighting only records where the node stands.
            if node.presence == "offline" && previous.is_some() {
                let event = Event {
                    event_id: format!("node.offline:{}:{}", node.node_id, node.last_seen_at),
                    event_type: "node.offline".into(),
                    organization_id: node.organization_id.clone(),
                    node_id: node.node_id.clone(),
                    occurred_at: crate::office::aggregates::format(now),
                    received_at: crate::office::aggregates::format(now),
                    data: Some(json!({"lastSeenAt": node.last_seen_at})),
                    ..Event::default()
                };
                enqueue(&tx, &event).await.map_err(|e| e.to_string())?;
            }
        }
        tx.commit().await.map_err(|e| e.to_string())
    }

    /// Turns inbox events into deliveries.
    pub async fn route(
        &self,
        now: DateTime<Utc>,
        configs: &mut HashMap<String, Option<Config>>,
    ) -> Result<(), String> {
        let mut client = self.pool.get().await.map_err(|e| e.to_string())?;
        let tx = client.transaction().await.map_err(|e| e.to_string())?;
        let locked: bool = tx
            .query_one(
                "SELECT pg_try_advisory_xact_lock($1, hashtext(current_schema()))",
                &[&ADVISORY_LOCK],
            )
            .await
            .map_err(|e| e.to_string())?
            .get(0);
        if !locked {
            return Ok(());
        }
        let rows = tx
            .query(
                "SELECT organization_id,event_id,event FROM notification_inbox ORDER BY created_at LIMIT 100 FOR UPDATE SKIP LOCKED",
                &[],
            )
            .await
            .map_err(|e| e.to_string())?;
        for row in rows {
            let organization_id: String = row.get(0);
            let event_id: String = row.get(1);
            let Json(event): Json<Event> = row.get(2);
            if let Some(config) = self.config(configs, &organization_id).await
                && let Some(notice) = notice_of(&event, &self.public_url)
            {
                for (route, channel) in config.targets(&event.event_type) {
                    let delivery_id = id_of(&[&organization_id, &event_id, &channel.id]);
                    let (send_at, digest) = route.schedule(now);
                    let mut notice = notice.clone();
                    let mut minted = Vec::new();
                    if let Some(approval) = approval_of(&event)
                        && !self.public_url.is_empty()
                    {
                        for (label, decision) in [("Approve", "approved"), ("Reject", "rejected")] {
                            let link = links::mint();
                            notice.actions.push(Action {
                                label: label.into(),
                                url: format!(
                                    "{}/v1/approval-links/{}",
                                    self.public_url, link.token
                                ),
                            });
                            minted.push((link, decision, approval.clone()));
                        }
                    }
                    let inserted = tx
                        .execute(
                            "INSERT INTO notification_deliveries (delivery_id,organization_id,event_id,channel_id,route_id,digest_key,notice,send_at,next_attempt_at)
                             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8) ON CONFLICT (delivery_id) DO NOTHING",
                            &[&delivery_id, &organization_id, &event_id, &channel.id, &route.id, &digest, &Json(&notice), &send_at],
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                    if inserted == 1 {
                        for (link, decision, approval) in &minted {
                            links::store(
                                &tx,
                                link,
                                &organization_id,
                                approval,
                                decision,
                                &channel.id,
                                channel.kind.as_str(),
                                &delivery_id,
                                now,
                            )
                            .await
                            .map_err(|e| e.to_string())?;
                        }
                    }
                }
            }
            tx.execute(
                "DELETE FROM notification_inbox WHERE organization_id=$1 AND event_id=$2",
                &[&organization_id, &event_id],
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        tx.commit().await.map_err(|e| e.to_string())
    }

    /// Sends what is due.
    pub async fn send(
        &self,
        now: DateTime<Utc>,
        configs: &mut HashMap<String, Option<Config>>,
    ) -> Result<(), String> {
        struct Due {
            delivery_id: String,
            organization_id: String,
            channel_id: String,
            digest_key: Option<String>,
            notice: Notice,
            attempts: i32,
            created_at: DateTime<Utc>,
        }
        let mut client = self.pool.get().await.map_err(|e| e.to_string())?;
        let due: Vec<Due> = {
            let tx = client.transaction().await.map_err(|e| e.to_string())?;
            let rows = tx
                .query(
                    "SELECT delivery_id,organization_id,channel_id,digest_key,notice,attempts,created_at FROM notification_deliveries
                     WHERE sent_at IS NULL AND failed_at IS NULL AND next_attempt_at <= $1
                     ORDER BY send_at, created_at LIMIT 200 FOR UPDATE SKIP LOCKED",
                    &[&now],
                )
                .await
                .map_err(|e| e.to_string())?;
            let due: Vec<Due> = rows
                .iter()
                .map(|row| Due {
                    delivery_id: row.get(0),
                    organization_id: row.get(1),
                    channel_id: row.get(2),
                    digest_key: row.get(3),
                    notice: row.get::<_, Json<Notice>>(4).0,
                    attempts: row.get(5),
                    created_at: row.get(6),
                })
                .collect();
            let ids: Vec<&str> = due.iter().map(|d| d.delivery_id.as_str()).collect();
            tx.execute(
                "UPDATE notification_deliveries SET next_attempt_at=$2 WHERE delivery_id = ANY($1)",
                &[&ids, &(now + Duration::seconds(LEASE_SECONDS))],
            )
            .await
            .map_err(|e| e.to_string())?;
            tx.commit().await.map_err(|e| e.to_string())?;
            due
        };
        // One message per delivery, or per digest of a channel.
        let mut groups: Vec<((String, String, String), Vec<Due>)> = Vec::new();
        for item in due {
            let key = (
                item.organization_id.clone(),
                item.channel_id.clone(),
                item.digest_key
                    .clone()
                    .unwrap_or_else(|| item.delivery_id.clone()),
            );
            match groups.iter_mut().find(|(k, _)| *k == key) {
                Some((_, items)) => items.push(item),
                None => groups.push((key, vec![item])),
            }
        }
        for ((organization_id, channel_id, group), items) in groups {
            let ids: Vec<&str> = items.iter().map(|d| d.delivery_id.as_str()).collect();
            let channel = self
                .config(configs, &organization_id)
                .await
                .and_then(|c| c.channel(&channel_id).cloned());
            let result = match &channel {
                None => Err(format!(
                    "channel {channel_id} is no longer in the organization's published definition"
                )),
                Some(channel) => {
                    let delivery_id = if items.len() == 1 && items[0].digest_key.is_none() {
                        items[0].delivery_id.clone()
                    } else {
                        id_of(&[&organization_id, &channel_id, &group])
                    };
                    let notices: Vec<Notice> = items.iter().map(|d| d.notice.clone()).collect();
                    self.sender.send(channel, &delivery_id, &notices).await
                }
            };
            match result {
                Ok(()) => {
                    client
                        .execute(
                            "UPDATE notification_deliveries SET sent_at=$2, last_error=NULL, attempts=attempts+1 WHERE delivery_id = ANY($1)",
                            &[&ids, &now],
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                }
                Err(error) => {
                    eprintln!("agentux-command: notifications: {error}");
                    let attempts = items.iter().map(|d| d.attempts).max().unwrap_or(0) + 1;
                    let oldest = items.iter().map(|d| d.created_at).min().unwrap_or(now);
                    let give_up =
                        channel.is_none() || now - oldest > Duration::hours(GIVE_UP_AFTER_HOURS);
                    client
                        .execute(
                            "UPDATE notification_deliveries SET attempts=$2, last_error=$3, next_attempt_at=$4, failed_at=$5 WHERE delivery_id = ANY($1)",
                            &[
                                &ids,
                                &attempts,
                                &error,
                                &(now + backoff(attempts)),
                                &give_up.then_some(now),
                            ],
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_back_off_to_ten_minutes() {
        assert_eq!(backoff(0), Duration::seconds(5));
        assert_eq!(backoff(1), Duration::seconds(10));
        assert_eq!(backoff(6), Duration::seconds(320));
        assert_eq!(backoff(7), Duration::seconds(600));
        assert_eq!(backoff(40), Duration::seconds(600));
    }
}
