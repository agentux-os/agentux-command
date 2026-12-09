//! Notification channels (command#59): an organization's definition names
//! its channels (Slack, Microsoft Teams, e-mail, a signed webhook) and the
//! routes that decide which events reach which channel, with quiet hours
//! and digests. An approval request carries signed, single-use, expiring
//! action links; deciding through one signs the operator in and checks
//! their capability like a decision made in Office. See
//! `docs/notifications.md`.
//!
//! This module holds the configuration, the routing and what a message
//! says; [`channels`] sends, [`links`] keeps action links, and [`worker`]
//! moves events from the log to the channels.

pub mod channels;
pub mod links;
pub mod worker;

use std::collections::HashSet;

use chrono::{DateTime, Duration, NaiveTime, TimeZone, Timelike, Utc};
use chrono_tz::Tz;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::office::Event;

/// The events a route may name.
pub const EVENTS: &[&str] = &[
    "a2a.delegation.unresolved",
    "approval.requested",
    "mission.run.failed",
    "mission.run.step_failed",
    "node.alert",
    "node.offline",
];

/// The longest text of one field in a message.
const FIELD_LIMIT: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Slack,
    Teams,
    Email,
    Webhook,
}

impl Kind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "slack" => Some(Self::Slack),
            "teams" => Some(Self::Teams),
            "email" => Some(Self::Email),
            "webhook" => Some(Self::Webhook),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Slack => "slack",
            Self::Teams => "teams",
            Self::Email => "email",
            Self::Webhook => "webhook",
        }
    }
}

/// One channel of an organization.
#[derive(Debug, Clone, PartialEq)]
pub struct Channel {
    pub id: String,
    pub kind: Kind,
    /// The name of the channel's secret file: a webhook URL, or SMTP
    /// settings. The definition never holds the secret itself.
    pub secret: String,
    /// E-mail recipients.
    pub to: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Digest {
    Hourly,
    Daily,
}

/// When a route holds its messages: from `start` to `end`, local time.
#[derive(Debug, Clone, PartialEq)]
pub struct QuietHours {
    pub start: NaiveTime,
    pub end: NaiveTime,
    pub timezone: Tz,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Route {
    pub id: String,
    pub events: Vec<String>,
    pub channels: Vec<String>,
    pub quiet_hours: Option<QuietHours>,
    pub digest: Option<Digest>,
}

/// An organization's notification settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Config {
    pub channels: Vec<Channel>,
    pub routes: Vec<Route>,
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or_default()
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default()
}

/// A safe file name for a secret: letters, digits, `.`, `_` and `-`, not
/// starting with a dot.
pub fn safe_secret_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn email_address(address: &str) -> bool {
    address.len() <= 254 && address.parse::<lettre::Address>().is_ok()
}

fn parse_time(s: &str) -> Option<NaiveTime> {
    NaiveTime::parse_from_str(s, "%H:%M").ok()
}

/// The problems of a definition's `notifications` section, if it has one.
pub fn problems(document: &Value) -> Vec<String> {
    match Config::of(document) {
        Ok(_) => Vec::new(),
        Err(problems) => problems,
    }
}

impl Config {
    /// The settings of a definition document; `Ok(None)` when it has no
    /// `notifications` section.
    pub fn of(document: &Value) -> Result<Option<Config>, Vec<String>> {
        let Some(section) = document.get("notifications") else {
            return Ok(None);
        };
        let mut problems = Vec::new();
        let Some(object) = section.as_object() else {
            return Err(vec!["notifications must be an object".into()]);
        };
        for key in object.keys() {
            if !matches!(key.as_str(), "channels" | "routes") {
                problems.push(format!("notifications: unknown field {key:?}"));
            }
        }
        let mut config = Config::default();
        let mut ids = HashSet::new();
        for (i, channel) in list(section, "channels").iter().enumerate() {
            let id = text(channel, "id");
            let at = if id.is_empty() {
                format!("notifications.channels[{i}]")
            } else {
                format!("notification channel {id:?}")
            };
            if id.is_empty() {
                problems.push(format!("{at} has no id"));
            } else if !ids.insert(id.to_string()) {
                problems.push(format!("{at} appears twice"));
            }
            if let Some(fields) = channel.as_object() {
                for key in fields.keys() {
                    if !matches!(key.as_str(), "id" | "kind" | "secret" | "to") {
                        problems.push(format!("{at}: unknown field {key:?}"));
                    }
                }
            }
            let Some(kind) = Kind::parse(text(channel, "kind")) else {
                problems.push(format!("{at}: kind must be slack, teams, email or webhook"));
                continue;
            };
            let secret = text(channel, "secret");
            if !safe_secret_name(secret) {
                problems.push(format!(
                    "{at}: secret must name the channel's secret file (letters, digits, '.', '_' and '-'); never the secret itself"
                ));
            }
            let to: Vec<String> = list(channel, "to")
                .iter()
                .map(|v| v.as_str().unwrap_or_default().to_string())
                .collect();
            match kind {
                Kind::Email if to.is_empty() => {
                    problems.push(format!("{at}: an e-mail channel needs recipients in to"))
                }
                Kind::Email => {
                    for address in &to {
                        if !email_address(address) {
                            problems.push(format!("{at}: {address:?} is not an e-mail address"));
                        }
                    }
                }
                _ if channel.get("to").is_some() => {
                    problems.push(format!("{at}: only e-mail channels have recipients"))
                }
                _ => {}
            }
            config.channels.push(Channel {
                id: id.to_string(),
                kind,
                secret: secret.to_string(),
                to,
            });
        }
        let mut route_ids = HashSet::new();
        for (i, route) in list(section, "routes").iter().enumerate() {
            let id = match text(route, "id") {
                "" => format!("route-{i}"),
                id => id.to_string(),
            };
            let at = format!("notification route {id:?}");
            if !route_ids.insert(id.clone()) {
                problems.push(format!("{at} appears twice"));
            }
            if let Some(fields) = route.as_object() {
                for key in fields.keys() {
                    if !matches!(
                        key.as_str(),
                        "id" | "events" | "channels" | "quiet_hours" | "digest"
                    ) {
                        problems.push(format!("{at}: unknown field {key:?}"));
                    }
                }
            }
            let events: Vec<String> = list(route, "events")
                .iter()
                .map(|v| v.as_str().unwrap_or_default().to_string())
                .collect();
            if events.is_empty() {
                problems.push(format!("{at}: events is required"));
            }
            for event in &events {
                if !EVENTS.contains(&event.as_str()) {
                    problems.push(format!(
                        "{at}: {event:?} is not one of {}",
                        EVENTS.join(", ")
                    ));
                }
            }
            let channels: Vec<String> = list(route, "channels")
                .iter()
                .map(|v| v.as_str().unwrap_or_default().to_string())
                .collect();
            if channels.is_empty() {
                problems.push(format!("{at}: channels is required"));
            }
            for channel in &channels {
                if !ids.contains(channel) {
                    problems.push(format!(
                        "{at}: channel {channel:?} is not in notifications.channels"
                    ));
                }
            }
            let quiet_hours = match route.get("quiet_hours") {
                None => None,
                Some(quiet) => {
                    let start = parse_time(text(quiet, "start"));
                    let end = parse_time(text(quiet, "end"));
                    let timezone = text(quiet, "timezone").parse::<Tz>().ok();
                    match (start, end, timezone) {
                        (Some(start), Some(end), Some(timezone)) if start != end => {
                            Some(QuietHours {
                                start,
                                end,
                                timezone,
                            })
                        }
                        _ => {
                            problems.push(format!(
                                "{at}: quiet_hours needs start and end (HH:MM, different) and an IANA timezone"
                            ));
                            None
                        }
                    }
                }
            };
            let digest = match route.get("digest").map(|d| d.as_str().unwrap_or_default()) {
                None => None,
                Some("hourly") => Some(Digest::Hourly),
                Some("daily") => Some(Digest::Daily),
                Some(_) => {
                    problems.push(format!("{at}: digest must be hourly or daily"));
                    None
                }
            };
            if route.get("digest").is_some() && events.iter().any(|e| e == "approval.requested") {
                problems.push(format!(
                    "{at}: approval requests are sent one by one, never in a digest"
                ));
            }
            config.routes.push(Route {
                id,
                events,
                channels,
                quiet_hours,
                digest,
            });
        }
        if problems.is_empty() {
            Ok(Some(config))
        } else {
            Err(problems)
        }
    }

    pub fn channel(&self, id: &str) -> Option<&Channel> {
        self.channels.iter().find(|c| c.id == id)
    }

    /// Each (route, channel) an event of `event_type` goes to, once per
    /// channel: the first route that names a channel decides its timing.
    pub fn targets(&self, event_type: &str) -> Vec<(&Route, &Channel)> {
        let mut seen = HashSet::new();
        let mut targets = Vec::new();
        for route in &self.routes {
            if !route.events.iter().any(|e| e == event_type) {
                continue;
            }
            for id in &route.channels {
                if let Some(channel) = self.channel(id)
                    && seen.insert(id.clone())
                {
                    targets.push((route, channel));
                }
            }
        }
        targets
    }
}

impl QuietHours {
    /// Whether `at` falls in the quiet hours.
    pub fn contains(&self, at: DateTime<Utc>) -> bool {
        let local = at.with_timezone(&self.timezone).time();
        if self.start < self.end {
            local >= self.start && local < self.end
        } else {
            local >= self.start || local < self.end
        }
    }

    /// The first moment at or after `at` outside the quiet hours.
    pub fn after(&self, at: DateTime<Utc>) -> DateTime<Utc> {
        if !self.contains(at) {
            return at;
        }
        let local = at.with_timezone(&self.timezone);
        let mut day = local.date_naive();
        if self.start > self.end && local.time() >= self.start {
            day = day.succ_opt().unwrap_or(day);
        }
        // A clock change can skip the end time: take the next one that
        // exists.
        for minutes in 0..=120 {
            let end = self.end + Duration::minutes(minutes);
            if let Some(end) = self
                .timezone
                .from_local_datetime(&day.and_time(end))
                .earliest()
            {
                return end.with_timezone(&Utc);
            }
        }
        at + Duration::hours(1)
    }
}

impl Route {
    /// When a message of this route, raised at `now`, is sent, and the
    /// digest it joins (`None`: on its own).
    pub fn schedule(&self, now: DateTime<Utc>) -> (DateTime<Utc>, Option<String>) {
        let quiet = |at| match &self.quiet_hours {
            Some(quiet) => quiet.after(at),
            None => at,
        };
        let Some(digest) = self.digest else {
            return (quiet(now), None);
        };
        let hour = now
            .with_minute(0)
            .and_then(|t| t.with_second(0))
            .and_then(|t| t.with_nanosecond(0))
            .unwrap_or(now);
        let next = match digest {
            Digest::Hourly => hour + Duration::hours(1),
            Digest::Daily => hour - Duration::hours(i64::from(hour.hour())) + Duration::days(1),
        };
        let at = quiet(next);
        (at, Some(format!("{}@{}", self.id, at.timestamp())))
    }
}

/// A link a message offers, such as deciding an approval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Action {
    pub label: String,
    pub url: String,
}

/// What one message says: only what is needed to act, and a link to the
/// full context in Office.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Notice {
    pub organization_id: String,
    pub event_id: String,
    pub event_type: String,
    pub title: String,
    /// Label and value pairs.
    pub facts: Vec<(String, String)>,
    pub occurred_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub office_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<Action>,
}

fn clip(s: &str) -> String {
    let s = s.trim();
    if s.chars().count() <= FIELD_LIMIT {
        return s.to_string();
    }
    let mut clipped: String = s.chars().take(FIELD_LIMIT - 1).collect();
    clipped.push('…');
    clipped
}

/// The approval an `approval.requested` event asks for: its id.
pub fn approval_of(event: &Event) -> Option<String> {
    if event.event_type != "approval.requested" {
        return None;
    }
    let data = event.data.as_ref()?;
    Some(text(data, "id"))
        .filter(|id| !id.is_empty())
        .or_else(|| Some(text(data, "requestId")).filter(|id| !id.is_empty()))
        .map(str::to_string)
}

/// The message for `event`, without action links; `None` for an event no
/// route sends (an alert that resolved, for one). Only named, short fields
/// are taken from the event: never its detail, input or payload.
pub fn notice_of(event: &Event, public_url: &str) -> Option<Notice> {
    let data = event.data.clone().unwrap_or(Value::Null);
    let fact = |label: &str, value: &str| {
        (!value.trim().is_empty()).then(|| (label.to_string(), clip(value)))
    };
    let (title, facts): (String, Vec<Option<(String, String)>>) = match event.event_type.as_str() {
        "approval.requested" => {
            let action = match text(&data, "action") {
                "" => text(&data, "kind"),
                action => action,
            };
            let node = if event.node_id.starts_with("command") {
                ""
            } else {
                event.node_id.as_str()
            };
            (
                format!(
                    "Approval needed: {}",
                    clip(match text(&data, "title") {
                        "" => "a held step",
                        title => title,
                    })
                ),
                vec![
                    fact("Action", action),
                    fact("Mission", text(&data, "missionId")),
                    fact("Run", &event.run_id),
                    fact("Step", text(&data, "step")),
                    fact("Node", node),
                ],
            )
        }
        "mission.run.failed" | "mission.run.step_failed" => (
            if event.event_type == "mission.run.failed" {
                "Mission run failed".to_string()
            } else {
                "Mission step failed".to_string()
            },
            vec![
                fact("Mission", text(&data, "missionId")),
                fact("Run", &event.run_id),
                fact("Step", text(&data, "step")),
            ],
        ),
        "node.alert" => {
            let alert = data.get("alert")?;
            if text(alert, "kind") != "state" {
                return None;
            }
            let state = alert.get("alert")?;
            if text(state, "status") != "active" {
                return None;
            }
            (
                format!("Node alert: {}", clip(text(state, "summary"))),
                vec![
                    fact("Node", &event.node_id),
                    fact("Code", text(state, "code")),
                    fact("Since", text(state, "firstObservedAt")),
                ],
            )
        }
        "a2a.delegation.unresolved" => (
            "External agent did not confirm a cancelled task ended".to_string(),
            vec![
                fact("Mission", text(&data, "missionId")),
                fact("Run", &event.run_id),
                fact("Step", text(&data, "step")),
                fact("Peer", text(&data, "peerId")),
                fact("Remote task", text(&data, "remoteTaskId")),
            ],
        ),
        "node.offline" => (
            "Node offline".to_string(),
            vec![
                fact("Node", &event.node_id),
                fact("Last seen", text(&data, "lastSeenAt")),
            ],
        ),
        _ => return None,
    };
    let base = public_url.trim_end_matches('/');
    Some(Notice {
        organization_id: event.organization_id.clone(),
        event_id: event.event_id.clone(),
        event_type: event.event_type.clone(),
        title,
        facts: facts.into_iter().flatten().collect(),
        occurred_at: if event.occurred_at.is_empty() {
            event.received_at.clone()
        } else {
            event.occurred_at.clone()
        },
        office_url: (!base.is_empty()).then(|| format!("{base}/office/")),
        actions: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn document(notifications: Value) -> Value {
        json!({"notifications": notifications})
    }

    fn valid() -> Value {
        document(json!({
            "channels": [
                {"id": "ops-slack", "kind": "slack", "secret": "ops-slack"},
                {"id": "ops-teams", "kind": "teams", "secret": "ops-teams"},
                {"id": "leads", "kind": "email", "secret": "smtp", "to": ["lead@example.com"]},
                {"id": "pager", "kind": "webhook", "secret": "pager"}
            ],
            "routes": [
                {"id": "approvals", "events": ["approval.requested"], "channels": ["ops-slack", "leads"]},
                {"id": "failures", "events": ["mission.run.failed", "node.offline"], "channels": ["ops-teams", "ops-slack"],
                 "quiet_hours": {"start": "22:00", "end": "07:00", "timezone": "America/Sao_Paulo"}, "digest": "hourly"}
            ]
        }))
    }

    #[test]
    fn a_definition_without_notifications_has_none() {
        assert_eq!(Config::of(&json!({})), Ok(None));
    }

    #[test]
    fn channels_and_routes_validate() {
        let config = Config::of(&valid()).unwrap().unwrap();
        assert_eq!(config.channels.len(), 4);
        let targets: Vec<&str> = config
            .targets("approval.requested")
            .iter()
            .map(|(_, c)| c.id.as_str())
            .collect();
        assert_eq!(targets, ["ops-slack", "leads"]);
        let failures: Vec<&str> = config
            .targets("mission.run.failed")
            .iter()
            .map(|(_, c)| c.id.as_str())
            .collect();
        assert_eq!(failures, ["ops-teams", "ops-slack"]);
        assert!(config.targets("node.alert").is_empty());
    }

    #[test]
    fn mistakes_are_reported() {
        let problems = problems(&document(json!({
            "channels": [
                {"id": "a", "kind": "sms", "secret": "a"},
                {"id": "b", "kind": "slack", "secret": "https://hooks.slack.com/services/x"},
                {"id": "c", "kind": "email", "secret": "smtp"},
                {"id": "d", "kind": "email", "secret": "smtp", "to": ["not an address"]},
                {"id": "e", "kind": "teams", "secret": "t", "to": ["x@example.com"]},
                {"id": "e", "kind": "webhook", "secret": "../etc/passwd"}
            ],
            "routes": [
                {"events": ["approval.requested"], "channels": ["b"], "digest": "daily"},
                {"events": ["run.prompt"], "channels": ["nowhere"]},
                {"events": ["node.offline"], "channels": ["b"], "quiet_hours": {"start": "22:00", "end": "07:00", "timezone": "Mars/Olympus"}},
                {"events": [], "channels": []}
            ],
            "extra": true
        })));
        let all = problems.join("\n");
        for expected in [
            "kind must be slack, teams, email or webhook",
            "secret must name the channel's secret file",
            "needs recipients",
            "\"not an address\" is not an e-mail address",
            "only e-mail channels have recipients",
            "\"e\" appears twice",
            "never in a digest",
            "\"run.prompt\" is not one of",
            "\"nowhere\" is not in notifications.channels",
            "IANA timezone",
            "events is required",
            "channels is required",
            "unknown field \"extra\"",
        ] {
            assert!(all.contains(expected), "missing {expected:?} in:\n{all}");
        }
    }

    fn at(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn quiet_hours_hold_messages_until_they_end() {
        let quiet = QuietHours {
            start: parse_time("22:00").unwrap(),
            end: parse_time("07:00").unwrap(),
            timezone: "America/Sao_Paulo".parse().unwrap(),
        };
        // 23:30 in São Paulo (UTC-3) is quiet; the quiet hours end at
        // 07:00 local, 10:00 UTC, the next day.
        assert_eq!(
            quiet.after(at("2026-12-08T02:30:00Z")),
            at("2026-12-08T10:00:00Z")
        );
        // 03:00 local, after midnight: the same morning.
        assert_eq!(
            quiet.after(at("2026-12-08T06:00:00Z")),
            at("2026-12-08T10:00:00Z")
        );
        // Noon is not quiet.
        assert_eq!(
            quiet.after(at("2026-12-08T15:00:00Z")),
            at("2026-12-08T15:00:00Z")
        );
        let lunch = QuietHours {
            start: parse_time("12:00").unwrap(),
            end: parse_time("13:00").unwrap(),
            timezone: Tz::UTC,
        };
        assert_eq!(
            lunch.after(at("2026-12-08T12:15:00Z")),
            at("2026-12-08T13:00:00Z")
        );
    }

    #[test]
    fn digests_gather_messages_until_the_next_hour_or_day() {
        let config = Config::of(&valid()).unwrap().unwrap();
        let failures = &config.routes[1];
        // 15:20 UTC is 12:20 in São Paulo: not quiet; the hourly digest
        // goes at 16:00 UTC.
        let (when, digest) = failures.schedule(at("2026-12-08T15:20:00Z"));
        assert_eq!(when, at("2026-12-08T16:00:00Z"));
        assert_eq!(digest, Some(format!("failures@{}", when.timestamp())));
        // 01:20 UTC is 22:20 local: the digest waits for 07:00 local.
        let (when, _) = failures.schedule(at("2026-12-08T01:20:00Z"));
        assert_eq!(when, at("2026-12-08T10:00:00Z"));
        let approvals = &config.routes[0];
        let now = at("2026-12-08T01:20:00Z");
        assert_eq!(approvals.schedule(now), (now, None));
    }

    #[test]
    fn messages_carry_only_what_is_needed_to_decide() {
        let event = Event {
            event_id: "e1".into(),
            event_type: "approval.requested".into(),
            organization_id: "acme".into(),
            node_id: "node-1".into(),
            run_id: "r1".into(),
            occurred_at: "2026-12-08T12:00:00Z".into(),
            data: Some(json!({
                "requestId": "q1", "kind": "execute", "title": "Run the migration",
                "detail": "psql postgres://admin:hunter2@db/prod -c 'DROP TABLE x'",
                "step": "implement"
            })),
            ..Event::default()
        };
        assert_eq!(approval_of(&event).as_deref(), Some("q1"));
        let notice = notice_of(&event, "https://command.example.com/").unwrap();
        let text = serde_json::to_string(&notice).unwrap();
        assert!(!text.contains("hunter2"), "{text}");
        assert!(!text.contains("DROP TABLE"), "{text}");
        assert_eq!(notice.title, "Approval needed: Run the migration");
        assert!(notice.facts.contains(&("Action".into(), "execute".into())));
        assert_eq!(
            notice.office_url.as_deref(),
            Some("https://command.example.com/office/")
        );
        let resolved = Event {
            event_type: "node.alert".into(),
            data: Some(
                json!({"alert": {"kind": "state", "alert": {"status": "resolved", "summary": "s"}}}),
            ),
            ..Event::default()
        };
        assert!(notice_of(&resolved, "").is_none());
        let long = Event {
            event_type: "approval.requested".into(),
            data: Some(json!({"id": "a", "title": "x".repeat(1000)})),
            ..Event::default()
        };
        assert!(notice_of(&long, "").unwrap().title.chars().count() < 340);
    }
}
