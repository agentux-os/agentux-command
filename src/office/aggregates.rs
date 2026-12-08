//! Organization cost and incident aggregates (`office-aggregates.v1`).
//!
//! Both are folded from the Office event log as events are taken, into one
//! fact per run and one per incident, so a report reads the facts of its
//! window instead of scanning event payloads. Nothing here estimates: a cost
//! is what a node reported, and an incident is an alert a node raised or a
//! run that failed. See `docs/aggregates.md`.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Error, Event};

pub const SCHEMA_VERSION: &str = "office-aggregates.v1";
/// The longest window one report covers.
pub const MAX_WINDOW_DAYS: i64 = 92;
/// The window when none is given.
pub const DEFAULT_WINDOW_DAYS: i64 = 7;

/// One run as the aggregates see it, folded from its `run.*` events.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunFact {
    pub run_id: String,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<String>,
    /// The harnesses the run's roles use, sorted and without repeats.
    #[serde(default)]
    pub harnesses: Vec<String>,
    /// `running`, `completed`, `failed` or `cancelled`.
    pub outcome: String,
    /// When the run started: its `startedAt`, else its first event's time.
    pub started_at: String,
    /// The run's total cost in USD as the node last reported it. `None`
    /// when no event of the run carried a cost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_cost_usd: Option<f64>,
    pub last_event_at: String,
}

/// An incident: a node alert from when it was observed until it resolved,
/// or a run failure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Incident {
    pub incident_id: String,
    /// `node_alert` or `run_failed`.
    pub kind: String,
    /// The alert's code, or `run_failed`.
    pub code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mission_id: Option<String>,
    pub opened_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<String>,
}

const RUN_EVENTS: &[&str] = &[
    "run.accepted",
    "run.started",
    "run.updated",
    "run.completed",
    "run.failed",
];

fn text(data: &Value, key: &str) -> Option<String> {
    data.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(str::to_string)
}

/// When `event` happened: as the node said, else when Command took it.
fn event_time(event: &Event) -> String {
    [&event.occurred_at, &event.received_at]
        .into_iter()
        .find_map(|t| parse(t).ok())
        .map(format)
        .unwrap_or_default()
}

/// The run `event` is about, if it is a run event.
pub fn run_of(event: &Event) -> Option<String> {
    if !RUN_EVENTS.contains(&event.event_type.as_str()) {
        return None;
    }
    Some(event.run_id.clone())
        .filter(|id| !id.is_empty())
        .or_else(|| text(event.data.as_ref()?, "runId"))
}

/// The run fact after `event`, from the one before it (`None` for a run's
/// first event). `None` when `event` is not a run event of a known run.
pub fn fold_run(previous: Option<RunFact>, event: &Event) -> Option<RunFact> {
    let run_id = run_of(event)?;
    let data = event.data.clone().unwrap_or(Value::Null);
    let at = event_time(event);
    let mut fact = previous.unwrap_or_else(|| RunFact {
        run_id,
        node_id: event.node_id.clone(),
        mission_id: None,
        harnesses: Vec::new(),
        outcome: "running".into(),
        started_at: at.clone(),
        reported_cost_usd: None,
        last_event_at: at.clone(),
    });
    if let Some(mission) = text(&data, "missionId") {
        fact.mission_id = Some(mission);
    }
    if let Some(roles) = data.get("roles").and_then(Value::as_object) {
        let mut harnesses: Vec<String> = roles
            .values()
            .filter_map(Value::as_str)
            .filter(|h| !h.trim().is_empty())
            .map(str::to_string)
            .collect();
        harnesses.sort();
        harnesses.dedup();
        if !harnesses.is_empty() {
            fact.harnesses = harnesses;
        }
    }
    if let Some(started) = text(&data, "startedAt").and_then(|t| parse(&t).ok()) {
        fact.started_at = format(started);
    }
    // A run's cost is its running total, so the latest report replaces the
    // one before. A missing or invalid cost leaves the last reported one.
    if let Some(cost) = data
        .get("costUsd")
        .and_then(Value::as_f64)
        .filter(|c| c.is_finite() && *c >= 0.0)
    {
        fact.reported_cost_usd = Some(cost);
    }
    fact.outcome = match event.event_type.as_str() {
        "run.completed" => "completed".into(),
        "run.failed" => "failed".into(),
        _ => match data.get("state").and_then(Value::as_str) {
            Some("cancelled" | "canceled") => "cancelled".into(),
            Some("done" | "completed") => "completed".into(),
            Some("failed") => "failed".into(),
            _ => "running".into(),
        },
    };
    if at > fact.last_event_at {
        fact.last_event_at = at;
    }
    Some(fact)
}

/// The incident a `run.failed` or `node.alert` state event opens or
/// changes, given how it stood (`current`). `None` when `event` changes no
/// incident; alert removals are [`removed_alert`] and [`close_removed`].
pub fn fold_incident(
    current: impl FnOnce(&str) -> Option<Incident>,
    event: &Event,
) -> Option<Incident> {
    let data = event.data.clone().unwrap_or(Value::Null);
    let incident = match event.event_type.as_str() {
        "run.failed" => {
            let run_id = run_of(event)?;
            Incident {
                incident_id: format!("run:{}:{run_id}", event.node_id),
                kind: "run_failed".into(),
                code: "run_failed".into(),
                producer: None,
                node_id: event.node_id.clone(),
                run_id: Some(run_id),
                mission_id: text(&data, "missionId"),
                opened_at: event_time(event),
                resolved_at: None,
            }
        }
        "node.alert" => {
            let alert_event = data.get("alert")?;
            if alert_event.get("kind").and_then(Value::as_str) != Some("state") {
                return None;
            }
            let alert = alert_event.get("alert")?;
            let alert_id = text(alert, "alertId")?;
            let opened_at = format(parse(&text(alert, "firstObservedAt")?).ok()?);
            let resolved_at = (alert.get("status").and_then(Value::as_str) == Some("resolved"))
                .then(|| {
                    text(alert, "lastObservedAt")
                        .and_then(|t| parse(&t).ok())
                        .map(format)
                        .unwrap_or_else(|| event_time(event))
                });
            Incident {
                // A recurrence is observed anew, so it is its own incident.
                incident_id: format!("{}{opened_at}", alert_prefix(&event.node_id, &alert_id)),
                kind: "node_alert".into(),
                code: text(alert, "code")?,
                producer: text(alert, "producer"),
                node_id: event.node_id.clone(),
                run_id: None,
                mission_id: None,
                opened_at,
                resolved_at,
            }
        }
        _ => return None,
    };
    match current(&incident.incident_id) {
        // A failed run stays failed from its first failure.
        Some(_) if incident.kind == "run_failed" => None,
        Some(existing) if existing == incident => None,
        _ => Some(incident),
    }
}

/// The alert id a `node.alert` removal names, if `event` is one.
pub fn removed_alert(event: &Event) -> Option<String> {
    let alert = event.data.as_ref()?.get("alert")?;
    (event.event_type == "node.alert"
        && alert.get("kind").and_then(Value::as_str) == Some("removed"))
    .then(|| text(alert, "alertId"))
    .flatten()
}

/// The prefix of the incident ids of one node alert, across recurrences.
pub fn alert_prefix(node_id: &str, alert_id: &str) -> String {
    format!("alert:{node_id}:{alert_id}:")
}

/// The still-open incidents among `incidents` of a removed alert, closed at
/// the removal's time: a removed alert no longer stands.
pub fn close_removed(incidents: Vec<Incident>, event: &Event) -> Vec<Incident> {
    let at = event_time(event);
    incidents
        .into_iter()
        .filter(|i| i.resolved_at.is_none())
        .map(|mut i| {
            i.resolved_at = Some(at.clone());
            i
        })
        .collect()
}

/// Aggregate facts folded in memory: the memory store's, and the backfill's.
#[derive(Debug, Default)]
pub struct Folded {
    /// By organization, node and run.
    pub runs: HashMap<(String, String, String), RunFact>,
    /// By organization and incident.
    pub incidents: HashMap<(String, String), Incident>,
}

impl Folded {
    pub fn fold(&mut self, event: &Event) {
        let org = event.organization_id.clone();
        if let Some(run_id) = run_of(event) {
            let key = (org.clone(), event.node_id.clone(), run_id);
            if let Some(fact) = fold_run(self.runs.get(&key).cloned(), event) {
                self.runs.insert(key, fact);
            }
        }
        if let Some(alert_id) = removed_alert(event) {
            let prefix = alert_prefix(&event.node_id, &alert_id);
            let open: Vec<Incident> = self
                .incidents
                .iter()
                .filter(|((o, id), _)| *o == org && id.starts_with(&prefix))
                .map(|(_, incident)| incident.clone())
                .collect();
            for incident in close_removed(open, event) {
                self.incidents
                    .insert((org.clone(), incident.incident_id.clone()), incident);
            }
        } else if let Some(incident) = fold_incident(
            |id| self.incidents.get(&(org.clone(), id.to_string())).cloned(),
            event,
        ) {
            self.incidents
                .insert((org.clone(), incident.incident_id.clone()), incident);
        }
    }
}

pub fn parse(t: &str) -> Result<DateTime<Utc>, Error> {
    DateTime::parse_from_rfc3339(t)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| Error::Invalid(format!("{t:?} is not an RFC 3339 time")))
}

pub fn format(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    Node,
    Harness,
    Mission,
    Outcome,
}

impl GroupBy {
    pub fn parse(s: &str) -> Result<Self, Error> {
        match s {
            "node" => Ok(Self::Node),
            "harness" => Ok(Self::Harness),
            "mission" => Ok(Self::Mission),
            "outcome" => Ok(Self::Outcome),
            _ => Err(Error::Invalid(
                "groupBy must be node, harness, mission or outcome".into(),
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Harness => "harness",
            Self::Mission => "mission",
            Self::Outcome => "outcome",
        }
    }
}

/// What a report covers: `[from, to)`, optionally grouped and by day.
#[derive(Debug, Clone, PartialEq)]
pub struct Query {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub group_by: Option<GroupBy>,
    pub daily: bool,
}

impl Query {
    /// The query for the request's `from`, `to`, `groupBy` and `bucket`;
    /// `now` ends the default window.
    pub fn new(
        from: Option<&str>,
        to: Option<&str>,
        group_by: Option<&str>,
        bucket: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Self, Error> {
        let to = to.map(parse).transpose()?.unwrap_or(now);
        let from = from
            .map(parse)
            .transpose()?
            .unwrap_or(to - Duration::days(DEFAULT_WINDOW_DAYS));
        if from >= to {
            return Err(Error::Invalid("from must be before to".into()));
        }
        if to - from > Duration::days(MAX_WINDOW_DAYS) {
            return Err(Error::Invalid(format!(
                "a window covers at most {MAX_WINDOW_DAYS} days"
            )));
        }
        let daily = match bucket {
            None => false,
            Some("day") => true,
            Some(_) => return Err(Error::Invalid("bucket must be day".into())),
        };
        Ok(Self {
            from,
            to,
            group_by: group_by.map(GroupBy::parse).transpose()?,
            daily,
        })
    }
}

/// The facts a report is made from, as a store read them for a window.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// At least the runs that started in the window.
    pub runs: Vec<RunFact>,
    /// At least the incidents opened before the window's end and not
    /// resolved before its start.
    pub incidents: Vec<Incident>,
    /// When Command last took an event of the organization.
    pub last_event_received_at: Option<String>,
    /// Nodes whose history has a gap a snapshot checkpoint recorded.
    pub nodes_with_history_gaps: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CostTotals {
    pub currency: &'static str,
    /// Always `reported`: Command does not estimate costs.
    pub basis: &'static str,
    pub reported_usd: f64,
    pub runs: usize,
    pub runs_with_reported_cost: usize,
    pub runs_without_reported_cost: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IncidentTotals {
    /// Opened in the window.
    pub opened: usize,
    /// Resolved in the window.
    pub resolved: usize,
    /// Still open at the window's end.
    pub open_at_end: usize,
    /// Opened in the window, by code: `node_alert:<code>` or `run_failed`.
    pub opened_by_code: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    /// The node, harness, mission or outcome; `null` for runs without one.
    pub key: Option<String>,
    pub cost: CostTotals,
    pub outcomes: BTreeMap<String, usize>,
    pub incidents_opened: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    pub start: String,
    pub cost: CostTotals,
    pub incidents_opened: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Freshness {
    /// When this report was made.
    pub generated_at: String,
    /// When Command last took an event of the organization: events still
    /// on their way are not in the report.
    pub last_event_received_at: Option<String>,
    /// Nodes whose activity has a recorded gap: runs and incidents inside
    /// it are missing, not reconstructed.
    pub nodes_with_history_gaps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Window {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub schema_version: &'static str,
    pub organization_id: String,
    pub window: Window,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_by: Option<&'static str>,
    pub cost: CostTotals,
    pub outcomes: BTreeMap<String, usize>,
    pub incidents: IncidentTotals,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub groups: Option<Vec<Group>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub daily: Option<Vec<Bucket>>,
    pub freshness: Freshness,
}

fn cost_of<'a>(runs: impl IntoIterator<Item = &'a RunFact>) -> CostTotals {
    let mut totals = CostTotals {
        currency: "USD",
        basis: "reported",
        ..CostTotals::default()
    };
    for run in runs {
        totals.runs += 1;
        match run.reported_cost_usd {
            Some(cost) => {
                totals.runs_with_reported_cost += 1;
                totals.reported_usd += cost;
            }
            None => totals.runs_without_reported_cost += 1,
        }
    }
    // Sums of binary fractions: keep micro-dollar precision, not noise.
    totals.reported_usd = (totals.reported_usd * 1e6).round() / 1e6;
    totals
}

fn outcomes_of<'a>(runs: impl IntoIterator<Item = &'a RunFact>) -> BTreeMap<String, usize> {
    let mut outcomes = BTreeMap::new();
    for run in runs {
        *outcomes.entry(run.outcome.clone()).or_insert(0) += 1;
    }
    outcomes
}

fn within(t: &str, from: DateTime<Utc>, to: DateTime<Utc>) -> bool {
    parse(t).is_ok_and(|t| t >= from && t < to)
}

/// The keys a run falls under for `group_by`: a run whose roles use two
/// harnesses counts under both.
fn run_keys(run: &RunFact, group_by: GroupBy) -> Vec<Option<String>> {
    match group_by {
        GroupBy::Node => vec![Some(run.node_id.clone())],
        GroupBy::Mission => vec![run.mission_id.clone()],
        GroupBy::Outcome => vec![Some(run.outcome.clone())],
        GroupBy::Harness if run.harnesses.is_empty() => vec![None],
        GroupBy::Harness => run.harnesses.iter().cloned().map(Some).collect(),
    }
}

/// The keys an incident falls under: a failed run's are its run's, an
/// alert's is its node (alerts have no harness, mission or outcome).
fn incident_keys(incident: &Incident, group_by: GroupBy, runs: &[RunFact]) -> Vec<Option<String>> {
    let run = runs
        .iter()
        .find(|r| incident.run_id.as_ref() == Some(&r.run_id) && r.node_id == incident.node_id);
    match (group_by, run) {
        (GroupBy::Node, _) => vec![Some(incident.node_id.clone())],
        (_, Some(run)) => run_keys(run, group_by),
        (GroupBy::Mission, None) if incident.kind == "run_failed" => {
            vec![incident.mission_id.clone()]
        }
        _ => Vec::new(),
    }
}

/// The report of `facts` for `query`.
pub fn report(organization_id: &str, query: &Query, facts: Facts, now: DateTime<Utc>) -> Report {
    let runs: Vec<RunFact> = facts
        .runs
        .into_iter()
        .filter(|r| within(&r.started_at, query.from, query.to))
        .collect();
    let opened: Vec<&Incident> = facts
        .incidents
        .iter()
        .filter(|i| within(&i.opened_at, query.from, query.to))
        .collect();
    let mut opened_by_code = BTreeMap::new();
    for incident in &opened {
        let key = if incident.kind == "node_alert" {
            format!("node_alert:{}", incident.code)
        } else {
            incident.kind.clone()
        };
        *opened_by_code.entry(key).or_insert(0) += 1;
    }
    let incidents = IncidentTotals {
        opened: opened.len(),
        resolved: facts
            .incidents
            .iter()
            .filter(|i| {
                i.resolved_at
                    .as_deref()
                    .is_some_and(|t| within(t, query.from, query.to))
            })
            .count(),
        open_at_end: facts
            .incidents
            .iter()
            .filter(|i| {
                parse(&i.opened_at).is_ok_and(|t| t < query.to)
                    && i.resolved_at
                        .as_deref()
                        .is_none_or(|t| parse(t).is_ok_and(|t| t >= query.to))
            })
            .count(),
        opened_by_code,
    };
    let groups = query.group_by.map(|group_by| {
        let mut keys: BTreeMap<Option<String>, (Vec<&RunFact>, usize)> = BTreeMap::new();
        for run in &runs {
            for key in run_keys(run, group_by) {
                keys.entry(key).or_default().0.push(run);
            }
        }
        for incident in &opened {
            for key in incident_keys(incident, group_by, &runs) {
                keys.entry(key).or_default().1 += 1;
            }
        }
        keys.into_iter()
            .map(|(key, (runs, incidents_opened))| Group {
                key,
                cost: cost_of(runs.iter().copied()),
                outcomes: outcomes_of(runs.iter().copied()),
                incidents_opened,
            })
            .collect()
    });
    let daily = query.daily.then(|| {
        let mut buckets = Vec::new();
        let mut start = query.from;
        while start < query.to {
            let end = (start + Duration::days(1)).min(query.to);
            buckets.push(Bucket {
                start: format(start),
                cost: cost_of(runs.iter().filter(|r| within(&r.started_at, start, end))),
                incidents_opened: opened
                    .iter()
                    .filter(|i| within(&i.opened_at, start, end))
                    .count(),
            });
            start = end;
        }
        buckets
    });
    let mut nodes_with_history_gaps = facts.nodes_with_history_gaps;
    nodes_with_history_gaps.sort();
    nodes_with_history_gaps.dedup();
    Report {
        schema_version: SCHEMA_VERSION,
        organization_id: organization_id.into(),
        window: Window {
            from: format(query.from),
            to: format(query.to),
        },
        group_by: query.group_by.map(GroupBy::as_str),
        cost: cost_of(&runs),
        outcomes: outcomes_of(&runs),
        incidents,
        groups,
        daily,
        freshness: Freshness {
            generated_at: format(now),
            last_event_received_at: facts.last_event_received_at,
            nodes_with_history_gaps,
        },
    }
}
