# Cost and incident aggregates

**Contract:** `office-aggregates.v1` (command#68). A change that alters the
meaning of a field takes a new version; new fields may be added to v1.

```text
GET /v1/organizations/<org>/aggregates?from=<time>&to=<time>&groupBy=<dimension>&bucket=day   organization.read
```

The report covers `[from, to)` (RFC 3339; the last 7 days by default, at
most 92 days). `groupBy` is `node`, `harness`, `mission` or `outcome`, and
`bucket=day` adds one entry per day from `from`. A caller sees only an
organization its credential is for. Any other organization, real or not, is
refused with the same `403` and no totals.

## Sources and semantics

Command aggregates only what nodes report through AUXP. It does not derive
costs or incidents from prompts, transcripts, free text or model output,
and it never estimates.

**Runs.** Every `run.*` event of a node's run (`run.accepted`, `run.started`,
`run.updated`, `run.completed`, `run.failed`) updates one fact for the
(organization, node, run):

| Field | From | Meaning |
|---|---|---|
| `startedAt` | the run's `startedAt`, else its first event's `occurredAt` | Places the run in a window and a day. A run counts in the window it started in, whenever its cost was reported. |
| `reportedCostUsd` | the latest `costUsd` | The run's total so far, in USD, as the node's harnesses reported it. Core sends a running total, so the latest value replaces earlier ones. A negative or non-numeric value is ignored. |
| `outcome` | the event type, then `state` | `completed`, `failed`, `cancelled` or `running`. |
| `harnesses` | the harness values of `roles` | A run whose roles use two harnesses counts under both when grouped by harness, so harness groups can add up to more than the total. |
| `missionId` | `missionId` | `null` for a run that is not part of a mission. |

**Cost totals.** Each total has these fields:
- `currency`: always `USD`.
- `basis`: always `reported`. Command does not estimate, so there is no estimate to show or mix in.
- `reportedUsd`: the sum, rounded to millionths of a dollar.
- `runs`, `runsWithReportedCost` and `runsWithoutReportedCost`.

A run without any reported cost is counted, never summed as zero. Core
currently reports `costUsd: 0` both when its harnesses report a zero cost
and when none reports one, so a reported zero can mean "not reported" for
those runs.

**Incidents.**

| Kind | Opened | Resolved |
|---|---|---|
| `node_alert` (`node.alert` state events) | at the alert's `firstObservedAt` | at its `lastObservedAt` once `status` is `resolved`, or when the node removes the alert |
| `run_failed` (`run.failed`) | when the failure occurred | never: a later retry is a new run |

An alert that recurs gets a new `firstObservedAt`, so it is a new incident.
A failed run is one incident however often its failure is reported. AUXP v1
alerts carry no severity, so the report groups incidents by code
(`openedByCode`: `node_alert:<code>` or `run_failed`) rather than inventing
severity.

The report's incident totals:
- `opened`: incidents opened in the window.
- `resolved`: incidents resolved in the window.
- `openAtEnd`: incidents opened before `to` and not resolved by then.

Grouped, a failed run's incident falls under its run's node, harness,
mission and outcome; an alert falls under its node only.

## Duplicates, late and missing data

- **Duplicates and replays:** an event is applied once per `eventId`, so a replayed event changes nothing.
- **Late events:** a late event updates its run or incident when it arrives. A report includes whatever Command had taken when it was made. `freshness.lastEventReceivedAt` says when the organization's last event arrived, and `freshness.generatedAt` says when the report was made. A report for a recent window can change as nodes reconnect and replay.
- **Missing history:** when a node's history has a recorded gap (a snapshot checkpoint after an expired cursor, or legacy history that cannot be verified), its runs and incidents inside the gap are missing, not reconstructed. `freshness.nodesWithHistoryGaps` lists those nodes.

## Storage, retention and cost

- **Storage:** facts are written in the transaction that appends the event, into `office_run_facts` and `office_incidents` (migration 017). They are indexed by organization and start or opening time, so a report reads the rows of its window rather than event payloads.
- **Backfill:** migration 017 folds the retained event log into the facts when it is applied. Events pruned by retention before then are not in them.
- **Retention:** later pruning does not remove facts, so totals outlive the events they came from.
- **Archives:** facts hold no prompt text or payloads beyond the fields above. They are not archived separately and are rebuilt only from the retained log.

Measured on 2026-12-07 with PostgreSQL 16 on a development workstation
(`cargo test --release --test aggregates -- --ignored --nocapture`):
- **Data:** 50 000 runs over 20 organizations; one organization's 7-day window (126 runs), grouped by node and by day.
- **Plan:** a bitmap index scan on `office_run_facts_org_started_idx`.
- **Time:** 0.8 ms per report, including the freshness query.

Re-measure against the production profile's qualified capacity once
command#52 establishes it.

## Presentation

Console and Office show:
- totals with `basis` and the count of runs without a reported cost next to the amount;
- the window, and `freshness.lastEventReceivedAt` as "data as of";
- a warning when `nodesWithHistoryGaps` is not empty.

They should not present a sum as complete while runs without a reported cost
are in it.
