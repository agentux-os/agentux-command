-- Cost and incident facts folded from the Office event log (command#68),
-- so aggregate reports read one row per run or incident in their window
-- instead of scanning event payloads. Written in the transaction that
-- appends the event; the migration runner backfills them from the
-- retained log when this migration is applied.
CREATE TABLE IF NOT EXISTS office_run_facts (
    organization_id text NOT NULL,
    node_id text NOT NULL,
    run_id text NOT NULL,
    started_at timestamptz NOT NULL,
    fact jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, node_id, run_id)
);
CREATE INDEX IF NOT EXISTS office_run_facts_org_started_idx
    ON office_run_facts (organization_id, started_at);

CREATE TABLE IF NOT EXISTS office_incidents (
    organization_id text NOT NULL,
    incident_id text NOT NULL,
    node_id text NOT NULL,
    opened_at timestamptz NOT NULL,
    resolved_at timestamptz,
    incident jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, incident_id)
);
CREATE INDEX IF NOT EXISTS office_incidents_org_opened_idx
    ON office_incidents (organization_id, opened_at);
CREATE INDEX IF NOT EXISTS office_incidents_org_open_idx
    ON office_incidents (organization_id, opened_at) WHERE resolved_at IS NULL;
