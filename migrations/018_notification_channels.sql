-- Notification channels and approval action links (command#59).
--
-- The event log's transaction puts each event a route may send into the
-- inbox; the notification worker routes it to channel deliveries, which it
-- sends (or gathers into digests) with retries, and mints the action links
-- of approval requests. Only token hashes are kept.
CREATE TABLE IF NOT EXISTS notification_inbox (
    organization_id text NOT NULL,
    event_id text NOT NULL,
    event jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, event_id)
);

CREATE TABLE IF NOT EXISTS notification_deliveries (
    delivery_id text PRIMARY KEY,
    organization_id text NOT NULL,
    event_id text NOT NULL,
    channel_id text NOT NULL,
    route_id text NOT NULL,
    digest_key text,
    notice jsonb NOT NULL,
    send_at timestamptz NOT NULL,
    attempts integer NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL,
    last_error text,
    sent_at timestamptz,
    failed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notification_deliveries_due_idx
    ON notification_deliveries (next_attempt_at)
    WHERE sent_at IS NULL AND failed_at IS NULL;

CREATE TABLE IF NOT EXISTS approval_action_links (
    token_sha256 text PRIMARY KEY,
    organization_id text NOT NULL,
    approval_id text NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
    channel_id text NOT NULL,
    channel_kind text NOT NULL,
    delivery_id text NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    used_by text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS approval_action_links_approval_idx
    ON approval_action_links (organization_id, approval_id);

-- The presence each node last had, to notify when one goes offline.
CREATE TABLE IF NOT EXISTS notification_node_presence (
    organization_id text NOT NULL,
    node_id text NOT NULL,
    presence text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, node_id)
);
