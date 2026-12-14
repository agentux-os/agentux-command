-- When Command first sent each signed commandId to a node (agentux-protocol
-- ADR 0022): a commandId first sent more than 24 hours ago is not sent
-- again, because the node's record of it may be gone and it would run twice.
-- Rows are kept 90 days.

CREATE TABLE IF NOT EXISTS node_command_first_sent (
    organization_id text NOT NULL,
    node_id text NOT NULL,
    command_id text NOT NULL,
    first_sent_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, node_id, command_id)
);

CREATE INDEX IF NOT EXISTS node_command_first_sent_at
    ON node_command_first_sent (first_sent_at);
