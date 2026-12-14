-- Each node's current certificate (agentux ADR 0031, agentux-protocol ADR
-- 0023): the one it may connect with, the previous one while a renewal
-- completes, and the pending renewal's request and certificate, so that a
-- retry gets the same certificate. `record` is crate::certificates::Record.
-- A re-enrollment replaces the row, so the old node's certificate is
-- refused at once.

CREATE TABLE IF NOT EXISTS node_certificates (
    node_id text PRIMARY KEY,
    record jsonb NOT NULL,
    updated_at timestamptz NOT NULL
);
