-- A checkpoint is committed before its node.events.ack is sent. NULL means
-- the node has not accepted that ACK yet, so Command sends it again (same
-- commandId and checkpointId) before the next node.resume.
ALTER TABLE command_node_checkpoints ADD COLUMN IF NOT EXISTS acknowledged_at timestamptz;
