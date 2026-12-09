-- A2A tasks admitted at Command's edge (command#71, agentux ADR 0025).
--
-- Each task is one mission run. Its id and context are the task's own, not
-- the run's. A principal's resend of the same message is the same task.
-- terminal_state is set once a terminal state was reported, and then kept.

CREATE TABLE IF NOT EXISTS a2a_tasks (
    organization_id text NOT NULL,
    task_id text NOT NULL,
    context_id text NOT NULL,
    run_id text NOT NULL,
    principal text NOT NULL,
    skill_id text NOT NULL,
    message_id text NOT NULL,
    terminal_state text CHECK (terminal_state IN (
        'TASK_STATE_COMPLETED', 'TASK_STATE_FAILED',
        'TASK_STATE_CANCELED', 'TASK_STATE_REJECTED')),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, task_id),
    UNIQUE (organization_id, principal, message_id)
);

CREATE INDEX IF NOT EXISTS a2a_tasks_context_idx
    ON a2a_tasks (organization_id, context_id);
CREATE INDEX IF NOT EXISTS a2a_tasks_open_idx
    ON a2a_tasks (organization_id, principal) WHERE terminal_state IS NULL;
