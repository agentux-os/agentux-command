-- Organization tool catalogs and policies on nodes (command#57, protocol
-- ADR 0021).
--
-- An assignment is the catalog in force for an organization: the `catalog`
-- section of a published definition version, and the exact bundle text
-- nodes are sent. A rollback is a new assignment of an earlier version.
CREATE TABLE IF NOT EXISTS organization_catalog_assignments (
    organization_id text NOT NULL,
    assignment bigint NOT NULL CHECK (assignment > 0),
    catalog_version bigint NOT NULL CHECK (catalog_version > 0),
    sha256 text NOT NULL CHECK (sha256 ~ '^[a-f0-9]{64}$'),
    content text NOT NULL,
    section jsonb NOT NULL,
    reason text NOT NULL CHECK (reason IN ('published', 'rollback')),
    assigned_by jsonb NOT NULL,
    assigned_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, assignment)
);

-- The latest catalog.apply sent to each node, and how the node answered.
-- apply_revision only grows.
CREATE TABLE IF NOT EXISTS node_catalog_deliveries (
    organization_id text NOT NULL,
    node_id text NOT NULL,
    apply_revision bigint NOT NULL CHECK (apply_revision > 0),
    catalog_version bigint NOT NULL CHECK (catalog_version > 0),
    sha256 text NOT NULL,
    command_id text NOT NULL,
    status text NOT NULL CHECK (status IN ('sending', 'awaiting_confirmation', 'applied', 'denied', 'failed', 'unreachable')),
    conflicts jsonb NOT NULL DEFAULT '[]'::jsonb,
    error jsonb,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (organization_id, node_id)
);
