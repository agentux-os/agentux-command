ALTER TABLE enrollment_tokens ADD COLUMN IF NOT EXISTS ephemeral boolean NOT NULL DEFAULT false;
ALTER TABLE node_credentials ADD COLUMN IF NOT EXISTS ephemeral boolean NOT NULL DEFAULT false;
