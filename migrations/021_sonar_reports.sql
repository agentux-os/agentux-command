-- Sonar security and PQC readiness reports, one per mission run.
--
-- report is what was published (scanned files, generation time, findings,
-- CBOM), and digest_sha256 is the digest of its findings and CBOM. An unlock
-- (unlock_ref, unlocked_at) is granted for that digest: publishing other
-- content to the run clears it.

CREATE TABLE IF NOT EXISTS sonar_reports (
    organization_id text NOT NULL,
    run_id text NOT NULL,
    report jsonb NOT NULL,
    digest_sha256 text NOT NULL,
    unlock_ref text,
    unlocked_at timestamptz,
    updated_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id, run_id),
    CHECK ((unlock_ref IS NULL) = (unlocked_at IS NULL))
);
