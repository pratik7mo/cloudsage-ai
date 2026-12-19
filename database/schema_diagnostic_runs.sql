-- CloudSage AI Phase 2 — Diagnostic run persistence schema
-- Apply to database: cloudsage
-- Does not drop legacy tables in schema.sql (aws_resources, cloud_alerts, diagnostic_reports).

BEGIN;

-- ---------------------------------------------------------------------------
-- diagnostic_runs: one row per analyze_snapshot() execution
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS diagnostic_runs (
    id                      BIGSERIAL PRIMARY KEY,
    account_id              VARCHAR(32)  NOT NULL,
    region                  VARCHAR(32)  NOT NULL,
    source_mode             VARCHAR(32)  NOT NULL DEFAULT 'unknown',
    engine                  VARCHAR(64)  NOT NULL DEFAULT 'deterministic-python',
    schema_version          VARCHAR(32),
    total_findings          INTEGER      NOT NULL DEFAULT 0
                            CHECK (total_findings >= 0),
    confirmed               INTEGER      NOT NULL DEFAULT 0
                            CHECK (confirmed >= 0),
    suspected               INTEGER      NOT NULL DEFAULT 0
                            CHECK (suspected >= 0),
    snapshot_collected_at   TIMESTAMPTZ,
    snapshot_json           JSONB,
    result_json             JSONB,
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_diagnostic_runs_created_at
    ON diagnostic_runs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_diagnostic_runs_account_region
    ON diagnostic_runs (account_id, region, created_at DESC);

-- ---------------------------------------------------------------------------
-- diagnostic_findings: one row per build_finding() result
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS diagnostic_findings (
    id                      BIGSERIAL PRIMARY KEY,
    run_id                  BIGINT       NOT NULL
                            REFERENCES diagnostic_runs(id) ON DELETE CASCADE,
    scenario_id             VARCHAR(128) NOT NULL,
    title                   VARCHAR(255) NOT NULL,
    status                  VARCHAR(16)  NOT NULL
                            CHECK (status IN ('PASS', 'FAIL', 'UNKNOWN')),
    severity                VARCHAR(16)  NOT NULL,
    confidence              NUMERIC(4, 2)
                            CHECK (confidence IS NULL OR (confidence >= 0 AND confidence <= 1)),
    root_cause              TEXT         NOT NULL,
    recommended_action      TEXT         NOT NULL,
    sequence_no             INTEGER      NOT NULL
                            CHECK (sequence_no >= 0),
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    UNIQUE (run_id, sequence_no)
);

CREATE INDEX IF NOT EXISTS idx_findings_run_id
    ON diagnostic_findings (run_id);

CREATE INDEX IF NOT EXISTS idx_findings_run_status
    ON diagnostic_findings (run_id, status);

CREATE INDEX IF NOT EXISTS idx_findings_status
    ON diagnostic_findings (status);

CREATE INDEX IF NOT EXISTS idx_findings_scenario
    ON diagnostic_findings (scenario_id);

-- ---------------------------------------------------------------------------
-- finding_affected_resources
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS finding_affected_resources (
    id                      BIGSERIAL PRIMARY KEY,
    finding_id              BIGINT       NOT NULL
                            REFERENCES diagnostic_findings(id) ON DELETE CASCADE,
    resource_type           VARCHAR(64)  NOT NULL,
    resource_id             VARCHAR(255) NOT NULL,
    sequence_no             INTEGER      NOT NULL
                            CHECK (sequence_no >= 0),
    attributes              JSONB        NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (finding_id, sequence_no)
);

CREATE INDEX IF NOT EXISTS idx_far_finding_id
    ON finding_affected_resources (finding_id);

CREATE INDEX IF NOT EXISTS idx_far_resource_id
    ON finding_affected_resources (resource_id);

CREATE INDEX IF NOT EXISTS idx_far_type_resource
    ON finding_affected_resources (resource_type, resource_id);

-- ---------------------------------------------------------------------------
-- finding_evidence
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS finding_evidence (
    id                      BIGSERIAL PRIMARY KEY,
    finding_id              BIGINT       NOT NULL
                            REFERENCES diagnostic_findings(id) ON DELETE CASCADE,
    sequence_no             INTEGER      NOT NULL
                            CHECK (sequence_no >= 0),
    evidence_text           TEXT         NOT NULL,
    UNIQUE (finding_id, sequence_no)
);

CREATE INDEX IF NOT EXISTS idx_fe_finding_id
    ON finding_evidence (finding_id);

-- ---------------------------------------------------------------------------
-- finding_missing_information
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS finding_missing_information (
    id                      BIGSERIAL PRIMARY KEY,
    finding_id              BIGINT       NOT NULL
                            REFERENCES diagnostic_findings(id) ON DELETE CASCADE,
    sequence_no             INTEGER      NOT NULL
                            CHECK (sequence_no >= 0),
    missing_text            TEXT         NOT NULL,
    UNIQUE (finding_id, sequence_no)
);

CREATE INDEX IF NOT EXISTS idx_fmi_finding_id
    ON finding_missing_information (finding_id);

COMMIT;
