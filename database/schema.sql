-- CloudSage AI PostgreSQL Schema

CREATE TABLE IF NOT EXISTS aws_resources (
    id              BIGSERIAL PRIMARY KEY,
    account_id      VARCHAR(32) NOT NULL,
    region          VARCHAR(32) NOT NULL,
    service         VARCHAR(64) NOT NULL,
    resource_id     VARCHAR(255) NOT NULL,
    resource_name   VARCHAR(255),
    state           VARCHAR(64),
    metadata        JSONB DEFAULT '{}'::jsonb,
    discovered_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (account_id, region, service, resource_id)
);

CREATE TABLE IF NOT EXISTS cloud_alerts (
    id              BIGSERIAL PRIMARY KEY,
    resource_id     VARCHAR(255) NOT NULL,
    service         VARCHAR(64) NOT NULL,
    severity        VARCHAR(32) NOT NULL,
    title           VARCHAR(255) NOT NULL,
    description     TEXT,
    raw_payload     JSONB DEFAULT '{}'::jsonb,
    status          VARCHAR(32) NOT NULL DEFAULT 'OPEN',
    detected_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS diagnostic_reports (
    id              BIGSERIAL PRIMARY KEY,
    alert_id        BIGINT REFERENCES cloud_alerts(id) ON DELETE CASCADE,
    engine          VARCHAR(64) NOT NULL,
    root_cause      TEXT NOT NULL,
    remediation     TEXT NOT NULL,
    confidence      NUMERIC(4, 2),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
