-- Idempotent schema: safe to apply on every run.

CREATE TABLE IF NOT EXISTS auth_events (
    event_id      BIGSERIAL PRIMARY KEY,
    event_time    TIMESTAMPTZ NOT NULL,
    host          TEXT        NOT NULL,
    source_ip     INET        NOT NULL,
    username      TEXT        NOT NULL,
    auth_method   TEXT        NOT NULL,
    status        TEXT        NOT NULL CHECK (status IN ('SUCCESS', 'FAILED')),
    invalid_user  BOOLEAN     NOT NULL DEFAULT FALSE,
    source_file   TEXT,
    event_hash    CHAR(64)    NOT NULL UNIQUE,
    ingested_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_auth_status_ip_time
    ON auth_events (status, source_ip, event_time);

CREATE TABLE IF NOT EXISTS runtime_events (
    event_id        BIGSERIAL PRIMARY KEY,
    event_time      TIMESTAMPTZ NOT NULL,
    rule_name       TEXT        NOT NULL,
    priority        TEXT        NOT NULL,
    container_name  TEXT        NOT NULL,
    process_cmdline TEXT,
    mitre_tactic    TEXT,
    source_file     TEXT,
    event_hash      CHAR(64)    NOT NULL UNIQUE,
    ingested_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_runtime_priority_time
    ON runtime_events (priority, event_time);

-- Factory equipment alarms and events received over SECS/GEM (v4).
CREATE TABLE IF NOT EXISTS equipment_events (
    event_id      BIGSERIAL PRIMARY KEY,
    event_time    TIMESTAMPTZ NOT NULL,
    equipment_id  TEXT        NOT NULL,
    event_type    TEXT        NOT NULL CHECK (event_type IN ('alarm_set', 'alarm_cleared', 'collection_event')),
    code          INTEGER     NOT NULL,
    name          TEXT        NOT NULL,
    category      TEXT,
    data          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    event_hash    CHAR(64)    NOT NULL UNIQUE,
    ingested_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_equipment_type_time
    ON equipment_events (event_type, equipment_id, event_time);

-- One row per detected incident. The unique key makes re-running detection safe.
CREATE TABLE IF NOT EXISTS alerts (
    alert_id      BIGSERIAL PRIMARY KEY,
    alert_type    TEXT        NOT NULL,
    entity        TEXT        NOT NULL,
    severity      TEXT        NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    window_start  TIMESTAMPTZ NOT NULL,
    window_end    TIMESTAMPTZ NOT NULL,
    event_count   INTEGER     NOT NULL,
    details       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (alert_type, entity, window_start)
);

-- Triage workflow (v3). ADD COLUMN IF NOT EXISTS upgrades databases created by v2.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'open'
    CHECK (status IN ('open', 'acknowledged', 'resolved', 'false_positive'));
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS assignee TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;

-- Supports the API's newest-first keyset pagination and its common filters.
CREATE INDEX IF NOT EXISTS idx_alerts_page ON alerts (window_start DESC, alert_id DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status_severity ON alerts (status, severity);

-- Audit trail: who changed an alert, when, and why.
CREATE TABLE IF NOT EXISTS alert_history (
    history_id   BIGSERIAL PRIMARY KEY,
    alert_id     BIGINT      NOT NULL REFERENCES alerts (alert_id) ON DELETE CASCADE,
    changed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor        TEXT        NOT NULL,
    from_status  TEXT,
    to_status    TEXT,
    assignee     TEXT,
    note         TEXT
);
CREATE INDEX IF NOT EXISTS idx_alert_history_alert ON alert_history (alert_id, changed_at);

-- Cached threat intel so each IP is looked up at most once per TTL.
CREATE TABLE IF NOT EXISTS ip_reputation (
    ip            INET PRIMARY KEY,
    source        TEXT        NOT NULL,
    abuse_score   INTEGER,
    country       TEXT,
    isp           TEXT,
    is_tor        BOOLEAN,
    is_proxy      BOOLEAN,
    is_hosting    BOOLEAN,
    checked_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE VIEW alert_overview AS
SELECT a.alert_id,
       a.alert_type,
       a.entity,
       a.severity,
       a.window_start,
       a.window_end,
       a.event_count,
       a.details,
       r.source      AS intel_source,
       r.abuse_score,
       r.country,
       r.isp,
       r.is_tor,
       r.is_proxy,
       r.is_hosting,
       a.status,
       a.assignee
FROM alerts a
-- Compare as text: entity is not an IP for runtime alerts, so it must never be cast.
LEFT JOIN ip_reputation r
       ON a.alert_type = 'ssh_brute_force'
      AND host(r.ip) = a.entity;
