CREATE TABLE IF NOT EXISTS security_events (
    id BIGSERIAL PRIMARY KEY,

    source_event_id TEXT NOT NULL UNIQUE,
    event_time TIMESTAMPTZ,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    schema_version TEXT,
    event_class TEXT,

    route TEXT,
    route_reason TEXT,

    source_type TEXT,
    source_vendor TEXT,
    source_product TEXT,
    site TEXT,
    sensor TEXT,

    src_ip INET,
    src_port INTEGER,
    dst_ip INET,
    dst_port INTEGER,

    transport TEXT,
    application TEXT,
    direction TEXT,

    dns_query TEXT,

    detection_signature TEXT,
    detection_category TEXT,
    source_severity TEXT,

    wazuh_alert_id TEXT,
    wazuh_rule_id TEXT,
    wazuh_level INTEGER,

    observables JSONB NOT NULL DEFAULT '[]'::jsonb,
    extensions JSONB NOT NULL DEFAULT '{}'::jsonb,

    raw_event JSONB NOT NULL,

    status TEXT NOT NULL DEFAULT 'new'
);

CREATE INDEX IF NOT EXISTS idx_security_events_time
    ON security_events (event_time DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_src_ip
    ON security_events (src_ip);

CREATE INDEX IF NOT EXISTS idx_security_events_dst_ip
    ON security_events (dst_ip);

CREATE INDEX IF NOT EXISTS idx_security_events_dns_query
    ON security_events (dns_query);

CREATE INDEX IF NOT EXISTS idx_security_events_route
    ON security_events (route);

CREATE INDEX IF NOT EXISTS idx_security_events_status
    ON security_events (status);
