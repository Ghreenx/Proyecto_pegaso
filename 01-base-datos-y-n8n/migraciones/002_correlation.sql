CREATE TABLE IF NOT EXISTS incidents (
    id BIGSERIAL PRIMARY KEY,
    incident_key TEXT UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ,

    primary_src_ip INET,
    primary_observable TEXT,

    status TEXT NOT NULL DEFAULT 'open',
    classification TEXT,
    priority TEXT,

    summary TEXT
);

CREATE TABLE IF NOT EXISTS incident_events (
    id BIGSERIAL PRIMARY KEY,
    incident_id BIGINT NOT NULL
        REFERENCES incidents(id)
        ON DELETE CASCADE,

    security_event_id BIGINT NOT NULL
        REFERENCES security_events(id)
        ON DELETE CASCADE,

    relation_type TEXT NOT NULL,

    relation_reason TEXT,

    added_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    UNIQUE (incident_id, security_event_id)
);

CREATE INDEX IF NOT EXISTS idx_incidents_src_ip
    ON incidents(primary_src_ip);

CREATE INDEX IF NOT EXISTS idx_incidents_observable
    ON incidents(primary_observable);

CREATE INDEX IF NOT EXISTS idx_incident_events_incident
    ON incident_events(incident_id);

CREATE INDEX IF NOT EXISTS idx_incident_events_relation
    ON incident_events(relation_type);
