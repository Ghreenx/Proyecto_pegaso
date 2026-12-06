CREATE TABLE IF NOT EXISTS threat_intelligence (
    id BIGSERIAL PRIMARY KEY,

    indicator_type TEXT NOT NULL
        CHECK (indicator_type IN ('ip', 'domain', 'url', 'hash')),

    indicator_value TEXT NOT NULL,

    provider TEXT NOT NULL,

    provider_score NUMERIC,
    verdict TEXT,

    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    raw_response JSONB NOT NULL DEFAULT '{}'::jsonb,

    queried_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (indicator_type, indicator_value, provider)
);

CREATE INDEX IF NOT EXISTS idx_threat_intelligence_indicator
    ON threat_intelligence(indicator_type, indicator_value);

CREATE INDEX IF NOT EXISTS idx_threat_intelligence_provider
    ON threat_intelligence(provider);

CREATE INDEX IF NOT EXISTS idx_threat_intelligence_expires
    ON threat_intelligence(expires_at);
