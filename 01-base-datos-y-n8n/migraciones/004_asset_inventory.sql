CREATE TABLE IF NOT EXISTS asset_inventory (
    id BIGSERIAL PRIMARY KEY,

    ip_address INET NOT NULL UNIQUE,
    hostname TEXT,
    asset_name TEXT,
    asset_type TEXT,
    business_service TEXT,

    criticality TEXT
        CHECK (
            criticality IS NULL
            OR criticality IN ('low', 'medium', 'high', 'critical')
        ),

    source TEXT NOT NULL DEFAULT 'manual',
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,

    active BOOLEAN NOT NULL DEFAULT TRUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_asset_inventory_ip
    ON asset_inventory(ip_address);

CREATE INDEX IF NOT EXISTS idx_asset_inventory_criticality
    ON asset_inventory(criticality);
