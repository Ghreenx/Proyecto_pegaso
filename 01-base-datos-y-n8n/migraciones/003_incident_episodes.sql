-- PEGASO
-- Soporte para episodios temporales de un mismo patrón de correlación.
--
-- correlation_key identifica el patrón lógico:
--   dns:RED-INT-F.23:e3vip.top
--
-- incident_key identifica un episodio concreto.
-- Esto permite que el mismo patrón genere incidentes distintos
-- cuando reaparece después de la ventana de inactividad.

ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS correlation_key TEXT;

-- Compatibilidad con incidentes creados antes de esta migración.
UPDATE incidents
SET correlation_key = incident_key
WHERE correlation_key IS NULL;

ALTER TABLE incidents
    ALTER COLUMN correlation_key SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_incidents_correlation_key
    ON incidents (correlation_key);

CREATE INDEX IF NOT EXISTS idx_incidents_correlation_last_seen
    ON incidents (correlation_key, last_seen DESC);
