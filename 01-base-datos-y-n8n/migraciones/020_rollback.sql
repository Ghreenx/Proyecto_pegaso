-- =====================================================================
-- PEGASO 020 — Reversión
-- Vuelve portal.evento_anomalia a la versión de 019 (sin destinos ni puertos)
-- y quita el registro de 020. No hay datos que perder: 020 solo amplía una
-- vista. Aborta si hay migraciones posteriores registradas.
-- =====================================================================
BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '020') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 020 registradas';
    END IF;
END $$;

-- CREATE OR REPLACE no permite quitar columnas: se recrea la vista de 019.
DROP VIEW IF EXISTS portal.evento_anomalia;
CREATE VIEW portal.evento_anomalia AS
SELECT se.id                                            AS evento,
       se.extensions #>> '{behavioral,anomaly_score}'   AS puntuacion,
       se.extensions #>> '{behavioral,model}'           AS modelo,
       se.extensions #>> '{behavioral,window_start}'    AS ventana,
       se.extensions #>  '{behavioral,features}'        AS caracteristicas,
       (SELECT round(100.0 * avg(
                 (coalesce((s2.extensions #>> '{behavioral,anomaly_score}')::numeric, 0)
                  <= coalesce((se.extensions #>> '{behavioral,anomaly_score}')::numeric, 0))::int))
        FROM public.security_events s2
        WHERE s2.event_class = 'behavioral_anomaly')    AS percentil
FROM public.security_events se
WHERE se.extensions #> '{behavioral,features}' IS NOT NULL;
GRANT SELECT ON portal.evento_anomalia TO pegaso_portal;

DELETE FROM public.pegaso_schema_migrations WHERE version = '020';

COMMIT;
