-- =====================================================================
-- PEGASO 019 — Reversión
-- Vuelve portal.evento_anomalia a la versión de 018 (sin la columna
-- percentil) y quita el registro de 019. No hay datos que perder: 019 solo
-- amplía una vista. Aborta si hay migraciones posteriores registradas.
-- =====================================================================
BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '019') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 019 registradas';
    END IF;
END $$;

-- CREATE OR REPLACE no permite quitar columnas: se recrea la vista de 018.
DROP VIEW IF EXISTS portal.evento_anomalia;
CREATE VIEW portal.evento_anomalia AS
SELECT se.id                                            AS evento,
       se.extensions #>> '{behavioral,anomaly_score}'   AS puntuacion,
       se.extensions #>> '{behavioral,model}'           AS modelo,
       se.extensions #>> '{behavioral,window_start}'    AS ventana,
       se.extensions #>  '{behavioral,features}'        AS caracteristicas
FROM public.security_events se
WHERE se.extensions #> '{behavioral,features}' IS NOT NULL;
GRANT SELECT ON portal.evento_anomalia TO pegaso_portal;

DELETE FROM public.pegaso_schema_migrations WHERE version = '019';

COMMIT;
