-- =====================================================================
-- PEGASO 020 — Destinos y puertos de la anomalía en el portal
--
-- Requiere 019. Amplía portal.evento_anomalia con dos columnas: los destinos
-- principales y los puertos usados en la ventana de la anomalía. El dato lo
-- empieza a guardar la NDR (build_features) en extensions.behavioral.destinos
-- y .puertos, y llega por la regla 100200 de Wazuh. Esta vista solo los expone
-- para que el portal muestre CUÁLES destinos y puertos (no solo cuántos).
--
-- Solo lectura; no toca tablas, datos, workflows ni reglas. Solo aparece en
-- las anomalías NUEVAS (las anteriores no traen estos campos).
-- Idempotente. Reversión: 020_rollback.sql (vuelve a la vista de 019).
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '019') THEN
        RAISE EXCEPTION '020 requiere la migración 019';
    END IF;
END $$;

CREATE OR REPLACE VIEW portal.evento_anomalia AS
SELECT se.id                                            AS evento,
       se.extensions #>> '{behavioral,anomaly_score}'   AS puntuacion,
       se.extensions #>> '{behavioral,model}'           AS modelo,
       se.extensions #>> '{behavioral,window_start}'    AS ventana,
       se.extensions #>  '{behavioral,features}'        AS caracteristicas,
       (SELECT round(100.0 * avg(
                 (coalesce((s2.extensions #>> '{behavioral,anomaly_score}')::numeric, 0)
                  <= coalesce((se.extensions #>> '{behavioral,anomaly_score}')::numeric, 0))::int))
        FROM public.security_events s2
        WHERE s2.event_class = 'behavioral_anomaly')    AS percentil,
       se.extensions #>  '{behavioral,destinos}'        AS destinos,
       se.extensions #>  '{behavioral,puertos}'         AS puertos
FROM public.security_events se
WHERE se.extensions #> '{behavioral,features}' IS NOT NULL;

COMMENT ON VIEW portal.evento_anomalia IS
    'Características, puntuación y percentil de la anomalía de un evento, más los destinos principales y los puertos usados '
    'en la ventana (desde 020; solo en anomalías nuevas). Solo lectura. Desde 018; percentil 019; destinos/puertos 020.';

GRANT SELECT ON portal.evento_anomalia TO pegaso_portal;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('020', 'Portal: destinos principales y puertos de la anomalía en portal.evento_anomalia (cuáles, no solo cuántos; solo añade)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
