-- =====================================================================
-- PEGASO 019 — Percentil de la puntuación de la anomalía en el portal
--
-- Requiere 018. Amplía la vista portal.evento_anomalia con una columna
-- calculada: en qué percentil cae la puntuación de este evento frente a
-- TODAS las anomalías de comportamiento registradas. Sirve para que el
-- portal diga «más rara que el N % de las anomalías» en vez de un número
-- suelto, con base en los datos propios (no en niveles inventados).
--
-- Solo lectura; no toca tablas, datos, workflows ni reglas. La subconsulta
-- se evalúa para el evento consultado (el portal pide una fila por id).
-- Idempotente. Reversión: 019_rollback.sql (vuelve a la vista de 018).
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '018') THEN
        RAISE EXCEPTION '019 requiere la migración 018';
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
        WHERE s2.event_class = 'behavioral_anomaly')    AS percentil
FROM public.security_events se
WHERE se.extensions #> '{behavioral,features}' IS NOT NULL;

COMMENT ON VIEW portal.evento_anomalia IS
    'Características (16 medidas) y puntuación de la anomalía de un evento, más el percentil de esa puntuación frente a '
    'todas las anomalías registradas (para contextualizarla sin inventar niveles). Solo lectura. Desde 018; percentil desde 019.';

GRANT SELECT ON portal.evento_anomalia TO pegaso_portal;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('019', 'Portal: percentil de la puntuación de la anomalía en portal.evento_anomalia (contexto con datos propios, solo añade)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
