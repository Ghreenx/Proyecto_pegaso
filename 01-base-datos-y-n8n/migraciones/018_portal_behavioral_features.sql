-- =====================================================================
-- PEGASO 018 — Características de la anomalía de comportamiento en el portal
--
-- Requiere 013 (esquema portal). Solo AÑADE una vista de solo lectura;
-- no toca portal.eventos ni ninguna tabla, dato, workflow o regla.
--
-- El dato YA existe: el normalizador guarda las 16 características del
-- Isolation Forest en security_events.extensions.behavioral.features
-- (llegan por la regla 100200 de Wazuh). Esta vista las expone para que el
-- portal muestre POR QUÉ un equipo se marcó como anómalo, en vez de mostrar
-- solo la puntuación.
--
-- Idempotente. Reversión: 018_rollback.sql (quita la vista).
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '013') THEN
        RAISE EXCEPTION '018 requiere la migración 013 (esquema portal)';
    END IF;
END $$;

CREATE OR REPLACE VIEW portal.evento_anomalia AS
SELECT se.id                                            AS evento,
       se.extensions #>> '{behavioral,anomaly_score}'   AS puntuacion,
       se.extensions #>> '{behavioral,model}'           AS modelo,
       se.extensions #>> '{behavioral,window_start}'    AS ventana,
       se.extensions #>  '{behavioral,features}'        AS caracteristicas
FROM public.security_events se
WHERE se.extensions #> '{behavioral,features}' IS NOT NULL;

COMMENT ON VIEW portal.evento_anomalia IS
    'Las 16 características (medidas de 5 minutos) que el Isolation Forest usó para marcar un equipo como anómalo, para mostrar en el '
    'portal por qué un evento es anómalo. Solo lectura; el dato vive en security_events.extensions.behavioral.features (regla 100200). Desde 018.';

GRANT SELECT ON portal.evento_anomalia TO pegaso_portal;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('018', 'Portal: características del Isolation Forest por evento (vista portal.evento_anomalia) para mostrar por qué es anómalo (solo añade)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
