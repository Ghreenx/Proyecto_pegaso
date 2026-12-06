-- =====================================================================
-- PEGASO 026 — Permiso que faltó para el CBR: SELECT en ai_case_retrievals a pegaso_app
--
-- El encolado ("PEGASO - Encolar IA v0.6", cuenta pegaso_app) registra las
-- recuperaciones de casos con:
--     INSERT INTO public.ai_case_retrievals (...) ... RETURNING id
-- y en PostgreSQL la cláusula RETURNING exige privilegio SELECT sobre las
-- columnas devueltas. La migración 024 concedió a pegaso_app solo INSERT
-- (y USAGE de la secuencia), pero no SELECT; por eso el INSERT ... RETURNING
-- fallaba con "permission denied for table ai_case_retrievals" y, al estar ese
-- INSERT dentro del WITH (se ejecuta siempre), tumbaba toda la consulta del
-- encolado: no se encolaba ningún trabajo (síntoma observado el 2026-11-05).
--
-- Esta migración solo añade el SELECT que faltaba. Es aditiva, idempotente y no
-- toca datos. Se mantiene el 024 tal como se aplicó (migraciones inmutables).
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        GRANT SELECT ON public.ai_case_retrievals TO pegaso_app;
    END IF;
END $$;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('026', 'CBR: concede SELECT en ai_case_retrievals a pegaso_app (faltaba para el INSERT ... RETURNING del encolado)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
