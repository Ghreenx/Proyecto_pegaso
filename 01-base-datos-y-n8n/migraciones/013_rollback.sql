-- =====================================================================
-- PEGASO 013 — Reversión
-- Aborta si ya hay revisiones de la IA o decisiones tomadas desde el portal (son
-- historial). Si no, quita el esquema portal, la tabla de revisiones, el índice y
-- la cuenta pegaso_portal.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '013') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 013 registradas';
    END IF;
    IF EXISTS (SELECT 1 FROM public.ai_review_decisions) THEN
        RAISE EXCEPTION 'Reversión abortada: ya hay revisiones de la IA (historial); revisar antes de revertir';
    END IF;

    DROP SCHEMA IF EXISTS portal CASCADE;          -- solo vistas
    DROP TABLE IF EXISTS public.ai_review_decisions;
    DROP FUNCTION IF EXISTS public.pegaso_ai_review_check();
    DROP INDEX IF EXISTS public.idx_incident_events_security_event;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_portal') THEN
        REVOKE INSERT ON public.case_status_history, public.analyst_conclusions, public.analyst_link_decisions,
                         public.analyst_relation_decisions FROM pegaso_portal;
        DROP OWNED BY pegaso_portal;
        BEGIN
            DROP ROLE pegaso_portal;
        EXCEPTION WHEN dependent_objects_still_exist THEN
            RAISE NOTICE 'El rol pegaso_portal se conserva: tiene permisos u objetos en otra base de datos del servidor';
        END;
    END IF;

    DELETE FROM public.pegaso_schema_migrations WHERE version = '013';
END $$;

COMMIT;
