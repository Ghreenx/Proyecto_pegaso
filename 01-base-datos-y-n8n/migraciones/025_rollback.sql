-- =====================================================================
-- PEGASO 025 — Reversión
-- Aborta si hay migraciones posteriores, o si ya hay feedback de casos
-- (historial). Si no, quita las vistas, la tabla ai_case_feedback y revoca los
-- permisos del portal. No toca analyst_response_actions (es de la 024).
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '025') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 025 registradas';
    END IF;
    IF EXISTS (SELECT 1 FROM public.ai_case_feedback) THEN
        RAISE EXCEPTION 'Reversión abortada: ya hay feedback de casos (historial); revisar antes de revertir';
    END IF;

    DROP VIEW IF EXISTS portal.casos_similares;
    DROP VIEW IF EXISTS portal.casos_citados;
    DROP VIEW IF EXISTS portal.acciones;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_portal') THEN
        REVOKE INSERT ON public.analyst_response_actions, public.ai_case_feedback FROM pegaso_portal;
        REVOKE USAGE ON SEQUENCE public.analyst_response_actions_id_seq, public.ai_case_feedback_id_seq FROM pegaso_portal;
    END IF;

    DROP TRIGGER IF EXISTS trg_ai_case_feedback_check ON public.ai_case_feedback;
    DROP TRIGGER IF EXISTS trg_ai_case_feedback_append_only ON public.ai_case_feedback;
    DROP TABLE IF EXISTS public.ai_case_feedback;
    DROP FUNCTION IF EXISTS public.pegaso_ai_case_feedback_check();

    DELETE FROM public.pegaso_schema_migrations WHERE version = '025';
END $$;

COMMIT;
