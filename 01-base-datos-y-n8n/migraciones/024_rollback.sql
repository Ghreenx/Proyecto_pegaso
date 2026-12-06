-- =====================================================================
-- PEGASO 024 — Reversión
-- Aborta si hay migraciones posteriores, o si ya hay acciones del analista o
-- recuperaciones de casos (son historial). Si no, quita la función, las vistas
-- y las tablas del CBR, y revoca los permisos.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '024') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 024 registradas';
    END IF;
    IF EXISTS (SELECT 1 FROM public.analyst_response_actions) THEN
        RAISE EXCEPTION 'Reversión abortada: ya hay acciones del analista (historial); revisar antes de revertir';
    END IF;
    IF EXISTS (SELECT 1 FROM public.ai_case_retrievals) THEN
        RAISE EXCEPTION 'Reversión abortada: ya hay recuperaciones de casos (historial); revisar antes de revertir';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        REVOKE INSERT ON public.ai_case_retrievals FROM pegaso_app;
        REVOKE USAGE ON SEQUENCE public.ai_case_retrievals_id_seq FROM pegaso_app;
    END IF;

    DROP FUNCTION IF EXISTS public.pegaso_case_similarity_v1(bigint, integer, numeric);
    DROP VIEW IF EXISTS public.case_bank_v1;
    DROP VIEW IF EXISTS public.case_profile_v1;
    DROP FUNCTION IF EXISTS public.pegaso_jaccard(text[], text[]);
    DROP TABLE IF EXISTS public.ai_case_retrievals;
    DROP TABLE IF EXISTS public.analyst_response_actions;

    DELETE FROM public.pegaso_schema_migrations WHERE version = '024';
END $$;

COMMIT;
