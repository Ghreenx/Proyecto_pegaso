-- =====================================================================
-- PEGASO 026 — Reversión
-- Quita el SELECT en ai_case_retrievals de pegaso_app. Aborta si hay
-- migraciones posteriores registradas. No borra datos.
-- Nota: revertir esto vuelve a romper el encolado del CBR (el INSERT ... RETURNING
-- necesita ese SELECT); normalmente no hay motivo para revertir.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '026') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 026 registradas';
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        REVOKE SELECT ON public.ai_case_retrievals FROM pegaso_app;
    END IF;

    DELETE FROM public.pegaso_schema_migrations WHERE version = '026';
END $$;

COMMIT;
