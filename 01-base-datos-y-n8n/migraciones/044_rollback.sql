-- =====================================================================
-- Reversión de 044 — quita el statement_timeout del proponedor de ventana.
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

ALTER FUNCTION public.pegaso_propose_relations_window_v1(timestamptz, timestamptz) RESET statement_timeout;

DELETE FROM public.pegaso_schema_migrations WHERE version = '044';

COMMIT;
