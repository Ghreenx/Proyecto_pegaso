-- =====================================================================
-- PEGASO 016 — Reversión
-- Quita ti_lookup_queue y el registro de 016. Se NIEGA si la tabla ya tiene
-- filas (es el registro de la demanda; no se borra sin revisarlo) o si hay
-- migraciones posteriores. Para volver atrás en funcionamiento basta con
-- publicar de nuevo Destination Discovery v2: la tabla se queda sin uso.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '016') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 016 registradas';
    END IF;
    IF to_regclass('public.ti_lookup_queue') IS NOT NULL AND EXISTS (SELECT 1 FROM public.ti_lookup_queue) THEN
        RAISE EXCEPTION 'Reversión abortada: ti_lookup_queue ya tiene filas (registro de la demanda); revisar antes de revertir';
    END IF;
END $$;

DROP TABLE IF EXISTS public.ti_lookup_queue;
DELETE FROM public.pegaso_schema_migrations WHERE version = '016';

COMMIT;
