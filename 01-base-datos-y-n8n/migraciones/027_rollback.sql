-- =====================================================================
-- PEGASO 027 — Reversión
-- Quita las vistas y la tabla de conteos de la compuerta. Aborta si hay
-- migraciones posteriores registradas. Borra los conteos cargados.
-- =====================================================================
BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '027') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 027 registradas';
    END IF;
END $$;

DROP VIEW IF EXISTS public.gate_volume_daily_v1;
DROP VIEW IF EXISTS public.gate_route_daily_v1;
DROP TABLE IF EXISTS public.gate_stat_rows;

DELETE FROM public.pegaso_schema_migrations WHERE version = '027';

COMMIT;
