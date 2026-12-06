-- =====================================================================
-- PEGASO 029 — Reversión de la exportación de la evaluación
--
-- Elimina el esquema `eval` y todo lo que creó la 029 (vistas, funciones,
-- tablas de seudónimos y de muestras). No toca nada de producción.
-- Guardado contra ejecutar si hay una migración posterior que dependa de esto.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '029') THEN
        RAISE EXCEPTION 'No se revierte 029: existe una migración posterior (%). Revísala primero.',
            (SELECT max(version) FROM public.pegaso_schema_migrations WHERE version > '029');
    END IF;
END $$;

DROP SCHEMA IF EXISTS eval CASCADE;

DELETE FROM public.pegaso_schema_migrations WHERE version = '029';

COMMIT;
