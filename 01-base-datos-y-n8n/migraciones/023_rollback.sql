-- Reversión de 023: quita la vista portal.activos. Solo lectura; no tiene dependientes.
BEGIN;
SET LOCAL lock_timeout = '5s';
DROP VIEW IF EXISTS portal.activos;
DELETE FROM public.pegaso_schema_migrations WHERE version = '023';
COMMIT;
