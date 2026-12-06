-- Reversión de 022: quita las vistas de resumen del tablero. Solo lectura; no tienen dependientes.
BEGIN;
SET LOCAL lock_timeout = '5s';

DROP VIEW IF EXISTS portal.panel_eventos_dia;
DROP VIEW IF EXISTS portal.panel_ti;
DROP VIEW IF EXISTS portal.panel_anomalias;

DELETE FROM public.pegaso_schema_migrations WHERE version = '022';

COMMIT;
