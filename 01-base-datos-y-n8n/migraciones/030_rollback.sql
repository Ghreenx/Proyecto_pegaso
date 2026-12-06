-- Reversión de 030 (informes de escenarios en el portal).
-- Quita las vistas del portal y los permisos que dio 030. Deja eval.anonimizar y
-- eval.v_analisis_anon, porque también los usa el kit de exportación
-- (deploy/eval/exportar/anonimizar.sql).
BEGIN;

DROP VIEW IF EXISTS portal.analisis_anon;
DROP VIEW IF EXISTS portal.escenario_episodios;
DROP VIEW IF EXISTS portal.escenarios;

REVOKE EXECUTE ON FUNCTION eval.es_interna(inet), eval.seudo(inet), eval.anonimizar(text) FROM pegaso_portal;
REVOKE SELECT ON eval.pseudonimos FROM pegaso_portal;
REVOKE USAGE ON SCHEMA eval FROM pegaso_portal;

DELETE FROM public.pegaso_schema_migrations WHERE version = '030';

COMMIT;
