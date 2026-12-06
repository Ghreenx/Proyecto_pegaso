-- =====================================================================
-- PEGASO 050 — Reversión. Quita la vista portal.episodio_attack y la
-- tabla de mapeo attack_technique_map. Idempotente. No deja rastro.
-- =====================================================================
BEGIN;

DROP VIEW IF EXISTS portal.episodio_attack;
DROP TABLE IF EXISTS public.attack_technique_map;

DELETE FROM public.pegaso_schema_migrations WHERE version = '050';

COMMIT;
