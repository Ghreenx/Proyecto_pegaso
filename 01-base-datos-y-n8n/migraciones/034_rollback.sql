-- =====================================================================
-- PEGASO 034 — Reversión de la integración multifuente
-- Restaura portal.episodio_relaciones a la definición de 013 y elimina la
-- envoltura no bloqueante. Idempotente.
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

-- 1. Restaurar la vista tal como la define 013.
-- (DROP + CREATE: 034 añadió columnas y CREATE OR REPLACE no puede quitarlas.)
DROP VIEW IF EXISTS portal.episodio_relaciones;
CREATE VIEW portal.episodio_relaciones AS
SELECT x.episodio, r.incident_relation_id AS relacion,
       CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END AS otro_episodio,
       r.relation_type AS tipo, r.system_status AS estado_sistema, r.effective_status AS estado, r.method AS metodo,
       r.decided_by AS decidido_por, r.decided_at AS decidido_en, r.decision_reason AS motivo
FROM public.incident_relation_current_v1 r
CROSS JOIN LATERAL (VALUES (r.incident_id_a), (r.incident_id_b)) x(episodio);
GRANT SELECT ON portal.episodio_relaciones TO pegaso_portal;

-- 2. Quitar la envoltura no bloqueante.
DROP FUNCTION IF EXISTS public.pegaso_propose_relations_safe_v1(bigint);

-- 3. Registro de migración.
DELETE FROM public.pegaso_schema_migrations WHERE version = '034';

COMMIT;
