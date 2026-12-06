-- =====================================================================
-- PEGASO 032 — Reversión de la capa de correlación multifuente
--
-- Revierte 032_cross_source_relations.sql. Seguro y acotado:
--   * Borra las relaciones PROPUESTAS por esta capa (method = 'cross_source')
--     que NO tengan ninguna decisión de analista (FK ON DELETE RESTRICT impide
--     borrar una relación ya validada/rechazada; esas se conservan).
--   * Elimina las funciones, la tabla de ventanas y los índices nuevos.
--   * Elimina las columnas link_class/association_basis (y sus CHECK).
--   * Quita la fila 032 de pegaso_schema_migrations.
--
-- No toca el correlador base, flow_exact, Isolation Forest ni las reglas de
-- prioridad. Idempotente.
-- Ejecutar con: psql -v ON_ERROR_STOP=1 -f 032_rollback.sql
-- =====================================================================

BEGIN;
SET LOCAL lock_timeout = '5s';

-- 1. Relaciones propuestas por la capa, sin decisión humana asociada.
DELETE FROM public.incident_relations r
WHERE r.method = 'cross_source'
  AND NOT EXISTS (SELECT 1 FROM public.analyst_relation_decisions d
                  WHERE d.incident_relation_id = r.id);

-- 2. Funciones.
DROP FUNCTION IF EXISTS public.pegaso_propose_relations_window_v1(timestamptz, timestamptz);
DROP FUNCTION IF EXISTS public.pegaso_propose_relations_v1(bigint);

-- 3. Tabla de ventanas.
DROP TABLE IF EXISTS public.cross_corr_windows_v1;

-- 4. Índices nuevos.
DROP INDEX IF EXISTS public.idx_security_events_dstip_time;
DROP INDEX IF EXISTS public.idx_incidents_src_ip_last_seen;

-- 5. Columnas y sus CHECK (DROP COLUMN elimina la restricción asociada).
ALTER TABLE public.incident_relations
    DROP CONSTRAINT IF EXISTS incident_relations_link_class_check,
    DROP CONSTRAINT IF EXISTS incident_relations_association_basis_check;
ALTER TABLE public.incident_relations
    DROP COLUMN IF EXISTS link_class,
    DROP COLUMN IF EXISTS association_basis;

-- 6. Registro de migración.
DELETE FROM public.pegaso_schema_migrations WHERE version = '032';

COMMIT;
