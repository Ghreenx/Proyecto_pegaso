-- =====================================================================
-- PEGASO 023 — Portal: pantalla de Activos (vista portal.activos)
--
-- Requiere 022. Añade la vista de solo lectura portal.activos sobre
-- public.asset_inventory (que pegaso_portal no puede leer directo), con los
-- datos del inventario más el nº de episodios y el último visto de cada IP.
-- Solo lectura; no toca tablas, datos, workflows ni reglas. Idempotente.
-- Reversión: 023_rollback.sql.
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '022') THEN
        RAISE EXCEPTION '023 requiere la migración 022';
    END IF;
END $$;

CREATE OR REPLACE VIEW portal.activos AS
SELECT a.ip_address                               AS ip_inet,   -- para filtrar por IP con el índice
       host(a.ip_address)                         AS ip,
       a.hostname,
       a.asset_name                               AS nombre,
       a.asset_type                               AS tipo,
       a.business_service                         AS servicio,
       a.criticality                              AS criticidad,
       a.active                                   AS activo,
       a.source                                   AS origen,
       a.updated_at                               AS actualizado,
       (SELECT count(*) FROM public.incidents i WHERE i.primary_src_ip = a.ip_address)    AS episodios,
       (SELECT max(i.last_seen) FROM public.incidents i WHERE i.primary_src_ip = a.ip_address) AS ultimo
FROM public.asset_inventory a;
COMMENT ON VIEW portal.activos IS
    'Inventario de activos (solo lectura) con nº de episodios y último visto por IP. Desde 023.';

GRANT SELECT ON portal.activos TO pegaso_portal;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('023', 'Portal: vista portal.activos (inventario de activos, solo lectura)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
