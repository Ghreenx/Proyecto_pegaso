-- Comprobaciones de 023 (vista portal.activos) en producción. Solo lee; todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE n bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '023') THEN
        RAISE EXCEPTION '023 no figura en pegaso_schema_migrations';
    END IF;
    IF to_regclass('portal.activos') IS NULL THEN
        RAISE EXCEPTION 'falta la vista portal.activos';
    END IF;
    IF NOT has_table_privilege('pegaso_portal', 'portal.activos', 'SELECT')
       OR has_table_privilege('pegaso_portal', 'public.asset_inventory', 'SELECT') THEN
        RAISE EXCEPTION 'permisos de pegaso_portal inesperados';
    END IF;
    SELECT count(*) INTO n FROM portal.activos;
    RAISE NOTICE 'Activos: % en el inventario', n;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE n bigint;
BEGIN
    SELECT count(*) INTO n FROM portal.activos;
    RAISE NOTICE 'OK: pruebas de 023 (pegaso_portal lee portal.activos; % filas)', n;
END $$;
RESET ROLE;
ROLLBACK;
