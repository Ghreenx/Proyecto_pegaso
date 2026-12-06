-- Comprobaciones de 022 (vistas del tablero) en producción. Solo lee; todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE dias bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '022') THEN
        RAISE EXCEPTION '022 no figura en pegaso_schema_migrations';
    END IF;
    IF to_regclass('portal.panel_eventos_dia') IS NULL
       OR to_regclass('portal.panel_ti') IS NULL
       OR to_regclass('portal.panel_anomalias') IS NULL THEN
        RAISE EXCEPTION 'faltan vistas del tablero';
    END IF;
    IF NOT (has_table_privilege('pegaso_portal', 'portal.panel_eventos_dia', 'SELECT')
            AND has_table_privilege('pegaso_portal', 'portal.panel_ti', 'SELECT')
            AND has_table_privilege('pegaso_portal', 'portal.panel_anomalias', 'SELECT'))
       OR has_table_privilege('pegaso_portal', 'public.security_events', 'SELECT') THEN
        RAISE EXCEPTION 'permisos de pegaso_portal inesperados';
    END IF;
    SELECT count(*) INTO dias FROM portal.panel_eventos_dia;
    RAISE NOTICE 'Tablero: % días con eventos (7 días)', dias;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE t bigint; a bigint;
BEGIN
    SELECT en_listas INTO t FROM portal.panel_ti;
    SELECT total INTO a FROM portal.panel_anomalias;
    RAISE NOTICE 'OK: pruebas de 022 (pegaso_portal lee el tablero; en_listas=%, anomalias=%)',
        coalesce(t::text, '0'), coalesce(a::text, '0');
END $$;
RESET ROLE;
ROLLBACK;
