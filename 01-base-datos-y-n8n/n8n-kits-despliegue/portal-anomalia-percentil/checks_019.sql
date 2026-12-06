-- Comprobaciones de 019 (percentil de la anomalía: portal.evento_anomalia) en producción. Solo lee; todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE cols text; n_anom bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '019') THEN
        RAISE EXCEPTION '019 no figura en pegaso_schema_migrations';
    END IF;
    SELECT string_agg(attname, ',' ORDER BY attnum) INTO cols
    FROM pg_attribute WHERE attrelid = 'portal.evento_anomalia'::regclass AND attnum > 0 AND NOT attisdropped;
    IF cols <> 'evento,puntuacion,modelo,ventana,caracteristicas,percentil' THEN
        RAISE EXCEPTION 'columnas de portal.evento_anomalia inesperadas: %', cols;
    END IF;
    IF NOT has_table_privilege('pegaso_portal', 'portal.evento_anomalia', 'SELECT')
       OR has_table_privilege('pegaso_portal', 'public.security_events', 'SELECT') THEN
        RAISE EXCEPTION 'permisos de pegaso_portal inesperados';
    END IF;
    SELECT count(*) INTO n_anom FROM portal.evento_anomalia;
    RAISE NOTICE 'Anomalías: % eventos con características', n_anom;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE ev bigint; pc numeric;
BEGIN
    SELECT evento, percentil INTO ev, pc FROM portal.evento_anomalia ORDER BY evento DESC LIMIT 1;
    IF pc IS NOT NULL AND (pc < 0 OR pc > 100) THEN
        RAISE EXCEPTION 'percentil fuera de rango: %', pc;
    END IF;
    RAISE NOTICE 'OK: pruebas de 019 (pegaso_portal lee el percentil; último evento %, percentil %)',
        coalesce(ev::text, 'ninguno'), coalesce(pc::text, '-');
END $$;
RESET ROLE;
ROLLBACK;
