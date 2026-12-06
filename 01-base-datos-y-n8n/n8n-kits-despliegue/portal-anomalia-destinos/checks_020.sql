-- Comprobaciones de 020 (destinos y puertos de la anomalía: portal.evento_anomalia). Solo lee; todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE cols text; n_anom bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '020') THEN
        RAISE EXCEPTION '020 no figura en pegaso_schema_migrations';
    END IF;
    SELECT string_agg(attname, ',' ORDER BY attnum) INTO cols
    FROM pg_attribute WHERE attrelid = 'portal.evento_anomalia'::regclass AND attnum > 0 AND NOT attisdropped;
    IF cols <> 'evento,puntuacion,modelo,ventana,caracteristicas,percentil,destinos,puertos' THEN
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
DECLARE ev bigint; con_det bigint;
BEGIN
    SELECT evento INTO ev FROM portal.evento_anomalia ORDER BY evento DESC LIMIT 1;
    SELECT count(*) INTO con_det FROM portal.evento_anomalia WHERE destinos IS NOT NULL;
    RAISE NOTICE 'OK: pruebas de 020 (pegaso_portal lee destinos y puertos; último evento %, con destinos: %)',
        coalesce(ev::text, 'ninguno'), con_det;
END $$;
RESET ROLE;
ROLLBACK;
