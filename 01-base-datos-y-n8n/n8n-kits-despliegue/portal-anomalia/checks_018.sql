-- Comprobaciones de 018 (características de la anomalía: portal.evento_anomalia) en producción. Solo lee; todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE cols text; n_anom bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '018') THEN
        RAISE EXCEPTION '018 no figura en pegaso_schema_migrations';
    END IF;
    SELECT string_agg(attname, ',' ORDER BY attnum) INTO cols
    FROM pg_attribute WHERE attrelid = 'portal.evento_anomalia'::regclass AND attnum > 0 AND NOT attisdropped;
    IF cols <> 'evento,puntuacion,modelo,ventana,caracteristicas' THEN
        RAISE EXCEPTION 'columnas de portal.evento_anomalia inesperadas: %', cols;
    END IF;
    -- pegaso_portal puede leer la vista, pero NO la tabla security_events
    IF NOT has_table_privilege('pegaso_portal', 'portal.evento_anomalia', 'SELECT')
       OR has_table_privilege('pegaso_portal', 'public.security_events', 'SELECT') THEN
        RAISE EXCEPTION 'permisos de pegaso_portal inesperados';
    END IF;
    SELECT count(*) INTO n_anom FROM portal.evento_anomalia;
    RAISE NOTICE 'Anomalías: % eventos con características de comportamiento', n_anom;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE ev bigint; car jsonb; n_claves int;
BEGIN
    SELECT evento, caracteristicas INTO ev, car FROM portal.evento_anomalia
    ORDER BY evento DESC LIMIT 1;
    n_claves := CASE WHEN jsonb_typeof(car) = 'object' THEN (SELECT count(*) FROM jsonb_object_keys(car)) ELSE 0 END;
    RAISE NOTICE 'OK: pruebas de 018 (pegaso_portal lee portal.evento_anomalia; último evento anómalo: %, % características)',
        coalesce(ev::text, 'ninguno'), n_claves;
END $$;
RESET ROLE;
ROLLBACK;
