-- Comprobaciones de 016 (ti_lookup_queue) en producción. Todo se DESHACE, incluida la prueba de escritura como pegaso_app.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE cols text;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '016') THEN
        RAISE EXCEPTION '016 no figura en pegaso_schema_migrations';
    END IF;
    SELECT string_agg(attname, ',' ORDER BY attnum) INTO cols
    FROM pg_attribute WHERE attrelid = 'public.ti_lookup_queue'::regclass AND attnum > 0 AND NOT attisdropped;
    IF cols <> 'provider_key,dia_cupo,indicator_value,first_requested_at,last_requested_at,request_count,last_reason,reasons,workflow_name,sources,last_request' THEN
        RAISE EXCEPTION 'columnas de ti_lookup_queue inesperadas: %', cols;
    END IF;
    IF NOT (has_table_privilege('pegaso_app', 'public.ti_lookup_queue', 'SELECT') AND has_table_privilege('pegaso_app', 'public.ti_lookup_queue', 'INSERT')
            AND has_table_privilege('pegaso_app', 'public.ti_lookup_queue', 'UPDATE')) THEN
        RAISE EXCEPTION 'pegaso_app no puede leer, insertar o actualizar ti_lookup_queue';
    END IF;
    IF has_table_privilege('pegaso_app', 'public.ti_lookup_queue', 'DELETE') OR has_table_privilege('pegaso_reader', 'public.ti_lookup_queue', 'SELECT')
       OR has_table_privilege('pegaso_portal', 'public.ti_lookup_queue', 'SELECT') THEN
        RAISE EXCEPTION 'permisos de ti_lookup_queue más amplios de lo previsto';
    END IF;
END $$;

-- Prueba de escritura con la cuenta de n8n: la misma inserción con conflicto que hace Discovery v3 (se deshace)
SET LOCAL ROLE pegaso_app;
INSERT INTO public.ti_lookup_queue AS q (provider_key, dia_cupo, indicator_value, last_reason, reasons, sources)
VALUES ('checks_016', (now() AT TIME ZONE 'UTC')::date, '192.0.2.1', 'ritmo', '{"ritmo": 1}', ARRAY['192.168.0.1'])
ON CONFLICT (provider_key, dia_cupo, indicator_value) DO UPDATE SET request_count = q.request_count + 1;
INSERT INTO public.ti_lookup_queue AS q (provider_key, dia_cupo, indicator_value, last_reason, reasons, sources)
VALUES ('checks_016', (now() AT TIME ZONE 'UTC')::date, '192.0.2.1', 'ritmo', '{"ritmo": 1}', ARRAY['192.168.0.1'])
ON CONFLICT (provider_key, dia_cupo, indicator_value) DO UPDATE SET request_count = q.request_count + 1;
DO $$
DECLARE n int;
BEGIN
    SELECT request_count INTO n FROM public.ti_lookup_queue WHERE provider_key = 'checks_016';
    IF n IS DISTINCT FROM 2 THEN RAISE EXCEPTION 'la escritura como pegaso_app no dio 1 fila con 2 peticiones (%)', n; END IF;
    RAISE NOTICE 'OK: pruebas de 016 (estructura, permisos y escritura como pegaso_app; se deshace)';
END $$;
RESET ROLE;
ROLLBACK;
