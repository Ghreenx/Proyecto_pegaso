-- Comprobaciones de 014 (datos de AbuseIPDB en portal.evento_ti) en producción. Todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE cols text; n_rec bigint; n_ok bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '014') THEN
        RAISE EXCEPTION '014 no figura en pegaso_schema_migrations';
    END IF;
    SELECT string_agg(attname, ',' ORDER BY attnum) INTO cols
    FROM pg_attribute WHERE attrelid = 'portal.evento_ti'::regclass AND attnum > 0 AND NOT attisdropped;
    IF cols <> 'evento,proveedor,veredicto,puntuacion,tipo_ioc,puerto_ioc,tipo_amenaza,malware,confianza,consultado,'
              || 'reportes,usuarios_reportan,ultimo_reporte,dias_reportes,tipo_uso,isp,dominio,pais,lista_blanca,tor,consultado_evento,'
              || 'categorias,reportes_recibidos,reportes_recortados,comentarios' THEN
        RAISE EXCEPTION 'columnas de portal.evento_ti inesperadas: %', cols;
    END IF;
    IF NOT has_table_privilege('pegaso_portal', 'portal.evento_ti', 'SELECT') THEN
        RAISE EXCEPTION 'pegaso_portal no puede leer portal.evento_ti';
    END IF;
    IF has_table_privilege('pegaso_portal', 'public.threat_intelligence', 'SELECT') OR has_table_privilege('pegaso_portal', 'public.security_events', 'SELECT') THEN
        RAISE EXCEPTION 'pegaso_portal tiene más permisos de los previstos';
    END IF;
    -- Las mismas lecturas que la vista, sobre TODOS los registros de AbuseIPDB guardados: si algún valor la rompiera, falla aquí
    SELECT count(*), count(*) FILTER (WHERE a.reportes IS NOT NULL AND a.consultado_evento IS NOT NULL) INTO n_rec, n_ok
    FROM portal.evento_ti a
    WHERE a.proveedor = 'AbuseIPDB' AND a.evento IN (SELECT id FROM public.security_events ORDER BY id DESC LIMIT 2000);
    PERFORM count(*) FROM public.security_events se
    CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                                 THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r(record)
    CROSS JOIN LATERAL (SELECT CASE WHEN jsonb_typeof(r.record -> 'metadata') = 'object' THEN r.record -> 'metadata' ELSE '{}'::jsonb END AS m) md
    WHERE r.record ->> 'provider' = 'AbuseIPDB'
      AND (CASE WHEN m ->> 'total_reports' ~ '^[0-9]{1,9}$' THEN (m ->> 'total_reports')::integer END,
           CASE WHEN m ->> 'distinct_users' ~ '^[0-9]{1,9}$' THEN (m ->> 'distinct_users')::integer END,
           CASE WHEN m ->> 'last_reported_at' ~ '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[T ]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                THEN (m ->> 'last_reported_at')::timestamptz END,
           CASE WHEN m ->> 'max_age_in_days' ~ '^[0-9]{1,3}$' THEN (m ->> 'max_age_in_days')::integer END,
           CASE WHEN m #>> '{reports_summary,reports_in_response}' ~ '^[0-9]{1,9}$' THEN (m #>> '{reports_summary,reports_in_response}')::integer END,
           CASE WHEN r.record ->> 'queried_at' ~ '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[T ]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                THEN (r.record ->> 'queried_at')::timestamptz END) IS NOT NULL;
    RAISE NOTICE 'lectura completa sin errores; en los 2000 eventos más recientes: % registros de AbuseIPDB, % con reportes y hora de consulta', n_rec, n_ok;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE ev bigint; n bigint;
BEGIN
    SELECT max(evento) INTO ev FROM portal.eventos WHERE fuente = 'Destination Discovery' AND hora > now() - interval '1 day';
    SELECT count(*) INTO n FROM portal.evento_ti WHERE evento = ev;
    BEGIN
        PERFORM 1 FROM public.threat_intelligence LIMIT 1;
        RAISE EXCEPTION 'pegaso_portal pudo leer threat_intelligence';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RAISE NOTICE 'OK: pruebas de 014 (pegaso_portal lee portal.evento_ti; último evento de Discovery del día: %, con % registro(s) de TI)', coalesce(ev::text, 'ninguno'), n;
END $$;
RESET ROLE;
ROLLBACK;
