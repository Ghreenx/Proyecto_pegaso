-- Comprobaciones de 015 (motivo de la TI para cualquier fuente en portal.evento_ti) en producción. Todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE cols text; n_rec bigint; n_meta bigint; n_cache bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '015') THEN
        RAISE EXCEPTION '015 no figura en pegaso_schema_migrations';
    END IF;
    SELECT string_agg(attname, ',' ORDER BY attnum) INTO cols
    FROM pg_attribute WHERE attrelid = 'portal.evento_ti'::regclass AND attnum > 0 AND NOT attisdropped;
    IF cols <> 'evento,proveedor,veredicto,puntuacion,tipo_ioc,puerto_ioc,tipo_amenaza,malware,confianza,consultado,'
              || 'reportes,usuarios_reportan,ultimo_reporte,dias_reportes,tipo_uso,isp,dominio,pais,lista_blanca,tor,consultado_evento,'
              || 'categorias,reportes_recibidos,reportes_recortados,comentarios,metadata_evento,metadata_cache,vence_cache' THEN
        RAISE EXCEPTION 'columnas de portal.evento_ti inesperadas: %', cols;
    END IF;
    IF NOT has_table_privilege('pegaso_portal', 'portal.evento_ti', 'SELECT')
       OR has_table_privilege('pegaso_portal', 'public.threat_intelligence', 'SELECT') THEN
        RAISE EXCEPTION 'permisos de pegaso_portal inesperados';
    END IF;
    SELECT count(*), count(*) FILTER (WHERE metadata_evento IS NOT NULL), count(*) FILTER (WHERE metadata_cache IS NOT NULL)
      INTO n_rec, n_meta, n_cache
    FROM portal.evento_ti WHERE evento IN (SELECT id FROM public.security_events ORDER BY id DESC LIMIT 2000);
    RAISE NOTICE 'en los 2000 eventos más recientes: % registros de TI, % con metadata del evento, % con consulta en la caché', n_rec, n_meta, n_cache;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE ev bigint; n bigint;
BEGIN
    SELECT max(evento) INTO ev FROM portal.eventos WHERE fuente = 'Destination Discovery' AND hora > now() - interval '1 day';
    SELECT count(*) INTO n FROM portal.evento_ti WHERE evento = ev AND metadata_cache IS NOT NULL;
    RAISE NOTICE 'OK: pruebas de 015 (pegaso_portal lee portal.evento_ti; último evento de Discovery del día: %, % registro(s) con consulta en la caché)',
        coalesce(ev::text, 'ninguno'), n;
END $$;
RESET ROLE;
ROLLBACK;
