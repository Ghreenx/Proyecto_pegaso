-- Comprobaciones de 017 (lo que se sabe de cada IP: portal.ip_ti) en producción. Solo lee; todo se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE cols text; n_ip bigint; n_cero bigint; n_bajo bigint; n_alto bigint; n_isp bigint; n_vig bigint; n_otras bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '017') THEN
        RAISE EXCEPTION '017 no figura en pegaso_schema_migrations';
    END IF;
    SELECT string_agg(attname, ',' ORDER BY attnum) INTO cols
    FROM pg_attribute WHERE attrelid = 'portal.ip_ti'::regclass AND attnum > 0 AND NOT attisdropped;
    IF cols <> 'indicador,ip,puerto_ioc,proveedor,puntuacion,veredicto,consultado,vence,vigente,tipo_uso,isp,dominio,pais,lista_blanca,tor,'
              || 'reportes,usuarios_reportan,ultimo_reporte,dias_reportes,nombres,metadata' THEN
        RAISE EXCEPTION 'columnas de portal.ip_ti inesperadas: %', cols;
    END IF;
    IF NOT has_table_privilege('pegaso_portal', 'portal.ip_ti', 'SELECT')
       OR has_table_privilege('pegaso_portal', 'public.threat_intelligence', 'SELECT') THEN
        RAISE EXCEPTION 'permisos de pegaso_portal inesperados';
    END IF;
    SELECT count(*), count(*) FILTER (WHERE puntuacion = 0), count(*) FILTER (WHERE puntuacion > 0 AND puntuacion < 25),
           count(*) FILTER (WHERE puntuacion >= 25), count(*) FILTER (WHERE isp IS NOT NULL), count(*) FILTER (WHERE vigente)
      INTO n_ip, n_cero, n_bajo, n_alto, n_isp, n_vig
    FROM portal.ip_ti WHERE proveedor = 'AbuseIPDB';
    SELECT count(*) INTO n_otras FROM portal.ip_ti WHERE proveedor <> 'AbuseIPDB';
    RAISE NOTICE 'AbuseIPDB: % IP (% con 0 %%, % de 1 a 24 %%, % de 25 %% o más), % con ISP, % vigentes; otras fuentes: % IP',
        n_ip, n_cero, n_bajo, n_alto, n_isp, n_vig, n_otras;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE ip_d text; n bigint;
BEGIN
    SELECT destino_ip INTO ip_d FROM portal.eventos WHERE destino_ip IS NOT NULL AND hora > now() - interval '1 day'
    ORDER BY evento DESC LIMIT 1;
    SELECT count(*) INTO n FROM portal.ip_ti WHERE ip = ip_d;
    RAISE NOTICE 'OK: pruebas de 017 (pegaso_portal lee portal.ip_ti; destino del último evento del día: %, % fuente(s) con datos)',
        coalesce(ip_d, 'ninguno'), n;
END $$;
RESET ROLE;
ROLLBACK;
