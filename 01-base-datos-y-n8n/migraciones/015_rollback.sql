-- =====================================================================
-- PEGASO 015 — Reversión
-- Devuelve portal.evento_ti a la definición de 014 (sin metadata_evento,
-- metadata_cache ni vence_cache) y quita el registro de 015. No hay datos que perder: 015 solo
-- cambia una vista. Aborta si hay migraciones posteriores registradas.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '015') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 015 registradas';
    END IF;
END $$;

DROP VIEW IF EXISTS portal.evento_ti;
CREATE VIEW portal.evento_ti AS
SELECT se.id                                          AS evento,
       r.record ->> 'provider'                        AS proveedor,
       r.record ->> 'verdict'                         AS veredicto,
       r.record ->> 'provider_score'                  AS puntuacion,
       r.record -> 'metadata' ->> 'ioc_type'          AS tipo_ioc,
       r.record -> 'metadata' ->> 'port'              AS puerto_ioc,
       t.threat_type                                  AS tipo_amenaza,
       t.malware,
       t.confianza,
       t.consultado,
       -- 014: solo AbuseIPDB (en los demás proveedores, NULL)
       a.reportes,
       a.usuarios_reportan,
       a.ultimo_reporte,
       a.dias_reportes,
       a.tipo_uso,
       a.isp,
       a.dominio,
       a.pais,
       a.lista_blanca,
       a.tor,
       a.consultado_evento,
       a.categorias,
       a.reportes_recibidos,
       a.reportes_recortados,
       CASE WHEN r.record ->> 'provider' = 'AbuseIPDB' THEN t.comentarios END AS comentarios
FROM public.security_events se
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                             THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r(record)
LEFT JOIN LATERAL (
    SELECT coalesce(x.metadata ->> 'threat_type', x.raw_response #>> '{data,0,threat_type}', x.raw_response ->> 'threat_type') AS threat_type,
           coalesce(x.metadata ->> 'malware', x.raw_response #>> '{data,0,malware_printable}', x.raw_response ->> 'malware_printable') AS malware,
           coalesce(x.metadata ->> 'confidence_level', x.raw_response #>> '{data,0,confidence_level}', x.raw_response ->> 'confidence_level') AS confianza,
           x.queried_at AS consultado,
           CASE WHEN jsonb_typeof(x.raw_response #> '{data,reports_latest}') = 'array' THEN x.raw_response #> '{data,reports_latest}' END AS comentarios
    FROM public.threat_intelligence x
    WHERE x.provider = r.record ->> 'provider'
      AND x.indicator_value IN (host(se.dst_ip), host(se.dst_ip) || ':' || se.dst_port::text)
    ORDER BY x.queried_at DESC LIMIT 1
) t ON true
LEFT JOIN LATERAL (
    -- Lectura defensiva: un valor con otro formato queda en NULL en lugar de romper la vista.
    SELECT CASE WHEN m ->> 'total_reports' ~ '^[0-9]{1,9}$' THEN (m ->> 'total_reports')::integer END        AS reportes,
           CASE WHEN m ->> 'distinct_users' ~ '^[0-9]{1,9}$' THEN (m ->> 'distinct_users')::integer END      AS usuarios_reportan,
           CASE WHEN m ->> 'last_reported_at' ~ '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[T ]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                THEN (m ->> 'last_reported_at')::timestamptz END                                                AS ultimo_reporte,
           CASE WHEN m ->> 'max_age_in_days' ~ '^[0-9]{1,3}$' THEN (m ->> 'max_age_in_days')::integer END    AS dias_reportes,
           m ->> 'usage_type'                                                                                    AS tipo_uso,
           m ->> 'isp'                                                                                           AS isp,
           m ->> 'domain'                                                                                        AS dominio,
           m ->> 'country_code'                                                                                  AS pais,
           CASE m ->> 'is_whitelisted' WHEN 'true' THEN true WHEN 'false' THEN false END                         AS lista_blanca,
           CASE m ->> 'is_tor' WHEN 'true' THEN true WHEN 'false' THEN false END                                 AS tor,
           CASE WHEN r.record ->> 'queried_at' ~ '^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])[T ]([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                THEN (r.record ->> 'queried_at')::timestamptz END                                               AS consultado_evento,
           CASE WHEN jsonb_typeof(m #> '{reports_summary,categories}') = 'object' THEN m #> '{reports_summary,categories}' END AS categorias,
           CASE WHEN m #>> '{reports_summary,reports_in_response}' ~ '^[0-9]{1,9}$'
                THEN (m #>> '{reports_summary,reports_in_response}')::integer END                              AS reportes_recibidos,
           CASE m #>> '{reports_summary,truncated}' WHEN 'true' THEN true WHEN 'false' THEN false END           AS reportes_recortados
    FROM (SELECT CASE WHEN jsonb_typeof(r.record -> 'metadata') = 'object' THEN r.record -> 'metadata' ELSE '{}'::jsonb END AS m) md
    WHERE r.record ->> 'provider' = 'AbuseIPDB'
) a ON true;
COMMENT ON VIEW portal.evento_ti IS
    'Registros de TI de cada evento (proveedor, veredicto) con tipo de amenaza y malware de la respuesta guardada del proveedor. '
    'Desde 014, para AbuseIPDB: reportes, usuarios que reportan, último reporte, días consultados, tipo de uso, ISP, dominio, país, '
    'lista blanca, Tor y hora de la consulta, tal como se guardaron con el evento.';

GRANT SELECT ON portal.evento_ti TO pegaso_portal;

DELETE FROM public.pegaso_schema_migrations WHERE version = '015';

COMMIT;
