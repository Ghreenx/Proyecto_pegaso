-- =====================================================================
-- PEGASO 014 — Portal: datos y motivo de los reportes de AbuseIPDB
--
-- Requiere 013. Aprobado por Leonardo el 2026-10-16
-- (docs/fase5/abuseipdb-motivo-y-cupo.md, §2.2: A0, A2 y A5).
--
-- Solo reemplaza la vista portal.evento_ti: las 10 columnas de 013 quedan
-- igual y en el mismo orden, y se añaden al final, para los registros de
-- AbuseIPDB:
--   * lo que la consulta ya devolvía y n8n copia en el evento
--     (extensions.threat_intelligence.records[].metadata): número de
--     reportes, usuarios que reportan, último reporte, días consultados,
--     tipo de uso, ISP, dominio, país, lista blanca, Tor y hora de la
--     consulta (A0: se ve ya, sin cambiar n8n);
--   * el motivo, cuando la consulta pida verbose (Discovery v2):
--     recuento por categoría y reportes recibidos (metadata.reports_summary,
--     congelado en el evento) y los últimos comentarios de la caché de la IP
--     (raw_response.data.reports_latest, de la consulta más reciente).
-- Los comentarios son texto de terceros: el portal los muestra escapados.
-- No toca tablas, n8n, reglas ni datos; no gasta consultas de AbuseIPDB.
-- Idempotente. Reversión: 014_rollback.sql.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '013') THEN
        RAISE EXCEPTION '014 requiere la migración 013';
    END IF;
END $$;

CREATE OR REPLACE VIEW portal.evento_ti AS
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

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('014', 'Portal: datos y motivo de los reportes de AbuseIPDB en portal.evento_ti (A0, A2, A5)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
