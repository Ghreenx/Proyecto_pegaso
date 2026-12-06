-- =====================================================================
-- PEGASO 015 — Portal: motivo de la TI para cualquier fuente
--
-- Requiere 014. Pedido de Leonardo el 2026-10-17: ver el motivo (categoría,
-- tipo de amenaza) en el recuadro «Tipo de amenaza», para TODAS las fuentes
-- de IOC (ThreatFox, URLhaus, AbuseIPDB y las que se añadan), también en
-- eventos guardados antes de que la consulta trajera el motivo.
-- (docs/fase5/abuseipdb-motivo-y-cupo.md, §8.2)
--
-- Solo reemplaza la vista portal.evento_ti: las 25 columnas de 014 quedan
-- igual y en el mismo orden, y se añaden al final, para cualquier proveedor:
--   * metadata_evento: la metadata del registro de TI guardado con el evento
--     (lo que PEGASO sabía al procesarlo);
--   * metadata_cache: la metadata de la consulta MÁS RECIENTE de ese
--     indicador en esa fuente (threat_intelligence);
--   * vence_cache: cuándo vence esa consulta.
-- El portal elige qué mostrar con un adaptador por fuente (portal/app/motivos.py):
-- una fuente nueva solo necesita su adaptador, no otra migración.
-- No toca tablas, n8n, reglas ni datos; no gasta consultas.
-- Idempotente. Reversión: 015_rollback.sql (vuelve a la vista de 014).
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '014') THEN
        RAISE EXCEPTION '015 requiere la migración 014';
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
       CASE WHEN r.record ->> 'provider' = 'AbuseIPDB' THEN t.comentarios END AS comentarios,
       -- 015 (cualquier fuente de TI): la metadata del registro guardado con el evento y la de la consulta MÁS RECIENTE
       -- de ese indicador en esa fuente, y cuándo vence. El portal saca de ahí el motivo con un adaptador por fuente.
       CASE WHEN jsonb_typeof(r.record -> 'metadata') = 'object' THEN r.record -> 'metadata' END AS metadata_evento,
       t.metadata_cache,
       t.vence_cache
FROM public.security_events se
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                             THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r(record)
LEFT JOIN LATERAL (
    SELECT coalesce(x.metadata ->> 'threat_type', x.raw_response #>> '{data,0,threat_type}', x.raw_response ->> 'threat_type') AS threat_type,
           coalesce(x.metadata ->> 'malware', x.raw_response #>> '{data,0,malware_printable}', x.raw_response ->> 'malware_printable') AS malware,
           coalesce(x.metadata ->> 'confidence_level', x.raw_response #>> '{data,0,confidence_level}', x.raw_response ->> 'confidence_level') AS confianza,
           x.queried_at AS consultado,
           CASE WHEN jsonb_typeof(x.raw_response #> '{data,reports_latest}') = 'array' THEN x.raw_response #> '{data,reports_latest}' END AS comentarios,
           x.metadata AS metadata_cache,
           x.expires_at AS vence_cache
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
    'lista blanca, Tor y hora de la consulta, tal como se guardaron con el evento, y el motivo (categorías y comentarios). '
    'Desde 015, para cualquier fuente: metadata del registro guardado con el evento (metadata_evento), la de la consulta más '
    'reciente del indicador (metadata_cache) y cuándo vence (vence_cache): el portal saca el motivo con un adaptador por fuente.';

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('015', 'Portal: motivo de la TI para cualquier fuente (metadata_evento, metadata_cache, vence_cache en portal.evento_ti)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
