-- =====================================================================
-- PEGASO 021 — Portal: reputación de AbuseIPDB por evento en el explorador
--
-- Requiere 020. Amplía la vista portal.eventos con una columna calculada,
-- reputacion_abuseipdb: la confianza de abuso (provider_score) del registro
-- de TI de AbuseIPDB del evento, si lo tiene. Así el explorador «Descubrir
-- eventos» puede MOSTRAR y FILTRAR la reputación (hoy solo se ve en la ficha).
--
-- Solo lectura; no toca tablas, datos, workflows ni reglas. Aditiva:
-- CREATE OR REPLACE añade la columna al final (no cambia las existentes), así
-- que portal.episodio_evidencia, que depende de esta vista, no se ve afectada.
-- Idempotente. Reversión: 021_rollback.sql.
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '020') THEN
        RAISE EXCEPTION '021 requiere la migración 020';
    END IF;
END $$;

CREATE OR REPLACE VIEW portal.eventos AS
SELECT se.id                                                  AS evento,
       se.event_time                                          AS hora,
       se.ingested_at                                         AS ingresado,
       se.source_product                                      AS fuente,
       se.sensor,
       se.site                                                AS sitio,
       se.event_class                                         AS clase,
       se.route                                               AS ruta,
       se.route_reason                                        AS motivo_ruta,
       host(se.src_ip)                                        AS origen_ip,
       se.src_port                                            AS origen_puerto,
       se.raw_event #>> '{src,zone}'                          AS origen_zona,
       host(se.dst_ip)                                        AS destino_ip,
       se.dst_port                                            AS destino_puerto,
       se.raw_event #>> '{dst,zone}'                          AS destino_zona,
       se.transport                                           AS protocolo,
       se.application                                         AS aplicacion,
       se.direction                                           AS sentido,
       coalesce(se.raw_event #>> '{event,action}', se.extensions #>> '{firewall,action}') AS accion,
       se.detection_signature                                 AS firma,
       se.detection_category                                  AS categoria,
       se.source_severity                                     AS severidad,
       se.dns_query                                           AS dominio,
       se.extensions #>> '{fortigate,hostname}'               AS host_web,
       se.extensions #>> '{fortigate,url}'                    AS url,
       se.extensions #>> '{fortigate,virus}'                  AS virus,
       se.extensions #>> '{behavioral,anomaly_score}'         AS anomalia,
       se.extensions #>> '{behavioral,model}'                 AS modelo_anomalia,
       se.extensions #>> '{threat_intelligence,status}'       AS ti_estado,
       se.extensions #> '{threat_intelligence,providers}'     AS ti_proveedores,
       se.extensions #>> '{fortigate,transip}'                AS nat_ip,
       se.extensions #>> '{fortigate,transport}'              AS nat_puerto,
       se.extensions #>> '{fortigate,sentbyte}'               AS bytes_enviados,
       se.extensions #>> '{fortigate,rcvdbyte}'               AS bytes_recibidos,
       se.wazuh_rule_id                                       AS regla_wazuh,
       se.wazuh_alert_id                                      AS alerta_wazuh,
       (SELECT array_agg(ie.incident_id ORDER BY ie.incident_id)
        FROM public.incident_events ie WHERE ie.security_event_id = se.id) AS episodios,
       EXISTS (SELECT 1 FROM public.evidence_original o WHERE o.security_event_id = se.id) AS tiene_original,
       se.src_ip                                              AS origen_inet,   -- para buscar por IP con los índices
       se.dst_ip                                              AS destino_inet,
       -- 021: confianza de abuso de AbuseIPDB del evento (provider_score del registro de AbuseIPDB), con lectura defensiva
       (SELECT CASE WHEN (r.record ->> 'provider_score') ~ '^[0-9]+(\.[0-9]+)?$'
                    THEN (r.record ->> 'provider_score')::numeric END
        FROM jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                       THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r(record)
        WHERE r.record ->> 'provider' = 'AbuseIPDB'
        LIMIT 1)                                               AS reputacion_abuseipdb
FROM public.security_events se;
COMMENT ON VIEW portal.eventos IS
    'Explorador de eventos: todos los eventos normalizados (estén o no en un caso). La acción es la del equipo que vio el tráfico; PEGASO no bloquea. Desde 021: reputacion_abuseipdb (confianza de abuso del registro de AbuseIPDB del evento).';

GRANT SELECT ON portal.eventos TO pegaso_portal;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('021', 'Portal: reputacion_abuseipdb en portal.eventos (mostrar y filtrar la reputación en el explorador)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
