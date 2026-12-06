-- =====================================================================
-- Reversión de 021: quita reputacion_abuseipdb de portal.eventos.
-- Como portal.episodio_evidencia depende de portal.eventos y CREATE OR REPLACE
-- no puede QUITAR una columna, se recrean ambas vistas con su definición de
-- 013 (ninguna de las dos cambió después de 013). Solo lectura.
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DROP VIEW IF EXISTS portal.episodio_evidencia;
DROP VIEW IF EXISTS portal.eventos;

CREATE VIEW portal.eventos AS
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
       se.src_ip                                              AS origen_inet,
       se.dst_ip                                              AS destino_inet
FROM public.security_events se;
COMMENT ON VIEW portal.eventos IS
    'Explorador de eventos: todos los eventos normalizados (estén o no en un caso). La acción es la del equipo que vio el tráfico; PEGASO no bloquea.';
GRANT SELECT ON portal.eventos TO pegaso_portal;

CREATE VIEW portal.episodio_evidencia AS
SELECT l.incident_id AS episodio, l.incident_event_id AS vinculo, l.security_event_id AS evento,
       l.relation_type AS relacion, l.association_basis AS base_asociacion, l.link_class AS clase_vinculo,
       coalesce(l.evidence_role, CASE WHEN l.relation_type = 'candidate' THEN 'base' ELSE 'context' END) AS papel,
       l.added_at AS vinculado, l.analyst_decision AS decision, l.decided_by AS decidido_por, l.decided_at AS decidido_en,
       e.hora, e.fuente, e.clase, e.origen_ip, e.origen_puerto, e.destino_ip, e.destino_puerto, e.protocolo, e.accion,
       e.firma, e.dominio, e.virus, e.anomalia, e.tiene_original,
       p.rule_id AS regla, p.level AS nivel, p.outcome AS resultado
FROM public.evidence_link_v1 l
JOIN portal.eventos e ON e.evento = l.security_event_id
LEFT JOIN public.priority_v1_evidence p ON p.incident_id = l.incident_id AND p.security_event_id = l.security_event_id;
COMMENT ON VIEW portal.episodio_evidencia IS 'Evidencia de cada episodio: papel, tipo de vínculo, decisión del analista, datos del evento y regla y nivel v1.';
GRANT SELECT ON portal.episodio_evidencia TO pegaso_portal;

DELETE FROM public.pegaso_schema_migrations WHERE version = '021';

COMMIT;
