-- =====================================================================
-- PEGASO 013 — Portal del analista, etapa 1 (Fase 5)
-- Aprobado por Leonardo el 2026-10-16 (docs/fase5/portal-diagnostico-y-diseno.md).
--
-- Requiere 012. Aditiva: no cambia ninguna tabla, vista ni workflow existente.
--   * Esquema "portal" con vistas para las pantallas: episodios, episodio_evidencia,
--     episodio_historial, episodio_relaciones, eventos (todos los eventos normalizados,
--     estén o no en un caso), evento_ti, evidencia_original, evaluaciones_ia y reglas.
--   * Tabla ai_review_decisions (append-only): revisión humana de las evaluaciones de
--     la IA (aprobada, rechazada, por corregir), con corrección opcional para el banco
--     de ejemplos. No se modifica la cola de la IA.
--   * Índice incident_events(security_event_id) para el explorador de eventos.
--   * Cuenta pegaso_portal (LOGIN, sin contraseña hasta la conexión) con mínimo
--     privilegio: SELECT solo en las vistas del esquema portal e INSERT solo en las
--     cinco tablas de decisión. Sin UPDATE ni DELETE; no lee las tablas internas.
-- Idempotente. Reversión: 013_rollback.sql (se niega si ya hay revisiones de la IA).
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '012') THEN
        RAISE EXCEPTION '013 requiere la migración 012';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_portal') THEN
        CREATE ROLE pegaso_portal LOGIN NOINHERIT CONNECTION LIMIT 10;
    END IF;
END $$;
COMMENT ON ROLE pegaso_portal IS
    'PEGASO: cuenta del portal del analista. Lee solo las vistas del esquema portal y añade decisiones firmadas por el analista del portal.';

-- ---------------------------------------------------------------------
-- Revisión humana de las evaluaciones de la IA (append-only)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.ai_review_decisions (
    id          bigserial PRIMARY KEY,
    job_id      bigint NOT NULL REFERENCES public.pegaso_ai_jobs (id) ON DELETE RESTRICT,
    decision    text NOT NULL CHECK (decision IN ('approved', 'rejected', 'needs_correction')),
    reason      text NOT NULL CHECK (length(btrim(reason)) > 0),
    correction  jsonb,
    analyst     text NOT NULL CHECK (length(btrim(analyst)) > 0),
    decided_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_review_decisions_job ON public.ai_review_decisions (job_id, decided_at DESC);
COMMENT ON TABLE public.ai_review_decisions IS
    'Revisión humana de las evaluaciones de la IA (append-only). correction: texto corregido propuesto por el analista (banco de ejemplos). La revisión vigente es la última de cada trabajo.';

CREATE OR REPLACE FUNCTION public.pegaso_ai_review_check() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_ai_jobs WHERE id = NEW.job_id AND status = 'completed') THEN
        RAISE EXCEPTION 'solo se puede revisar una evaluación de la IA terminada (trabajo %)', NEW.job_id;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER trg_ai_review_decisions_check
    BEFORE INSERT ON public.ai_review_decisions FOR EACH ROW EXECUTE FUNCTION public.pegaso_ai_review_check();
CREATE OR REPLACE TRIGGER trg_ai_review_decisions_append_only
    BEFORE UPDATE OR DELETE ON public.ai_review_decisions FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

CREATE INDEX IF NOT EXISTS idx_incident_events_security_event ON public.incident_events (security_event_id);

-- ---------------------------------------------------------------------
-- Vistas del portal (las horas se guardan en UTC; el portal muestra Ecuador y UTC)
-- ---------------------------------------------------------------------
CREATE SCHEMA IF NOT EXISTS portal;
COMMENT ON SCHEMA portal IS 'PEGASO: vistas de lectura del portal del analista (Fase 5).';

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
       se.dst_ip                                              AS destino_inet
FROM public.security_events se;
COMMENT ON VIEW portal.eventos IS
    'Explorador de eventos: todos los eventos normalizados (estén o no en un caso). La acción es la del equipo que vio el tráfico; PEGASO no bloquea.';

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
       t.consultado
FROM public.security_events se
CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                             THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r(record)
LEFT JOIN LATERAL (
    SELECT coalesce(x.metadata ->> 'threat_type', x.raw_response #>> '{data,0,threat_type}', x.raw_response ->> 'threat_type') AS threat_type,
           coalesce(x.metadata ->> 'malware', x.raw_response #>> '{data,0,malware_printable}', x.raw_response ->> 'malware_printable') AS malware,
           coalesce(x.metadata ->> 'confidence_level', x.raw_response #>> '{data,0,confidence_level}', x.raw_response ->> 'confidence_level') AS confianza,
           x.queried_at AS consultado
    FROM public.threat_intelligence x
    WHERE x.provider = r.record ->> 'provider'
      AND x.indicator_value IN (host(se.dst_ip), host(se.dst_ip) || ':' || se.dst_port::text)
    ORDER BY x.queried_at DESC LIMIT 1
) t ON true;
COMMENT ON VIEW portal.evento_ti IS 'Registros de TI de cada evento (proveedor, veredicto) con tipo de amenaza y malware de la respuesta guardada del proveedor.';

CREATE OR REPLACE VIEW portal.evidencia_original AS
SELECT o.security_event_id AS evento, o.id AS original, o.origin_kind AS tipo, o.origin_ref AS referencia,
       o.source_location AS ubicacion, o.document_text AS documento, o.document_sha256 AS sha256,
       o.retrieved_at AS recuperado, o.retrieved_by AS recuperado_por, o.retrieval_method AS metodo
FROM public.evidence_original o;
COMMENT ON VIEW portal.evidencia_original IS 'Original de la caja fuerte (texto exacto y su sha256) de cada evento.';

CREATE OR REPLACE VIEW portal.evaluaciones_ia AS
SELECT j.id AS trabajo, j.incident_id AS episodio, j.analysis_version AS version, j.model_name AS modelo, j.status AS estado,
       j.created_at AS creado, j.finished_at AS terminado, j.attempts AS intentos, j.last_error AS error, j.closed_reason AS motivo_cierre,
       j.priority_assessment_id AS evaluacion_prioridad,
       j.analysis_result -> 'analysis'               AS analisis,
       j.analysis_result -> 'context' -> 'priority'  AS prioridad_contexto,
       j.validation_result                           AS validacion,
       j.validation_result ->> 'status'              AS estado_validacion,
       rv.decision AS revision, rv.reason AS revision_motivo, rv.correction AS correccion,
       rv.analyst AS revisado_por, rv.decided_at AS revisado_en
FROM public.pegaso_ai_jobs j
LEFT JOIN LATERAL (
    SELECT d.decision, d.reason, d.correction, d.analyst, d.decided_at FROM public.ai_review_decisions d
    WHERE d.job_id = j.id ORDER BY d.decided_at DESC, d.id DESC LIMIT 1
) rv ON true;
COMMENT ON VIEW portal.evaluaciones_ia IS 'Evaluaciones de la IA con su validación y la revisión humana vigente (la última de ai_review_decisions).';

CREATE OR REPLACE VIEW portal.episodios AS
SELECT i.id AS episodio, host(i.primary_src_ip) AS host, i.primary_observable AS observable, i.summary AS resumen,
       i.first_seen AS primero, i.last_seen AS ultimo, i.created_at AS creado,
       c.priority AS prioridad,
       CASE c.priority WHEN 'P4' THEN 4 WHEN 'P3' THEN 3 WHEN 'P2' THEN 2 WHEN 'P1' THEN 1 WHEN 'P0' THEN 0 ELSE -1 END AS nivel,
       c.evaluation_status AS estado_evaluacion, c.disposition AS disposicion, c.id AS evaluacion_id, c.assessed_at AS evaluada_en,
       (SELECT string_agg(DISTINCT r ->> 'rule', ',' ORDER BY r ->> 'rule') FROM jsonb_array_elements(c.reasons) r) AS reglas,
       s.case_status AS estado_caso, s.actor AS estado_por, s.changed_at AS estado_en,
       l.dataset_label AS etiqueta,
       ac.classification AS ultima_conclusion,
       n.eventos, n.base,
       a.criticality AS criticidad_activo, a.hostname AS nombre_activo,
       ia.trabajo AS ia_trabajo, ia.estado AS ia_estado, ia.estado_validacion AS ia_validacion,
       CASE WHEN ia.trabajo IS NULL THEN NULL WHEN ia.estado = 'completed' THEN coalesce(ia.revision, 'sin_revisar') END AS ia_revision
FROM public.incidents i
LEFT JOIN public.priority_current_v1 c ON c.incident_id = i.id
LEFT JOIN public.case_current_status_v1 s ON s.incident_id = i.id
LEFT JOIN public.incident_dataset_labels l ON l.incident_id = i.id
LEFT JOIN LATERAL (SELECT x.classification FROM public.analyst_conclusions x WHERE x.incident_id = i.id
                   ORDER BY x.created_at DESC, x.id DESC LIMIT 1) ac ON true
LEFT JOIN LATERAL (SELECT count(*) AS eventos,
                          count(*) FILTER (WHERE coalesce(ie.evidence_role, CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) = 'base') AS base
                   FROM public.incident_events ie WHERE ie.incident_id = i.id) n ON true
LEFT JOIN LATERAL (SELECT x.criticality, x.hostname FROM public.asset_inventory x WHERE x.ip_address = i.primary_src_ip AND x.active
                   ORDER BY x.updated_at DESC, x.id DESC LIMIT 1) a ON true
LEFT JOIN LATERAL (SELECT e.trabajo, e.estado, e.estado_validacion, e.revision FROM portal.evaluaciones_ia e
                   WHERE e.episodio = i.id AND e.estado <> 'superseded'
                   ORDER BY (e.version = 'correlated-ai-0.5') DESC, e.creado DESC, e.trabajo DESC LIMIT 1) ia ON true;
COMMENT ON VIEW portal.episodios IS
    'Bandeja: episodio con su prioridad v1 vigente, estado del caso, etiqueta, última conclusión, recuentos y la última evaluación de la IA con su revisión.';

CREATE OR REPLACE VIEW portal.episodio_evidencia AS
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

CREATE OR REPLACE VIEW portal.episodio_historial AS
SELECT a.incident_id AS episodio, a.assessed_at AS cuando, 'prioridad'::text AS tipo,
       a.priority || ' (' || a.evaluation_status || ', ' || a.disposition || ')' AS que,
       (SELECT string_agg(DISTINCT r ->> 'rule', ',' ORDER BY r ->> 'rule') FROM jsonb_array_elements(a.reasons) r) AS detalle,
       a.assessed_by AS quien
FROM public.priority_assessment a
UNION ALL
SELECT h.incident_id, h.changed_at, 'estado_caso', h.status, h.reason, h.actor FROM public.case_status_history h
UNION ALL
SELECT c.incident_id, c.created_at, 'conclusion', c.classification, c.conclusion, c.analyst FROM public.analyst_conclusions c
UNION ALL
SELECT ie.incident_id, d.decided_at, 'decision_vinculo', d.decision || ' (evento ' || ie.security_event_id || ')', d.reason, d.analyst
FROM public.analyst_link_decisions d JOIN public.incident_events ie ON ie.id = d.incident_event_id
UNION ALL
SELECT x.episodio, d.decided_at, 'decision_relacion', d.decision || ' (' || r.relation_type || ' ' || r.incident_id_a || '-' || r.incident_id_b || ')', d.reason, d.analyst
FROM public.analyst_relation_decisions d JOIN public.incident_relations r ON r.id = d.incident_relation_id
CROSS JOIN LATERAL (VALUES (r.incident_id_a), (r.incident_id_b)) x(episodio)
UNION ALL
SELECT j.incident_id, j.finished_at, 'evaluacion_ia', j.analysis_version || ' ' || j.status,
       coalesce(j.validation_result ->> 'status', j.closed_reason), 'IA (' || j.model_name || ')'
FROM public.pegaso_ai_jobs j WHERE j.status IN ('completed', 'failed') AND j.finished_at IS NOT NULL
UNION ALL
SELECT j.incident_id, d.decided_at, 'revision_ia', d.decision || ' (trabajo ' || d.job_id || ')', d.reason, d.analyst
FROM public.ai_review_decisions d JOIN public.pegaso_ai_jobs j ON j.id = d.job_id;
COMMENT ON VIEW portal.episodio_historial IS 'Línea de tiempo del episodio: evaluaciones de prioridad, estado del caso, conclusiones, decisiones y evaluaciones y revisiones de la IA, con quién y cuándo.';

CREATE OR REPLACE VIEW portal.episodio_relaciones AS
SELECT x.episodio, r.incident_relation_id AS relacion,
       CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END AS otro_episodio,
       r.relation_type AS tipo, r.system_status AS estado_sistema, r.effective_status AS estado, r.method AS metodo,
       r.decided_by AS decidido_por, r.decided_at AS decidido_en, r.decision_reason AS motivo
FROM public.incident_relation_current_v1 r
CROSS JOIN LATERAL (VALUES (r.incident_id_a), (r.incident_id_b)) x(episodio);
COMMENT ON VIEW portal.episodio_relaciones IS 'Relaciones de cada episodio con otros (continuación, coincidencia temporal…) con el estado vigente y la decisión del analista.';

CREATE OR REPLACE VIEW portal.reglas AS
SELECT r.rule_id AS regla, r.dimension, r.outcome_level AS nivel, r.description AS descripcion
FROM public.priority_policy_rules r WHERE r.policy_version = 'v1';
COMMENT ON VIEW portal.reglas IS 'Catálogo de reglas de la política de prioridad v1 (para explicar la prioridad en el portal).';

-- ---------------------------------------------------------------------
-- Permisos de la cuenta del portal (mínimo privilegio)
-- ---------------------------------------------------------------------
GRANT USAGE ON SCHEMA portal TO pegaso_portal;
GRANT SELECT ON ALL TABLES IN SCHEMA portal TO pegaso_portal;
GRANT USAGE ON SCHEMA public TO pegaso_portal;
GRANT INSERT ON public.case_status_history, public.analyst_conclusions, public.analyst_link_decisions,
                public.analyst_relation_decisions, public.ai_review_decisions TO pegaso_portal;
GRANT USAGE ON SEQUENCE public.case_status_history_id_seq, public.analyst_conclusions_id_seq, public.analyst_link_decisions_id_seq,
                        public.analyst_relation_decisions_id_seq, public.ai_review_decisions_id_seq TO pegaso_portal;
GRANT SELECT ON public.ai_review_decisions TO pegaso_reader;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('013', 'Portal del analista, etapa 1: esquema portal (vistas), ai_review_decisions y cuenta pegaso_portal')
ON CONFLICT (version) DO NOTHING;

COMMIT;
