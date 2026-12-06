-- =====================================================================
-- PEGASO 010 — Reversión: vuelve a la vista priority_v1_evidence de 009
-- (sin T6 y con ti_event_evidence_quality) y quita la regla T6 del
-- catálogo. Las evaluaciones ya guardadas en priority_assessment no se
-- tocan (son historial; las que citan T6 siguen siendo legibles).
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '010') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 010 registradas';
    END IF;
END $$;

CREATE OR REPLACE VIEW public.priority_v1_evidence AS
WITH base AS (
    SELECT ie.incident_id, se.id AS security_event_id, se.source_product, se.event_class, se.event_time,
           se.detection_signature, se.extensions, se.raw_event
    FROM public.incident_events ie
    JOIN public.security_events se ON se.id = ie.security_event_id
    WHERE se.route = 'candidate'
      AND coalesce(ie.evidence_role, CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) = 'base'
), ids AS (
    SELECT b.*,
           b.extensions #>> '{suricata,metadata,signature_severity,0}' AS severity,
           b.extensions #>> '{suricata,metadata,confidence,0}'         AS confidence,
           substring(b.detection_signature FROM '^ET ([A-Z_0-9]+) ')   AS et_category
    FROM base b WHERE b.source_product = 'Suricata'
), ids_eval AS (
    SELECT i.incident_id, i.security_event_id, i.event_time, 'ids'::text AS family,
           CASE
               WHEN i.severity IS NULL OR c.specificity IS NULL
                    OR (c.specificity = 'especifica' AND i.confidence IS NULL)                         THEN 'I5'
               WHEN c.specificity = 'especifica' AND i.severity = 'Critical' AND i.confidence = 'High'   THEN 'I2'
               WHEN c.specificity = 'especifica' AND i.severity IN ('Major', 'Critical')
                    AND i.confidence IN ('Medium', 'High')                                              THEN 'I1'
               WHEN c.specificity = 'heuristica' AND i.severity IN ('Major', 'Critical')                THEN 'I3'
               WHEN c.specificity IN ('heuristica', 'informativa') AND i.severity IN ('Informational', 'Minor') THEN 'I4'
               ELSE 'I9'
           END AS rule_id,
           NULL::text AS outcome,
           jsonb_build_object('signature', i.detection_signature, 'et_category', i.et_category,
                              'specificity', c.specificity, 'severity', i.severity, 'confidence', i.confidence) AS detail
    FROM ids i LEFT JOIN public.priority_ids_category_v1 c ON c.et_category = i.et_category
), ti AS (
    SELECT b.*, coalesce(b.raw_event #>> '{event,action}', b.extensions #>> '{firewall,action}') AS action,
           q.listed_provider_count, q.listed_providers, q.reputation_provider_count, q.invalid_port_provider_count
    FROM base b LEFT JOIN public.ti_event_evidence_quality q ON q.event_id = b.security_event_id
    WHERE b.source_product = 'Destination Discovery'
), ti_eval AS (
    SELECT t.incident_id, t.security_event_id, t.event_time, 'ti'::text AS family,
           CASE
               WHEN coalesce(t.listed_provider_count, 0) > 0 AND lower(t.action) IN ('accept', 'pass', 'close', 'client-rst', 'server-rst', 'ip-conn') THEN 'T1'
               WHEN coalesce(t.listed_provider_count, 0) > 0 AND lower(t.action) IN ('deny', 'blocked', 'drop') THEN 'T2'
               WHEN coalesce(t.listed_provider_count, 0) > 0 THEN 'T3'
               WHEN coalesce(t.reputation_provider_count, 0) > 0 THEN 'T4'
               ELSE 'T5'
           END AS rule_id,
           CASE
               WHEN lower(t.action) IN ('accept', 'pass', 'close', 'client-rst', 'server-rst', 'ip-conn') THEN 'permitida'
               WHEN lower(t.action) IN ('deny', 'blocked', 'drop') THEN 'rechazada'
               ELSE 'desconocida'
           END AS outcome,
           jsonb_build_object('action', t.action, 'listed_providers', t.listed_providers,
                              'listed_provider_count', t.listed_provider_count, 'reputation_provider_count', t.reputation_provider_count,
                              'invalid_port_provider_count', t.invalid_port_provider_count) AS detail
    FROM ti t
), beh_eval AS (
    SELECT b.incident_id, b.security_event_id, b.event_time, 'behavior'::text AS family, 'B1'::text AS rule_id,
           NULL::text AS outcome, jsonb_build_object('model', b.extensions #>> '{behavioral,model}') AS detail
    FROM base b WHERE b.event_class = 'behavioral_anomaly'
), other_eval AS (
    SELECT b.incident_id, b.security_event_id, b.event_time, 'otra'::text AS family, 'F9'::text AS rule_id,
           NULL::text AS outcome, jsonb_build_object('source_product', b.source_product, 'event_class', b.event_class) AS detail
    FROM base b
    WHERE b.source_product NOT IN ('Suricata', 'Destination Discovery') AND b.event_class IS DISTINCT FROM 'behavioral_anomaly'
), allev AS (
    SELECT * FROM ids_eval UNION ALL SELECT * FROM ti_eval UNION ALL SELECT * FROM beh_eval UNION ALL SELECT * FROM other_eval
)
SELECT a.incident_id, a.security_event_id, a.event_time, a.family, a.rule_id,
       CASE r.outcome_level WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 WHEN 'P4' THEN 4 END AS level_num,
       r.outcome_level AS level,
       (a.rule_id = 'I2') AS critical_specific,
       a.outcome, a.detail
FROM allev a
JOIN public.priority_policy_rules r ON r.policy_version = 'v1' AND r.rule_id = a.rule_id;

COMMENT ON VIEW public.priority_v1_evidence IS
    'Política v1: evaluación de cada evidencia base de cada episodio (regla, nivel, resultado observado y detalle). level_num NULL = INDETERMINADO.';

DELETE FROM public.priority_policy_rules WHERE policy_version = 'v1' AND rule_id = 'T6';
UPDATE public.priority_policy_rules
SET description = 'Datos TI no válidos o ausentes (p. ej. puerto que no coincide, sin registros de proveedor).'
WHERE policy_version = 'v1' AND rule_id = 'T5';
UPDATE public.priority_policy_versions
SET description = replace(description, ' Revisión 2026-10-16: regla T6 y evaluación TI limitada a los eventos del episodio.', '')
WHERE policy_version = 'v1';
DELETE FROM public.pegaso_schema_migrations WHERE version = '010';

COMMIT;
