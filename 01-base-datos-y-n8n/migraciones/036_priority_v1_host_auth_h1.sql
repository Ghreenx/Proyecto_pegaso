-- =====================================================================
-- PEGASO 036 — Prioridad v1: regla H1 para host_auth (Componente D)
--
-- Requiere 035. ADITIVA y reversible. Formaliza la familia host_auth en la política de
-- prioridad (aprobada por Leonardo el 2026-11-18, nivel P1).
--
-- Problema: priority_v1_evidence manda toda fuente sin regla propia a F9 (familia 'otra'),
--   nivel INDETERMINADO. Un episodio cuya evidencia base es host_auth (sshd / Windows 4624/4625/4740,
--   ruta 'candidate' = fallos reiterados / bloqueo de cuenta) quedaba sin prioridad.
--
-- Cambio (aditivo, NO modifica reglas existentes ni niveles, NO infla severidad):
--   - priority_policy_rules: nueva regla H1 = P1 (familia host_auth). Señal concreta de abuso de
--     credenciales, NO compromiso confirmado. host_auth NO se añade al conjunto IDS/TI de C2:
--     no fuerza la escalada de otras fuentes (migración 035 sin cambios).
--   - priority_v1_evidence: copia FIEL de 012 con DOS añadidos: CTE auth_eval (event_class='host.auth'
--     -> H1) y exclusión de 'host.auth' en other_eval (ya no cae en F9).
--
-- Marcador canónico de la familia: event_class='host.auth' (lo fija pegaso_authz en la normalización).
-- Idempotente. Reversión: 036_rollback.sql (restaura la vista de 012 y retira H1).
-- Ejecutar con: psql -v ON_ERROR_STOP=1 -f 036_priority_v1_host_auth_h1.sql
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '035') THEN
        RAISE EXCEPTION '036 requiere la migración 035';
    END IF;
END $$;

INSERT INTO public.priority_policy_rules (policy_version, rule_id, dimension, outcome_level, description) VALUES
 ('v1', 'H1', 'naturaleza', 'P1',
  'host_auth: fallos reiterados / bloqueo de cuenta detectados por reglas nativas de Wazuh (evidencia base candidate). Señal concreta de abuso de credenciales; NO es compromiso confirmado. Nivel P1 (aprobado por Leonardo el 2026-11-18). No cuenta como corroboración IDS/TI para C2.')
ON CONFLICT (policy_version, rule_id) DO NOTHING;

UPDATE public.priority_policy_versions
SET description = description || ' Revisión 036 (2026-11-18): regla H1 de host_auth.'
WHERE policy_version = 'v1' AND description NOT LIKE '%Revisión 036%';

CREATE OR REPLACE VIEW public.priority_v1_evidence AS
WITH base AS (
    SELECT ie.incident_id, se.id AS security_event_id, se.source_product, se.event_class, se.event_time,
           se.detection_signature, se.extensions, se.raw_event, se.dst_port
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
    FROM base b
    LEFT JOIN LATERAL (
        SELECT count(DISTINCT pr.provider) FILTER (WHERE pr.cls = 'listed_indicator')                           AS listed_provider_count,
               array_agg(DISTINCT pr.provider ORDER BY pr.provider) FILTER (WHERE pr.cls = 'listed_indicator') AS listed_providers,
               count(DISTINCT pr.provider) FILTER (WHERE pr.cls = 'reputation_signal')                          AS reputation_provider_count,
               count(DISTINCT pr.provider) FILTER (WHERE pr.cls = 'invalid_port_mismatch')                      AS invalid_port_provider_count
        FROM (
            SELECT r.record ->> 'provider' AS provider,
                   CASE
                       WHEN (r.record ->> 'provider') = 'ThreatFox' AND (r.record ->> 'verdict') = 'listed'
                            AND ((r.record -> 'metadata') ->> 'ioc_type') = 'ip:port' AND ((r.record -> 'metadata') ->> 'port') ~ '^[0-9]+$'
                            AND b.dst_port IS NOT NULL AND (((r.record -> 'metadata') ->> 'port')::integer) <> b.dst_port THEN 'invalid_port_mismatch'
                       WHEN (r.record ->> 'provider') IN ('ThreatFox', 'URLhaus') AND (r.record ->> 'verdict') = 'listed' THEN 'listed_indicator'
                       WHEN (r.record ->> 'provider') = 'AbuseIPDB' AND (r.record ->> 'provider_score') ~ '^[0-9]+(\.[0-9]+)?$'
                            AND ((r.record ->> 'provider_score')::numeric) > 0 THEN 'reputation_signal'
                       WHEN (r.record ->> 'provider') = 'AbuseIPDB' AND (r.record ->> 'provider_score') ~ '^[0-9]+(\.[0-9]+)?$'
                            AND ((r.record ->> 'provider_score')::numeric) = 0 THEN 'no_negative_reputation'
                       ELSE 'unclassified'
                   END AS cls
            FROM jsonb_array_elements(CASE WHEN jsonb_typeof(b.extensions #> '{threat_intelligence,records}') = 'array'
                                           THEN b.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r(record)
        ) pr
    ) q ON true
    WHERE b.source_product = 'Destination Discovery'
), ti_eval AS (
    SELECT t.incident_id, t.security_event_id, t.event_time, 'ti'::text AS family,
           CASE
               WHEN coalesce(t.listed_provider_count, 0) > 0 AND lower(t.action) IN ('accept', 'pass', 'close', 'client-rst', 'server-rst', 'ip-conn') THEN 'T1'
               WHEN coalesce(t.listed_provider_count, 0) > 0 AND lower(t.action) IN ('deny', 'blocked', 'drop') THEN 'T2'
               WHEN coalesce(t.listed_provider_count, 0) > 0 THEN 'T3'
               WHEN coalesce(t.reputation_provider_count, 0) > 0 THEN 'T4'
               WHEN coalesce(t.invalid_port_provider_count, 0) > 0 THEN 'T6'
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
), av_eval AS (
    SELECT b.incident_id, b.security_event_id, b.event_time, 'antivirus'::text AS family,
           CASE WHEN lower(b.raw_event #>> '{event,action}') IN ('blocked', 'block', 'deny', 'drop', 'dropped') THEN 'V1' ELSE 'V2' END AS rule_id,
           CASE WHEN lower(b.raw_event #>> '{event,action}') IN ('blocked', 'block', 'deny', 'drop', 'dropped') THEN 'bloqueada'
                WHEN b.raw_event #>> '{event,action}' IS NULL THEN 'desconocida'
                ELSE 'no_bloqueada' END AS outcome,
           jsonb_build_object('action', b.raw_event #>> '{event,action}', 'virus', b.extensions #>> '{fortigate,virus}',
                              'dtype', b.extensions #>> '{fortigate,dtype}', 'crlevel', b.extensions #>> '{fortigate,crlevel}',
                              'signature', b.detection_signature) AS detail
    FROM base b
    WHERE b.source_product = 'FortiGate' AND b.event_class = 'firewall.utm'
      AND b.extensions #>> '{fortigate,subtype}' = 'virus' AND b.extensions #>> '{fortigate,eventtype}' = 'infected'
), auth_eval AS (
    -- 036 (regla H1): evidencia base host_auth (fallos reiterados / bloqueo de cuenta, ruta candidate).
    -- Familia propia 'host_auth' (NO 'ids'/'ti'): no entra en ids_ti_level, no fuerza C2.
    SELECT b.incident_id, b.security_event_id, b.event_time, 'host_auth'::text AS family, 'H1'::text AS rule_id,
           NULL::text AS outcome,
           jsonb_build_object('servicio', b.extensions #>> '{authz,servicio}',
                              'resultado', b.extensions #>> '{authz,resultado}',
                              'repetido',  b.extensions #>> '{authz,repetido}',
                              'signature', b.detection_signature) AS detail
    FROM base b
    WHERE b.event_class = 'host.auth'
), other_eval AS (
    SELECT b.incident_id, b.security_event_id, b.event_time, 'otra'::text AS family, 'F9'::text AS rule_id,
           NULL::text AS outcome, jsonb_build_object('source_product', b.source_product, 'event_class', b.event_class) AS detail
    FROM base b
    WHERE b.source_product NOT IN ('Suricata', 'Destination Discovery') AND b.event_class IS DISTINCT FROM 'behavioral_anomaly'
      AND b.event_class IS DISTINCT FROM 'host.auth'   -- 036: host_auth ya no cae en F9
      AND (b.source_product = 'FortiGate' AND b.event_class = 'firewall.utm' AND b.extensions #>> '{fortigate,subtype}' = 'virus' AND b.extensions #>> '{fortigate,eventtype}' = 'infected') IS NOT TRUE
), allev AS (
    SELECT * FROM ids_eval UNION ALL SELECT * FROM ti_eval UNION ALL SELECT * FROM beh_eval UNION ALL SELECT * FROM av_eval
    UNION ALL SELECT * FROM auth_eval              -- 036 (regla H1)
    UNION ALL SELECT * FROM other_eval
)
SELECT a.incident_id, a.security_event_id, a.event_time, a.family, a.rule_id,
       CASE r.outcome_level WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 WHEN 'P4' THEN 4 END AS level_num,
       r.outcome_level AS level,
       (a.rule_id = 'I2') AS critical_specific,
       a.outcome, a.detail
FROM allev a
JOIN public.priority_policy_rules r ON r.policy_version = 'v1' AND r.rule_id = a.rule_id;

COMMENT ON VIEW public.priority_v1_evidence IS
    'Política v1: evaluación de cada evidencia base por episodio. Revisión 036 (2026-11-18): familia host_auth con regla H1 (P1); host_auth no cuenta como IDS/TI para C2.';

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('036', 'Prioridad v1: regla H1 de host_auth (P1). Familia propia; no fuerza C2. Cubre la brecha INDETERMINADO (F9) de la evidencia base de autenticación.')
ON CONFLICT (version) DO NOTHING;

COMMIT;
