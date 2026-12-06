-- =====================================================================
-- PEGASO 043 — C3 generalizado: el IF corrobora y sube TODA detección por reglas
--
-- Requiere 042. ADITIVA y reversible. NO cambia niveles base ni la evidencia; solo AMPLÍA el alcance
-- de C3 (039). El IF es el único componente inteligente del módulo, así que su corroboración debe
-- aportar a CUALQUIER detección por reglas, no solo a IDS/TI.
--
--   C3 (039):  una detección POR REGLAS de familia 'ids' o 'ti' subía +1 nivel si el IF la corroboraba.
--   C3 (043):  una detección POR REGLAS de CUALQUIER familia que NO sea el propio IF ('behavior')
--              sube +1 nivel (tope P3) si el IF la corrobora por relación TÉCNICA. Así cubre también
--              el antivirus (V1/V2) y cualquier familia por reglas futura, además de IDS/TI/recon/bruta.
--
-- Candado anti-ruido intacto: la corroboración debe ser una relación TÉCNICA (shared_destination /
-- nat_translation / community_id) no rechazada, o validada por el analista; las contextuales NUNCA
-- escalan. Tope P3: C3 no llega a crítico (P4 sigue reservado a A1 / I2 crítico-específico).
--
-- Idempotente. Reversión: 043_rollback.sql (restaura el alcance {ids,ti} de 039).
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '042') THEN
        RAISE EXCEPTION '043 requiere la migración 042';
    END IF;
END $$;

CREATE OR REPLACE VIEW public.priority_v1_episode AS
WITH pe AS MATERIALIZED (
    SELECT * FROM public.priority_v1_evidence
), ev AS (
    SELECT incident_id,
           count(*)                                                  AS evidence_count,
           count(*) FILTER (WHERE level_num IS NULL)                 AS indeterminate_count,
           max(level_num)                                            AS max_level,
           bool_or(critical_specific AND level_num IS NOT NULL)      AS has_critical_specific,
           array_agg(DISTINCT family ORDER BY family)                AS families,
           count(DISTINCT event_time) FILTER (WHERE family = 'behavior') AS behavior_windows,
           max(level_num) FILTER (WHERE family IN ('ids', 'ti'))     AS ids_ti_level,
           string_agg(security_event_id || ':' || rule_id, ',' ORDER BY security_event_id, rule_id) AS evidence_list
    FROM pe GROUP BY incident_id
), rules AS (
    SELECT incident_id, jsonb_agg(jsonb_build_object('rule', rule_id, 'level', level, 'family', family, 'count', n,
                                                     'events', ids, 'example', example) ORDER BY coalesce(lvl, -1) DESC, rule_id) AS evidence_rules
    FROM (SELECT incident_id, rule_id, level, family, max(level_num) AS lvl, count(*) AS n,
                 (array_agg(security_event_id ORDER BY security_event_id))[1:5] AS ids,
                 (array_agg(detail ORDER BY security_event_id))[1] AS example
          FROM pe GROUP BY incident_id, rule_id, level, family) x
    GROUP BY incident_id
), rel_latest AS (
    SELECT r.id AS relation_id, r.incident_id_a, r.incident_id_b,
           r.link_class, r.association_basis, r.method,
           d.decision, d.decision_scope
    FROM public.incident_relations r
    LEFT JOIN LATERAL (
        SELECT x.decision, x.decision_scope
        FROM public.analyst_relation_decisions x
        WHERE x.incident_relation_id = r.id
        ORDER BY x.decided_at DESC, x.id DESC LIMIT 1
    ) d ON true
), corro_rel AS (
    SELECT incident_id_a AS incident_id, incident_id_b AS other_id FROM rel_latest
    WHERE link_class IN ('technical_correlation', 'security_corroboration')
      AND ( (method = 'cross_source'
             AND association_basis IN ('shared_destination', 'nat_translation', 'community_id')
             AND coalesce(decision, '') <> 'rejected')
            OR (decision = 'validated' AND decision_scope = 'corroboration') )
    UNION
    SELECT incident_id_b, incident_id_a FROM rel_latest
    WHERE link_class IN ('technical_correlation', 'security_corroboration')
      AND ( (method = 'cross_source'
             AND association_basis IN ('shared_destination', 'nat_translation', 'community_id')
             AND coalesce(decision, '') <> 'rejected')
            OR (decision = 'validated' AND decision_scope = 'corroboration') )
), corro AS (
    SELECT i.id AS incident_id,
           EXISTS (SELECT 1 FROM public.incident_events x WHERE x.incident_id = i.id AND x.association_basis = 'flow_exact') AS technical_corroboration,
           EXISTS (SELECT 1 FROM corro_rel v WHERE v.incident_id = i.id) AS validated_corroboration,
           -- C2: corroboración con un episodio IDS/TI >= P2 (sube una anomalía).
           EXISTS (SELECT 1 FROM corro_rel v JOIN ev o ON o.incident_id = v.other_id WHERE v.incident_id = i.id AND o.ids_ti_level >= 2) AS c2_support,
           -- C3 (039/043): corroboración con un episodio CONDUCTUAL (IF) (sube una detección por reglas).
           EXISTS (SELECT 1 FROM corro_rel v JOIN ev o ON o.incident_id = v.other_id WHERE v.incident_id = i.id AND 'behavior' = ANY (o.families)) AS behav_support
    FROM public.incidents i
), ctx AS (
    SELECT i.id AS incident_id,
           (SELECT l.dataset_label FROM public.incident_dataset_labels l WHERE l.incident_id = i.id) AS dataset_label,
           (SELECT c.classification FROM public.analyst_conclusions c WHERE c.incident_id = i.id ORDER BY c.created_at DESC, c.id DESC LIMIT 1) AS last_conclusion,
           (SELECT a.criticality FROM public.asset_inventory a WHERE a.ip_address = i.primary_src_ip AND a.active LIMIT 1) AS asset_criticality
    FROM public.incidents i
), lvl AS (
    SELECT i.id AS incident_id, i.primary_src_ip, i.first_seen, i.last_seen,
           coalesce(e.evidence_count, 0) AS evidence_count, coalesce(e.indeterminate_count, 0) AS indeterminate_count,
           e.max_level, coalesce(e.has_critical_specific, false) AS has_critical_specific, e.families,
           coalesce(e.behavior_windows, 0) AS behavior_windows, e.evidence_list,
           c.technical_corroboration, c.validated_corroboration, c.c2_support, c.behav_support,
           x.dataset_label, x.last_conclusion, x.asset_criticality,
           CASE
               WHEN e.max_level IS NULL THEN NULL
               WHEN e.max_level = 3 AND (lower(x.asset_criticality) = 'high' OR coalesce(e.has_critical_specific, false)) THEN 4
               WHEN e.max_level = 1 AND c.c2_support AND 'behavior' = ANY (e.families) THEN 2
               -- C3 generalizado (043): cualquier detección por reglas (familia != 'behavior') sube +1 con el IF.
               WHEN e.families IS NOT NULL AND NOT (e.families <@ ARRAY['behavior']::text[]) AND c.behav_support THEN LEAST(e.max_level + 1, 3)
               ELSE e.max_level
           END AS final_level
    FROM public.incidents i
    LEFT JOIN ev e ON e.incident_id = i.id
    LEFT JOIN corro c ON c.incident_id = i.id
    LEFT JOIN ctx x ON x.incident_id = i.id
)
SELECT l.incident_id, l.primary_src_ip, l.first_seen, l.last_seen,
       'v1'::text AS policy_version,
       CASE
           WHEN l.evidence_count = 0 THEN 'P0'
           WHEN l.final_level IS NULL THEN 'INDETERMINADO'
           ELSE 'P' || l.final_level
       END AS priority,
       CASE WHEN l.evidence_count = 0 THEN 0 ELSE l.final_level END AS level_num,
       CASE
           WHEN l.evidence_count = 0 THEN 'completa'
           WHEN l.final_level IS NULL THEN 'indeterminada'
           WHEN l.indeterminate_count > 0 AND l.max_level < 3 THEN 'parcial'
           ELSE 'completa'
       END AS evaluation_status,
       CASE WHEN l.dataset_label = 'synthetic' OR l.last_conclusion = 'authorized_activity' THEN 'actividad_autorizada' ELSE 'ninguna' END AS disposition,
       l.evidence_count, l.indeterminate_count, l.families,
       (l.technical_corroboration OR l.validated_corroboration) AS corroborated,
       l.behavior_windows,
       CASE WHEN l.asset_criticality IS NULL THEN 'desconocida' ELSE lower(l.asset_criticality) END AS asset_criticality,
       coalesce(r.evidence_rules, '[]'::jsonb)
       || CASE WHEN l.evidence_count = 0 THEN jsonb_build_array(jsonb_build_object('rule', 'E0', 'level', 'P0')) ELSE '[]'::jsonb END
       || CASE WHEN l.evidence_count > 0 AND l.final_level IS NULL THEN jsonb_build_array(jsonb_build_object('rule', 'E3', 'level', 'INDETERMINADO')) ELSE '[]'::jsonb END
       || CASE WHEN l.indeterminate_count > 0 AND l.max_level < 3 THEN jsonb_build_array(jsonb_build_object('rule', 'E2', 'status', 'parcial')) ELSE '[]'::jsonb END
       || CASE WHEN l.max_level = 1 AND l.c2_support AND 'behavior' = ANY (l.families) THEN jsonb_build_array(jsonb_build_object('rule', 'C2', 'level', 'P2')) ELSE '[]'::jsonb END
       || CASE WHEN l.families IS NOT NULL AND NOT (l.families <@ ARRAY['behavior']::text[]) AND l.behav_support AND l.final_level > l.max_level
               THEN jsonb_build_array(jsonb_build_object('rule', 'C3', 'level', 'P' || l.final_level, 'por', 'corroboracion_conductual_IF')) ELSE '[]'::jsonb END
       || CASE WHEN l.max_level = 3 AND l.final_level = 4 THEN jsonb_build_array(jsonb_build_object('rule', 'A1', 'level', 'P4',
                    'por', CASE WHEN lower(l.asset_criticality) = 'high' THEN 'activo_high' ELSE 'deteccion_I2' END)) ELSE '[]'::jsonb END
       || CASE WHEN l.max_level = 3 AND l.final_level = 3 AND l.asset_criticality IS NULL THEN jsonb_build_array(jsonb_build_object('rule', 'A0', 'impacto', 'indeterminado')) ELSE '[]'::jsonb END
       || CASE WHEN l.dataset_label = 'synthetic' OR l.last_conclusion = 'authorized_activity' THEN jsonb_build_array(jsonb_build_object('rule', 'X1', 'disposition', 'actividad_autorizada')) ELSE '[]'::jsonb END
       AS reasons,
       md5(coalesce(l.evidence_list, '')
           || '|' || coalesce(l.dataset_label, '') || '|' || coalesce(l.last_conclusion, '') || '|' || coalesce(l.asset_criticality, '')
           || '|' || (l.technical_corroboration OR l.validated_corroboration)::text || '|' || coalesce(l.c2_support, false)::text
           || '|' || coalesce(l.behav_support, false)::text) AS evidence_fingerprint
FROM lvl l
LEFT JOIN rules r ON r.incident_id = l.incident_id;

COMMENT ON VIEW public.priority_v1_episode IS
    'Política v1 (043): priorización híbrida bidireccional. C2: una anomalía sube a P2 con corroboración IDS/TI>=P2. C3 GENERALIZADO: el IF sube un nivel (tope P3) CUALQUIER detección por reglas (familia != behavior: ids, ti, antivirus, recon, bruta…) corroborada por relación técnica. Contextuales no escalan; P4 sigue reservado a A1/I2.';

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('043', 'C3 generalizado: el IF (único componente inteligente) corrobora y sube +1 nivel (tope P3) TODA detección por reglas, no solo IDS/TI (incluye antivirus y futuras familias).')
ON CONFLICT (version) DO NOTHING;

COMMIT;
