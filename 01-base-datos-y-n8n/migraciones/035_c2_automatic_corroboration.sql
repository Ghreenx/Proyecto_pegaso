-- =====================================================================
-- PEGASO 035 — Corroboración AUTOMÁTICA de C2 (corrección arquitectónica)
--
-- Requiere 034. ADITIVA y reversible. Diseño: docs/fase5/propuesta-correlacion-multifuente.md.
--
-- Problema: la 033 condicionó C2 a una DECISIÓN HUMANA (decision_scope='corroboration').
-- Eso rompe la arquitectura: la prioridad de PEGASO debe calcularse AUTOMÁTICAMENTE por el
-- motor determinista; la validación humana es POSTERIOR y auditable, no un requisito.
--
-- Cambio MÍNIMO (no sustituye reglas ni cambia niveles; solo la ENTRADA de C2):
-- una relación cuenta como corroboración para C1/C2 cuando:
--   (a) CORROBORACIÓN AUTOMÁTICA: la creó el sistema (method='cross_source'), su base es
--       TÉCNICA y concreta (association_basis shared_destination | nat_translation | community_id),
--       link_class técnico, y NINGÚN analista la ha RECHAZADO; o
--   (b) CORROBORACIÓN HUMANA: un analista la validó con decision_scope='corroboration'.
-- Las coincidencias CONTEXTUALES (host_time_window) NUNCA cuentan (protección contra falsos
-- positivos). C2 sigue exigiendo que el otro episodio sea IDS/TI >= P2 (evidencia independiente
-- de una anomalía derivada de Zeek: no se cuenta dos veces la misma fuente).
--
-- La IA NO asigna prioridad; el motor determinista sí, y ahora sin esperar al humano.
-- Idempotente. Reversión: 035_rollback.sql (restaura la vista de 033).
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '034') THEN
        RAISE EXCEPTION '035 requiere la migración 034';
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
    -- Última decisión del analista por relación, con el nivel y la base de la relación y quién la creó.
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
    -- Relaciones que CORROBORAN (automática por regla técnica, o validada por el analista),
    -- en ambos sentidos. Las contextuales nunca entran; una relación RECHAZADA se excluye.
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
           -- C2 (condición de nivel sin cambios): corroboración con un episodio IDS/TI >= P2.
           EXISTS (SELECT 1 FROM corro_rel v JOIN ev o ON o.incident_id = v.other_id WHERE v.incident_id = i.id AND o.ids_ti_level >= 2) AS c2_support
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
           c.technical_corroboration, c.validated_corroboration, c.c2_support,
           x.dataset_label, x.last_conclusion, x.asset_criticality,
           CASE
               WHEN e.max_level IS NULL THEN NULL
               WHEN e.max_level = 3 AND (lower(x.asset_criticality) = 'high' OR coalesce(e.has_critical_specific, false)) THEN 4
               WHEN e.max_level = 1 AND c.c2_support AND 'behavior' = ANY (e.families) THEN 2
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
       || CASE WHEN l.max_level = 3 AND l.final_level = 4 THEN jsonb_build_array(jsonb_build_object('rule', 'A1', 'level', 'P4',
                    'por', CASE WHEN lower(l.asset_criticality) = 'high' THEN 'activo_high' ELSE 'deteccion_I2' END)) ELSE '[]'::jsonb END
       || CASE WHEN l.max_level = 3 AND l.final_level = 3 AND l.asset_criticality IS NULL THEN jsonb_build_array(jsonb_build_object('rule', 'A0', 'impacto', 'indeterminado')) ELSE '[]'::jsonb END
       || CASE WHEN l.dataset_label = 'synthetic' OR l.last_conclusion = 'authorized_activity' THEN jsonb_build_array(jsonb_build_object('rule', 'X1', 'disposition', 'actividad_autorizada')) ELSE '[]'::jsonb END
       AS reasons,
       md5(coalesce(l.evidence_list, '')
           || '|' || coalesce(l.dataset_label, '') || '|' || coalesce(l.last_conclusion, '') || '|' || coalesce(l.asset_criticality, '')
           || '|' || (l.technical_corroboration OR l.validated_corroboration)::text || '|' || coalesce(l.c2_support, false)::text) AS evidence_fingerprint
FROM lvl l
LEFT JOIN rules r ON r.incident_id = l.incident_id;

COMMENT ON VIEW public.priority_v1_episode IS
    'Política v1 (035): C2 cuenta la corroboración AUTOMÁTICA (relación técnica concreta creada por el sistema y no rechazada) o la corroboración HUMANA (decision_scope=corroboration); las coincidencias contextuales nunca escalan. La prioridad se calcula sin requerir decisión humana. No cambia ninguna regla de nivel.';

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('035', 'Corroboración automática de C2: una relación técnica concreta creada por el sistema (no rechazada) o validada como corroboración cuenta para la prioridad, sin requerir decisión humana. Contextuales no escalan.')
ON CONFLICT (version) DO NOTHING;

COMMIT;
