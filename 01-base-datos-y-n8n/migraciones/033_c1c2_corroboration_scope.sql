-- =====================================================================
-- PEGASO 033 — Salvaguarda de C1/C2: separar ASOCIACIÓN de CORROBORACIÓN
--
-- Requiere 032. ADITIVA y reversible. Diseño: docs/fase5/propuesta-correlacion-multifuente.md.
--
-- Problema (verificado): priority_v1_episode (009) trata CUALQUIER relación
-- 'validated' como corroboración, sin mirar su tipo. Con la capa 032, validar
-- una relación meramente CONTEXTUAL (o meramente técnica) podía disparar C2.
--
-- Qué hace 033 (NO cambia las reglas de NIVEL; solo afina la ENTRADA de C1/C2):
--   1. Añade analyst_relation_decisions.decision_scope:
--        'contextual'    -> el analista confirma solo coincidencia contextual
--        'technical'     -> confirma que la comunicación está técnicamente relacionada
--        'corroboration' -> afirma corroboración de seguridad (evidencia independiente)
--      NULL = decisión histórica (se interpreta como asociación, NO corrobora).
--   2. CREA OR REPLACE priority_v1_episode (cuerpo de 009) cambiando SOLO la
--      corroboración: una relación valida para C1/C2 únicamente si
--        decision='validated' AND decision_scope='corroboration'
--        AND link_class IN ('technical_correlation','security_corroboration').
--      Así: contextual validada NO escala; técnica validada como 'technical'
--      tampoco; solo una relación técnica validada PARA CORROBORACIÓN con un
--      episodio IDS/TI >= P2 activa C2 (condición existente intacta).
--
-- La corroboración técnica intra-episodio (flow_exact) se conserva igual.
-- Idempotente. Reversión: 033_rollback.sql (restaura la vista de 009).
-- Ejecutar con: psql -v ON_ERROR_STOP=1 -f 033_c1c2_corroboration_scope.sql
-- =====================================================================

BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '032') THEN
        RAISE EXCEPTION '033 requiere la migración 032';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- 1. Alcance de la decisión del analista sobre una relación
-- ---------------------------------------------------------------------
ALTER TABLE public.analyst_relation_decisions
    ADD COLUMN IF NOT EXISTS decision_scope text;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'analyst_relation_decisions_decision_scope_check') THEN
        ALTER TABLE public.analyst_relation_decisions ADD CONSTRAINT analyst_relation_decisions_decision_scope_check
            CHECK (decision_scope IS NULL OR decision_scope IN ('contextual', 'technical', 'corroboration'));
    END IF;
END $$;

COMMENT ON COLUMN public.analyst_relation_decisions.decision_scope IS
    'Qué afirma el analista al validar: contextual (solo coincidencia) | technical (comunicación relacionada) | corroboration (respaldo de seguridad con evidencia independiente). NULL = histórico: se interpreta como asociación, NO corrobora. Solo corroboration (sobre relación técnica) cuenta para C1/C2.';

-- ---------------------------------------------------------------------
-- 2. priority_v1_episode: corroboración consciente del alcance
--    (cuerpo idéntico a 009 salvo los CTE de corroboración y sus usos)
-- ---------------------------------------------------------------------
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
    -- Última decisión del analista por relación, con el nivel (link_class) de la relación.
    SELECT r.id AS relation_id, r.incident_id_a, r.incident_id_b, r.link_class,
           d.decision, d.decision_scope
    FROM public.incident_relations r
    LEFT JOIN LATERAL (
        SELECT x.decision, x.decision_scope
        FROM public.analyst_relation_decisions x
        WHERE x.incident_relation_id = r.id
        ORDER BY x.decided_at DESC, x.id DESC LIMIT 1
    ) d ON true
), corro_rel AS (
    -- Relaciones VALIDADAS PARA CORROBORACIÓN sobre una base técnica (no contextual),
    -- en ambos sentidos. Una relación contextual, o validada solo como asociación
    -- (scope NULL/contextual/technical), NO entra aquí.
    SELECT incident_id_a AS incident_id, incident_id_b AS other_id FROM rel_latest
    WHERE decision = 'validated' AND decision_scope = 'corroboration'
      AND link_class IN ('technical_correlation', 'security_corroboration')
    UNION
    SELECT incident_id_b, incident_id_a FROM rel_latest
    WHERE decision = 'validated' AND decision_scope = 'corroboration'
      AND link_class IN ('technical_correlation', 'security_corroboration')
), corro AS (
    SELECT i.id AS incident_id,
           EXISTS (SELECT 1 FROM public.incident_events x WHERE x.incident_id = i.id AND x.association_basis = 'flow_exact') AS technical_corroboration,
           EXISTS (SELECT 1 FROM corro_rel v WHERE v.incident_id = i.id) AS validated_corroboration,
           -- C2 (sin cambios en su condición): relación VALIDADA PARA CORROBORACIÓN con un
           -- episodio cuya evidencia IDS/TI es >= P2. Antes bastaba 'validated' de cualquier tipo.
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
    'Política v1 (033): igual que 009 salvo que la corroboración por relación exige decision_scope=corroboration sobre una relación técnica. Una coincidencia contextual o una relación meramente técnica validadas NO escalan la prioridad. flow_exact intra-episodio se conserva. No cambia ninguna regla de nivel.';

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('033', 'Salvaguarda C1/C2: decision_scope en analyst_relation_decisions y corroboración consciente del alcance en priority_v1_episode (contextual/técnica validadas no escalan; solo corroboration sobre relación técnica cuenta).')
ON CONFLICT (version) DO NOTHING;

COMMIT;
