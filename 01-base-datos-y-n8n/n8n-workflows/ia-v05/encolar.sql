-- PEGASO - Encolar IA v0.6 - "Encolar por prioridad v1" (cuenta pegaso_app)
-- Aprobado por Leonardo el 2026-10-16 (docs/fase4/ia-diagnostico-y-diseno.md).
-- 2026-10-27 (docs/fase5/ia-prioridades-bajas-diseno.md): se amplía a P1 y P0 para darles también
-- explicación de IA. El carril alto (P2, P3, P4) va a Groq en "Analizar"; el carril bajo (P1, P0) va
-- directo al modelo local (Ollama), sin gastar el cupo de la nube. El carril bajo se limita a 20 por
-- ejecución y SOLO a los evaluados en los últimos 7 días, para no moler el histórico acumulado.
--   * P2–P4 (sin límite de fecha) y P1/P0 recientes (7 días), sin disposición actividad_autorizada.
--   * Un trabajo por evaluación de prioridad (priority_assessment): un evento nuevo que no cambia la
--     evaluación no genera trabajo. Un pendiente anterior del mismo episodio pasa a superseded.
--   * El contexto lleva la prioridad decidida por las reglas (con su descripción del catálogo), el contexto
--     operativo leído de la base y la evidencia con recuentos explícitos (nada se descarta en silencio).
-- Parámetro $1: máximo del carril alto (P2–P4) por ejecución (texto; por defecto 50). El carril bajo
-- (P1/P0) está acotado a 20 por ejecución. La prioridad la deciden las reglas; aquí solo se encola.
-- 2026-11-01 (docs/fase5/razonamiento-casos-diseno.md): el contexto incluye hasta 3 casos pasados con
--   decisión del analista parecidos (CBR). context_version pegaso-ai-0.6; las recuperaciones se registran
--   en ai_case_retrievals. Si ningún caso supera el umbral, similar_cases va vacío y el flujo sigue igual.
WITH cand AS (
    SELECT assessment_id, incident_id, priority, evaluation_status, disposition, reasons, assessed_at, lvl
    FROM (
        SELECT c.id AS assessment_id, c.incident_id, c.priority, c.evaluation_status, c.disposition, c.reasons, c.assessed_at,
               CASE c.priority WHEN 'P4' THEN 4 WHEN 'P3' THEN 3 WHEN 'P2' THEN 2 WHEN 'P1' THEN 1 WHEN 'P0' THEN 0 END AS lvl,
               CASE WHEN c.priority IN ('P2', 'P3', 'P4') THEN 'alta' ELSE 'baja' END AS carril,
               row_number() OVER (
                   PARTITION BY CASE WHEN c.priority IN ('P2', 'P3', 'P4') THEN 'alta' ELSE 'baja' END
                   ORDER BY CASE c.priority WHEN 'P4' THEN 4 WHEN 'P3' THEN 3 WHEN 'P2' THEN 2 WHEN 'P1' THEN 1 WHEN 'P0' THEN 0 END DESC,
                            c.assessed_at, c.id) AS rn
        FROM public.priority_current_v1 c
        WHERE c.priority IN ('P0', 'P1', 'P2', 'P3', 'P4')
          AND c.disposition = 'ninguna'
          -- el carril bajo (P1/P0) solo los recientes: evita moler miles de anomalías viejas de baja prioridad
          AND (c.priority IN ('P2', 'P3', 'P4') OR c.assessed_at > now() - interval '7 days')
          AND NOT EXISTS (SELECT 1 FROM public.pegaso_ai_jobs j
                          WHERE j.priority_assessment_id = c.id AND j.analysis_version = 'correlated-ai-0.5')
    ) z
    WHERE (carril = 'alta' AND rn <= least(greatest(coalesce(NULLIF(regexp_replace($1, '[^0-9]', '', 'g'), '')::int, 50), 1), 200))
       OR (carril = 'baja' AND rn <= 20)
), cases AS (
    -- CBR (2026-11-01): hasta 3 casos pasados con decisión del analista parecidos a cada candidato.
    SELECT c.incident_id, s.case_incident_id, s.score, s.matched_attributes,
           s.priority AS case_priority, s.conclusion, s.conclusion_text, s.ai_correction,
           s.action_taken, s.action_detail, s.summary AS case_summary
    FROM cand c
    CROSS JOIN LATERAL public.pegaso_case_similarity_v1(c.incident_id, 3, 0.35) s
), ev AS (
    SELECT e.*, se.source_product, se.detection_signature, host(se.src_ip) AS src_ip, host(se.dst_ip) AS dst_ip, se.dst_port,
           se.extensions #>> '{behavioral,anomaly_score}' AS anomaly_score,
           row_number() OVER (PARTITION BY e.incident_id ORDER BY e.level_num DESC NULLS FIRST, e.event_time DESC, e.security_event_id) AS rn,
           count(*) OVER (PARTITION BY e.incident_id) AS total
    FROM public.priority_v1_evidence e
    JOIN public.security_events se ON se.id = e.security_event_id
    WHERE e.incident_id IN (SELECT incident_id FROM cand)
), ctxev AS (
    SELECT ie.incident_id, se.id AS security_event_id, se.source_product, se.detection_signature, se.event_time,
           host(se.dst_ip) AS dst_ip, se.dst_port, ie.relation_type, ie.association_basis, ie.link_class,
           row_number() OVER (PARTITION BY ie.incident_id ORDER BY se.event_time DESC, se.id) AS rn,
           count(*) OVER (PARTITION BY ie.incident_id) AS total
    FROM public.incident_events ie
    JOIN public.security_events se ON se.id = ie.security_event_id
    WHERE ie.incident_id IN (SELECT incident_id FROM cand)
      AND NOT (se.route = 'candidate'
               AND coalesce(ie.evidence_role, CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) = 'base')
), ctx AS (
    SELECT c.*,
        jsonb_build_object(
            'context_version', 'pegaso-ai-0.6',
            'episode', jsonb_build_object(
                'incident_id', c.incident_id,
                'src_ip', host(i.primary_src_ip),
                'first_seen_ecuador', to_char(i.first_seen AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI:SS') || ' -05',
                'last_seen_ecuador', to_char(i.last_seen AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI:SS') || ' -05'),
            'priority', jsonb_build_object(
                'policy_version', 'v1',
                'assessment_id', c.assessment_id,
                'priority', c.priority,
                'level_meaning', CASE c.priority
                    WHEN 'P0' THEN 'P0: informativo o sin evidencia accionable.'
                    WHEN 'P1' THEN 'P1: señal débil (anomalía de comportamiento o solo reputación); ordena, no confirma.'
                    WHEN 'P2' THEN 'P2: actividad sospechosa que requiere investigación.'
                    WHEN 'P3' THEN 'P3: evidencia específica y creíble de actividad maliciosa.'
                    WHEN 'P4' THEN 'P4: evidencia sólida de actividad maliciosa con alto impacto potencial.'
                END || ' No equivale a incidente confirmado.',
                'evaluation_status', c.evaluation_status,
                'disposition', c.disposition,
                'rules', coalesce((SELECT jsonb_agg(jsonb_build_object('rule', r->>'rule', 'level', coalesce(r->>'level', pr.outcome_level),
                                                                       'description', pr.description)
                                                    ORDER BY CASE coalesce(r->>'level', pr.outcome_level) WHEN 'P4' THEN 0 WHEN 'P3' THEN 1 WHEN 'P2' THEN 2
                                                             WHEN 'P1' THEN 3 WHEN 'P0' THEN 4 ELSE 5 END, r->>'rule')
                                   FROM jsonb_array_elements(c.reasons) r
                                   LEFT JOIN public.priority_policy_rules pr ON pr.policy_version = 'v1' AND pr.rule_id = r->>'rule'), '[]'::jsonb),
                'note', 'Prioridad calculada por reglas deterministas versionadas. Explícala con estas reglas; no la cambies ni añadas razones.'),
            'operational_context', jsonb_build_object(
                'dataset_label', l.dataset_label,
                'label_reason', l.label_reason,
                'last_analyst_conclusion', lc.classification,
                'last_analyst_conclusion_text', lc.conclusion,
                'asset_criticality', coalesce(a.criticality, 'desconocida'),
                'asset_hostname', a.hostname),
            'evidence_summary', jsonb_build_object(
                'base_total', coalesce((SELECT max(total) FROM ev WHERE ev.incident_id = c.incident_id), 0),
                'base_included', (SELECT count(*) FROM ev WHERE ev.incident_id = c.incident_id AND ev.rn <= 30),
                'context_total', coalesce((SELECT max(total) FROM ctxev x WHERE x.incident_id = c.incident_id), 0),
                'context_included', (SELECT count(*) FROM ctxev x WHERE x.incident_id = c.incident_id AND x.rn <= 15),
                'note', 'Si *_included es menor que *_total, se incluyen las evidencias de mayor nivel y más recientes; el resto existe y no se muestra.'),
            'evidence', coalesce((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                    'event_id', ev.security_event_id::text,
                    'source', ev.source_product,
                    'family', ev.family,
                    'rule', ev.rule_id,
                    'level', coalesce(ev.level, 'INDETERMINADO'),
                    'time_ecuador', to_char(ev.event_time AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI:SS') || ' -05',
                    'src_ip', ev.src_ip, 'dst_ip', ev.dst_ip, 'dst_port', ev.dst_port,
                    'signature', ev.detection_signature,
                    'outcome', ev.outcome,
                    'firewall_action', ev.detail->>'action',
                    'ti_listed_providers', ev.detail->'listed_providers',
                    'anomaly_score', ev.anomaly_score,
                    'episode_dataset_label', l.dataset_label))
                  ORDER BY ev.rn)
               FROM ev WHERE ev.incident_id = c.incident_id AND ev.rn <= 30), '[]'::jsonb),
            'context_evidence', coalesce((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                    'event_id', x.security_event_id::text,
                    'source', x.source_product,
                    'relation', coalesce(x.association_basis, x.relation_type),
                    'link_class', x.link_class,
                    'time_ecuador', to_char(x.event_time AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI:SS') || ' -05',
                    'dst_ip', x.dst_ip, 'dst_port', x.dst_port,
                    'signature', x.detection_signature,
                    'episode_dataset_label', l.dataset_label))
                  ORDER BY x.rn)
               FROM ctxev x WHERE x.incident_id = c.incident_id AND x.rn <= 15), '[]'::jsonb),
            'similar_cases', coalesce((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
                    'case_incident_id', k.case_incident_id,
                    'score', k.score,
                    'matched_attributes', k.matched_attributes,
                    'priority', k.case_priority,
                    'conclusion', k.conclusion,
                    'conclusion_text', k.conclusion_text,
                    'ai_correction', k.ai_correction,
                    'action_taken', k.action_taken,
                    'action_detail', k.action_detail,
                    'summary', k.case_summary))
                  ORDER BY k.score DESC)
               FROM cases k WHERE k.incident_id = c.incident_id), '[]'::jsonb)
        ) AS context
    FROM cand c
    JOIN public.incidents i ON i.id = c.incident_id
    LEFT JOIN public.incident_dataset_labels l ON l.incident_id = c.incident_id
    LEFT JOIN LATERAL (SELECT classification, conclusion FROM public.analyst_conclusions x
                       WHERE x.incident_id = c.incident_id ORDER BY x.created_at DESC, x.id DESC LIMIT 1) lc ON true
    LEFT JOIN public.asset_inventory a ON a.ip_address = i.primary_src_ip AND a.active
), sup AS (
    -- Un pendiente anterior del mismo episodio queda reemplazado (no se borra)
    UPDATE public.pegaso_ai_jobs j
    SET status = 'superseded', updated_at = now(),
        closed_reason = 'Reemplazado por la evaluación de prioridad ' || c.assessment_id || ' (' || c.priority || ')'
    FROM cand c
    WHERE j.incident_id = c.incident_id AND j.status = 'pending' AND j.analysis_version = 'correlated-ai-0.5'
    RETURNING j.id
), ins AS (
    INSERT INTO public.pegaso_ai_jobs
        (incident_id, evidence_hash, analysis_version, model_name, context_payload, priority_assessment_id)
    SELECT incident_id, md5(context::text), 'correlated-ai-0.5', 'qwen3:4b-instruct', context, assessment_id
    FROM ctx
    WHERE (SELECT count(*) FROM sup) >= 0          -- se ejecuta después de reemplazar los pendientes
      AND length(context::text) <= 16000
    ON CONFLICT (incident_id, evidence_hash, analysis_version, model_name) DO NOTHING
    RETURNING id, incident_id, priority_assessment_id
), ret AS (
    -- CBR: registra qué casos se recuperaron para cada trabajo nuevo y con qué puntaje (1e).
    INSERT INTO public.ai_case_retrievals (job_id, case_incident_id, score, matched_attributes)
    SELECT i.id, k.case_incident_id, k.score, k.matched_attributes
    FROM ins i JOIN cases k ON k.incident_id = i.incident_id
    RETURNING id
)
SELECT (SELECT count(*) FROM cand)                                         AS candidates,
       (SELECT count(*) FROM ins)                                          AS enqueued,
       (SELECT count(*) FROM sup)                                          AS superseded,
       coalesce((SELECT jsonb_agg(jsonb_build_object('incident_id', incident_id, 'size', length(context::text)))
                 FROM ctx WHERE length(context::text) > 16000), '[]'::jsonb) AS too_large,
       coalesce((SELECT jsonb_agg(jsonb_build_object('job_id', id, 'incident_id', incident_id, 'assessment_id', priority_assessment_id))
                 FROM ins), '[]'::jsonb)                                   AS jobs,
       (SELECT count(*) FROM ret)                                          AS case_retrievals;
