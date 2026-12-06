-- Estado de la cola IA (solo lectura). Horas en Ecuador (UTC-5).
SELECT 'cola|' || analysis_version || '|' || status || '|' || review_status || '|' || count(*)
FROM public.pegaso_ai_jobs GROUP BY analysis_version, status, review_status ORDER BY 1;

SELECT 'v05_pendientes_por_prioridad|' || coalesce(string_agg(p || '=' || n, ',' ORDER BY p DESC), 'ninguno')
FROM (SELECT a.priority AS p, count(*) AS n FROM public.pegaso_ai_jobs j JOIN public.priority_assessment a ON a.id = j.priority_assessment_id
      WHERE j.analysis_version = 'correlated-ai-0.5' AND j.status = 'pending' GROUP BY 1) s;

SELECT 'v05_sin_encolar|' || count(*) || '|episodios P2+ vigentes sin trabajo v0.5 (se encolan cada 5 min; >0 justo tras un cambio es normal)'
FROM public.priority_current_v1 c
WHERE c.priority IN ('P2', 'P3', 'P4') AND c.disposition = 'ninguna'
  AND NOT EXISTS (SELECT 1 FROM public.pegaso_ai_jobs j WHERE j.priority_assessment_id = c.id AND j.analysis_version = 'correlated-ai-0.5');

SELECT 'v05_en_curso|episodio=' || incident_id || '|intento=' || attempts || '|desde=' || to_char(started_at AT TIME ZONE INTERVAL '-05:00', 'HH24:MI')
       || '|minutos=' || round(extract(epoch FROM now() - started_at) / 60)::int
FROM public.pegaso_ai_jobs WHERE status = 'running' AND analysis_version = 'correlated-ai-0.5';

SELECT 'v05_fallos|' || coalesce(closed_reason, 'reintento programado') || '|' || count(*)
       || coalesce('|próximo=' || to_char(min(next_attempt_at) AT TIME ZONE INTERVAL '-05:00', 'HH24:MI'), '')
FROM public.pegaso_ai_jobs WHERE status = 'failed' AND analysis_version = 'correlated-ai-0.5'
GROUP BY closed_reason ORDER BY 1;

SELECT 'v05_error|episodio=' || incident_id || '|' || left(regexp_replace(last_error, '\s+', ' ', 'g'), 160)
FROM (SELECT incident_id, last_error FROM public.pegaso_ai_jobs
      WHERE status = 'failed' AND analysis_version = 'correlated-ai-0.5' ORDER BY finished_at DESC LIMIT 5) e;

SELECT 'v05_validacion|' || coalesce(validation_result->>'status', '-') || '|' || count(*)
FROM public.pegaso_ai_jobs WHERE status = 'completed' AND analysis_version = 'correlated-ai-0.5'
GROUP BY validation_result->>'status' ORDER BY 1;

SELECT 'v05_avisos|' || (f->>'code') || '|' || count(*)
FROM public.pegaso_ai_jobs j CROSS JOIN LATERAL jsonb_array_elements(coalesce(j.validation_result->'content_flags', '[]'::jsonb)) f
WHERE j.status = 'completed' AND j.analysis_version = 'correlated-ai-0.5' GROUP BY f->>'code' ORDER BY 1;

SELECT 'v05_duracion|n=' || count(*) || '|mediana_min=' || coalesce(round((percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM finished_at - started_at)) / 60)::numeric, 2), 0)
FROM public.pegaso_ai_jobs WHERE status = 'completed' AND analysis_version = 'correlated-ai-0.5';

SELECT 'prioridad_guardada|' || assessed_by || '|' || count(*) || '|última=' || to_char(max(assessed_at) AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI')
FROM public.priority_assessment GROUP BY assessed_by ORDER BY max(assessed_at) DESC LIMIT 5;

-- Las 3 últimas evaluaciones v0.5, para revisarlas a mano (la IA explica; no decide)
SELECT 'v05_ultima|episodio=' || j.incident_id || '|' || coalesce(j.analysis_result->'context'->'priority'->>'priority', '-')
       || '|' || coalesce(j.validation_result->>'status', '-')
       || E'\n    prioridad: ' || coalesce(j.analysis_result->'analysis'->>'priority_explanation', '-')
       || E'\n    resumen:   ' || coalesce(j.analysis_result->'analysis'->>'summary', '-')
       || E'\n    citas:     ' || coalesce(j.analysis_result->'analysis'->>'evidence_ids', '-')
FROM public.pegaso_ai_jobs j
WHERE j.status = 'completed' AND j.analysis_version = 'correlated-ai-0.5'
ORDER BY j.finished_at DESC LIMIT 3;
