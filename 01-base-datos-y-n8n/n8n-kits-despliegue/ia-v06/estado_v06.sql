-- IA v0.6 (Groq con respaldo local; P1/P0 directo al modelo local): estado de 24 horas, SOLO LECTURA. Ecuador (UTC-5).
-- "proveedor" sale de validation_result.ejecucion, que escribe la v0.6. Para el modelo local se separa la "ruta":
--   ollama-local-respaldo            = Groq falló o no validó (debería ser poco);
--   ollama-local-local_baja_prioridad = P1/P0 por diseño (no usan Groq; que haya muchos es lo esperado).
SELECT 'analizados_24h|' || etiqueta || '|' || count(*)
FROM (
    SELECT CASE WHEN validation_result->'ejecucion'->>'proveedor' = 'ollama-local'
                THEN 'ollama-local-' || coalesce(validation_result->'ejecucion'->>'ruta', 'respaldo')
                ELSE coalesce(validation_result->'ejecucion'->>'proveedor', 'sin_v06') END AS etiqueta
    FROM public.pegaso_ai_jobs
    WHERE status = 'completed' AND finished_at > now() - interval '24 hours'
) s
GROUP BY etiqueta ORDER BY 1;

SELECT 'validacion_24h|' || coalesce(validation_result->'ejecucion'->>'proveedor', 'sin_v06') || '|' || coalesce(validation_result->>'status', '-') || '|' || count(*)
FROM public.pegaso_ai_jobs
WHERE status = 'completed' AND finished_at > now() - interval '24 hours'
GROUP BY validation_result->'ejecucion'->>'proveedor', validation_result->>'status' ORDER BY 1;

SELECT 'avisos_24h|' || coalesce(j.validation_result->'ejecucion'->>'proveedor', 'sin_v06') || '|' || (f->>'code') || '|' || count(*)
FROM public.pegaso_ai_jobs j
CROSS JOIN LATERAL jsonb_array_elements(coalesce(j.validation_result->'content_flags', '[]'::jsonb)) f
WHERE j.status = 'completed' AND j.finished_at > now() - interval '24 hours'
GROUP BY j.validation_result->'ejecucion'->>'proveedor', f->>'code' ORDER BY 1;

SELECT 'motivo_respaldo|' || left(regexp_replace(validation_result->'ejecucion'->>'motivo_respaldo', '\s+', ' ', 'g'), 200) || '|' || count(*)
FROM public.pegaso_ai_jobs
WHERE status = 'completed' AND finished_at > now() - interval '24 hours'
  AND validation_result->'ejecucion'->>'motivo_respaldo' IS NOT NULL
GROUP BY validation_result->'ejecucion'->>'motivo_respaldo' ORDER BY count(*) DESC LIMIT 10;

SELECT 'groq_uso|n=' || count(*)
       || '|tokens_entrada_mediana=' || coalesce((percentile_cont(0.5) WITHIN GROUP (ORDER BY (analysis_result->'runtime'->>'prompt_tokens')::numeric))::int, 0)
       || '|tokens_entrada_max=' || coalesce(max((analysis_result->'runtime'->>'prompt_tokens')::numeric)::int, 0)
       || '|tokens_salida_mediana=' || coalesce((percentile_cont(0.5) WITHIN GROUP (ORDER BY (analysis_result->'runtime'->>'generated_tokens')::numeric))::int, 0)
       || '|segundos_mediana=' || coalesce(round((percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM finished_at - started_at)))::numeric, 1), 0)
FROM public.pegaso_ai_jobs
WHERE status = 'completed' AND finished_at > now() - interval '24 hours' AND validation_result->'ejecucion'->>'proveedor' = 'groq';

SELECT 'fallidos_24h|' || coalesce(closed_reason, 'reintento programado') || '|' || count(*)
FROM public.pegaso_ai_jobs
WHERE status = 'failed' AND finished_at > now() - interval '24 hours'
GROUP BY closed_reason ORDER BY 1;

SELECT 'error|episodio=' || incident_id || '|' || left(regexp_replace(last_error, '\s+', ' ', 'g'), 220)
FROM (SELECT incident_id, last_error FROM public.pegaso_ai_jobs
      WHERE status = 'failed' AND finished_at > now() - interval '24 hours' ORDER BY finished_at DESC LIMIT 5) e;

SELECT 'cola_ahora|' || status || '=' || count(*)
FROM public.pegaso_ai_jobs
WHERE analysis_version = 'correlated-ai-0.5' AND status IN ('pending', 'running')
GROUP BY status ORDER BY status;

SELECT 'ultima_groq|episodio=' || incident_id || '|' || to_char(finished_at AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI')
       || '|' || left(regexp_replace(analysis_result->'analysis'->>'resumen', '\s+', ' ', 'g'), 300)
FROM (SELECT incident_id, finished_at, analysis_result FROM public.pegaso_ai_jobs
      WHERE status = 'completed' AND validation_result->'ejecucion'->>'proveedor' = 'groq'
      ORDER BY finished_at DESC LIMIT 3) g;
