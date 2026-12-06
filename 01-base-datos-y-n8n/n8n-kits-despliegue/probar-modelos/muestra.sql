-- Prueba de modelos locales (Fase 5): muestra de contextos congelados, SOLO LECTURA. Variable: limite.
-- El último trabajo terminado de cada episodio con contexto pegaso-ai-0.5, los más recientes primero.
-- Cada fila tiene la forma que devuelve "Tomar un trabajo" (id, incident_id, context_payload): es lo que
-- recibe el nodo "Prepare AI Context". Una sola línea: un arreglo JSON.
WITH ultimo AS (
    SELECT DISTINCT ON (incident_id) id, incident_id, context_payload, finished_at
    FROM public.pegaso_ai_jobs
    WHERE status = 'completed' AND context_payload->>'context_version' = 'pegaso-ai-0.5'
    ORDER BY incident_id, finished_at DESC NULLS LAST, id DESC
), muestra AS (
    SELECT * FROM ultimo ORDER BY finished_at DESC NULLS LAST, id DESC LIMIT :limite
)
SELECT coalesce(jsonb_agg(jsonb_build_object('id', id, 'incident_id', incident_id, 'context_payload', context_payload)
                          ORDER BY finished_at DESC NULLS LAST, id DESC), '[]'::jsonb)
FROM muestra;
