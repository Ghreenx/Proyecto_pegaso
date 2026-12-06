-- PEGASO - Analizar cola IA v0.5 - "Tomar un trabajo" (cuenta pegaso_app). $1 = token de la ejecución.
-- Cola v0.5: primero la prioridad más alta (P4 > P3 > P2 > P1 > P0) y, dentro del nivel, el más antiguo.
-- P2+ se toman siempre antes que P1/P0, para que lo grave no espere por lo leve.
-- También toma fallos de infraestructura con reintento programado (máximo 3 intentos en total) si no
-- hay un trabajo más reciente del mismo episodio. Un solo trabajo en ejecución a la vez (índice singleton).
WITH picked AS (
    SELECT j.id
    FROM public.pegaso_ai_jobs j
    LEFT JOIN public.priority_assessment a ON a.id = j.priority_assessment_id
    WHERE j.analysis_version = 'correlated-ai-0.5' AND j.model_name = 'qwen3:4b-instruct'
      AND (j.status = 'pending'
           OR (j.status = 'failed' AND j.next_attempt_at IS NOT NULL AND j.next_attempt_at <= now() AND j.attempts < 3
               AND NOT EXISTS (SELECT 1 FROM public.pegaso_ai_jobs n
                               WHERE n.incident_id = j.incident_id AND n.analysis_version = 'correlated-ai-0.5' AND n.id > j.id)))
      AND NOT EXISTS (SELECT 1 FROM public.pegaso_ai_jobs r WHERE r.status = 'running')
    ORDER BY CASE a.priority WHEN 'P4' THEN 4 WHEN 'P3' THEN 3 WHEN 'P2' THEN 2 WHEN 'P1' THEN 1 ELSE 0 END DESC, j.created_at, j.id
    LIMIT 1
    FOR UPDATE OF j SKIP LOCKED
)
UPDATE public.pegaso_ai_jobs j
SET status = 'running', attempts = attempts + 1, lease_token = $1::text,
    lease_until = now() + interval '15 minutes', started_at = now(), updated_at = now(), next_attempt_at = NULL
FROM picked
WHERE j.id = picked.id
RETURNING j.id, j.incident_id, j.context_payload, j.lease_token, j.attempts;
