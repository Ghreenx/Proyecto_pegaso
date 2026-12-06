-- Singleton index is mandatory. A concurrent claim may fail its unique check;
-- it then makes no Ollama call. No automatic stale-job reclamation.
WITH picked AS (
 SELECT id FROM public.pegaso_ai_jobs
 WHERE status='pending' AND analysis_version='correlated-ai-0.4'
 AND model_name='qwen3:4b-instruct'
 AND NOT EXISTS (SELECT 1 FROM public.pegaso_ai_jobs WHERE status='running')
 ORDER BY created_at,id LIMIT 1 FOR UPDATE SKIP LOCKED
)
UPDATE public.pegaso_ai_jobs j
SET status='running',attempts=attempts+1,lease_token=$1::text,
 lease_until=now()+interval '15 minutes',started_at=now(),updated_at=now()
FROM picked WHERE j.id=picked.id
RETURNING j.id,j.incident_id,j.context_payload,j.lease_token;
