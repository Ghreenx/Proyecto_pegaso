-- PEGASO - Analizar cola IA v0.5 - "Guardar evaluación" (cuenta pegaso_app).
-- $1 id, $2 token, $3 resultado, $4 validación. Borrador para revisión humana: completed significa que
-- terminó el proceso, no que el contenido esté aprobado. El token evita que otra ejecución lo sobrescriba.
WITH saved AS (
    UPDATE public.pegaso_ai_jobs
    SET status = 'completed', analysis_result = $3::jsonb, validation_result = $4::jsonb,
        review_status = CASE WHEN $4::jsonb->>'status' = 'needs_correction' THEN 'needs_correction' ELSE 'pending_human_review' END,
        last_error = NULL, next_attempt_at = NULL, finished_at = now(), updated_at = now(), lease_until = NULL, lease_token = NULL
    WHERE id = $1::bigint AND lease_token = $2::text AND status = 'running'
    RETURNING id, incident_id, status, review_status
)
SELECT count(*) AS saved, coalesce(jsonb_agg(to_jsonb(saved)), '[]'::jsonb) AS jobs FROM saved;
