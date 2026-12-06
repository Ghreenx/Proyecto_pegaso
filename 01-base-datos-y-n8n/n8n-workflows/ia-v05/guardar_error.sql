-- PEGASO - Analizar cola IA v0.5 - "Guardar error" (cuenta pegaso_app). $1 id, $2 token, $3 error.
-- Fallos de infraestructura (Ollama caído, conexión cortada, timeout...): se reintentan dentro de 30 min,
-- hasta 3 intentos en total. Rechazos de la validación o del contexto: no se reintentan (revisión humana).
WITH info AS (
    SELECT $3::text AS err,
           ($3::text ~* '(Evaluaci.n rechazada|Salida inv.lida|Contexto (de trabajo )?inconsistente|Contexto excede|no complet. la respuesta)') AS no_reintentable
), saved AS (
    UPDATE public.pegaso_ai_jobs j
    SET status = 'failed', last_error = left(i.err, 4000), review_status = 'needs_correction',
        next_attempt_at = CASE WHEN NOT i.no_reintentable AND j.attempts < 3 THEN now() + interval '30 minutes' END,
        closed_reason = CASE
            WHEN i.no_reintentable THEN 'Rechazado por la validación o el contexto: requiere revisión humana'
            WHEN j.attempts >= 3 THEN 'Fallo de infraestructura tras 3 intentos'
        END,
        finished_at = now(), updated_at = now(), lease_until = NULL, lease_token = NULL
    FROM info i
    WHERE j.id = $1::bigint AND j.lease_token = $2::text AND j.status = 'running'
    RETURNING j.id, j.incident_id, j.status, j.next_attempt_at
)
SELECT count(*) AS saved, coalesce(jsonb_agg(to_jsonb(saved)), '[]'::jsonb) AS jobs FROM saved;
