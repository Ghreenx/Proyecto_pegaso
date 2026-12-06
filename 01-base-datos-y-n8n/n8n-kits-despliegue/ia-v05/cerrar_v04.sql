-- =====================================================================
-- Cierre de la cola v0.4 al activar la v0.5. Aprobado por Leonardo el 2026-10-16
-- ("Cerrar como reemplazados", docs/fase4/ia-diagnostico-y-diseno.md).
-- No borra nada: los pendientes v0.4 pasan a superseded con su motivo y quedan
-- en el historial. Un trabajo v0.4 "running" con el lease vencido (n8n se
-- interrumpió) pasa a failed con el mismo motivo, para no bloquear la cola v0.5.
-- Los completed y failed v0.4 no se tocan.
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';
WITH sup AS (
    UPDATE public.pegaso_ai_jobs
    SET status = 'superseded', updated_at = now(),
        closed_reason = 'Cola v0.4 reemplazada por v0.5 (prioridad v1); aprobado por Leonardo 2026-10-16'
    WHERE status = 'pending' AND analysis_version = 'correlated-ai-0.4'
    RETURNING incident_id
), stale AS (
    UPDATE public.pegaso_ai_jobs
    SET status = 'failed', review_status = 'needs_correction', updated_at = now(), finished_at = now(),
        last_error = 'Trabajo v0.4 interrumpido (lease vencido) al reemplazar la cola',
        closed_reason = 'Cola v0.4 reemplazada por v0.5 (prioridad v1); aprobado por Leonardo 2026-10-16',
        lease_token = NULL, lease_until = NULL
    WHERE status = 'running' AND analysis_version = 'correlated-ai-0.4' AND (lease_until IS NULL OR lease_until <= now())
    RETURNING id
)
SELECT 'cierre|superseded=' || (SELECT count(*) FROM sup) || '|episodios=' || (SELECT count(DISTINCT incident_id) FROM sup)
       || '|running_vencidos=' || (SELECT count(*) FROM stale);
COMMIT;
