-- =====================================================================
-- Guardar en priority_assessment el resultado v1 de los episodios cuyo
-- resultado cambió (o que aún no tienen ninguna evaluación guardada).
-- "Cambió" = otra prioridad, otro estado, otra disposición u otro conjunto
-- de reglas aplicadas. Un evento nuevo que no cambia nada de eso no añade
-- fila (la huella de la evidencia se guarda, pero no dispara por sí sola).
-- Ejecutar con el rol pegaso_priority_writer. Variable psql :assessed_by.
-- =====================================================================
WITH cur AS (
    SELECT e.*,
           (SELECT string_agg(DISTINCT r->>'rule', ',' ORDER BY r->>'rule') FROM jsonb_array_elements(e.reasons) r) AS rule_set
    FROM public.priority_v1_episode e
), prev AS (
    SELECT c.*,
           (SELECT string_agg(DISTINCT r->>'rule', ',' ORDER BY r->>'rule') FROM jsonb_array_elements(c.reasons) r) AS rule_set
    FROM public.priority_current_v1 c
), ins AS (
    INSERT INTO public.priority_assessment
        (incident_id, policy_version, priority, evaluation_status, disposition, reasons, evidence_fingerprint, assessed_by)
    SELECT cur.incident_id, 'v1', cur.priority, cur.evaluation_status, cur.disposition, cur.reasons, cur.evidence_fingerprint, :'assessed_by'
    FROM cur
    LEFT JOIN prev ON prev.incident_id = cur.incident_id
    WHERE prev.incident_id IS NULL
       OR prev.priority IS DISTINCT FROM cur.priority
       OR prev.evaluation_status IS DISTINCT FROM cur.evaluation_status
       OR prev.disposition IS DISTINCT FROM cur.disposition
       OR prev.rule_set IS DISTINCT FROM cur.rule_set
    RETURNING incident_id, priority
)
SELECT 'snapshot_v1|insertadas=' || count(*) || '|' || coalesce(string_agg(DISTINCT priority, ',' ORDER BY priority), '-') FROM ins;
