-- =====================================================================
-- PEGASO 028 — Reversión
-- Restaura case_bank_v1 a su definición de 024 (sin la exclusión de escenarios)
-- y borra eval_scenario_windows. Aborta si hay migraciones posteriores.
-- =====================================================================
BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '028') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 028 registradas';
    END IF;
END $$;

-- case_bank_v1 tal cual en 024 (sin el filtro de escenarios)
CREATE OR REPLACE VIEW public.case_bank_v1 AS
SELECT
    p.incident_id, p.summary, p.priority, p.priority_level, p.disposition,
    p.rules, p.categories, p.ports, p.anomaly_buckets, p.asset_type, p.criticality,
    concl.classification        AS conclusion,
    concl.conclusion            AS conclusion_text,
    rev.correction              AS ai_correction,
    act.action_type             AS action_taken,
    act.detalle                 AS action_detail,
    GREATEST(coalesce(concl.created_at, '-infinity'::timestamptz),
             coalesce(rev.decided_at, '-infinity'::timestamptz),
             coalesce(act.decided_at, '-infinity'::timestamptz)) AS decided_at
FROM public.case_profile_v1 p
LEFT JOIN LATERAL (
    SELECT x.classification, x.conclusion, x.created_at
    FROM public.analyst_conclusions x WHERE x.incident_id = p.incident_id
    ORDER BY x.created_at DESC, x.id DESC LIMIT 1
) concl ON true
LEFT JOIN LATERAL (
    SELECT d.decision, d.correction, d.decided_at
    FROM public.ai_review_decisions d JOIN public.pegaso_ai_jobs j ON j.id = d.job_id
    WHERE j.incident_id = p.incident_id
    ORDER BY d.decided_at DESC, d.id DESC LIMIT 1
) rev ON true
LEFT JOIN LATERAL (
    SELECT x.action_type, x.detalle, x.decided_at
    FROM public.analyst_response_actions x WHERE x.incident_id = p.incident_id
    ORDER BY x.decided_at DESC, x.id DESC LIMIT 1
) act ON true
WHERE concl.classification IS NOT NULL OR rev.decision IS NOT NULL OR act.action_type IS NOT NULL;
COMMENT ON VIEW public.case_bank_v1 IS
    'Banco de casos del CBR: episodios con una decisión del analista (conclusión, revisión de IA o acción tomada), con su conclusión, la corrección de la IA y la acción. La decisión vigente es la última de cada tipo.';

DROP TABLE IF EXISTS public.eval_scenario_windows;

DELETE FROM public.pegaso_schema_migrations WHERE version = '028';

COMMIT;
