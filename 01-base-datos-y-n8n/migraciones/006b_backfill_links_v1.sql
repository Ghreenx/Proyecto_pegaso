-- =====================================================================
-- PEGASO 006b — Clasificación retroactiva de vínculos existentes
--
-- Requiere 006. Solo escribe en las columnas NUEVAS (association_basis,
-- link_class, evidence_role, method, method_version, match_details,
-- created_by, classification_source, classified_at) y únicamente donde
-- association_basis IS NULL. No modifica relation_type ni relation_reason.
-- Cada fila actualizada queda registrada en evidence_change_log con
-- application_name = 'pegaso-006b-backfill'.
--
-- Mapeo determinista (relation_type + texto de relation_reason, 2026-10-15):
--   candidate, primer evento del episodio  -> seed                 / association           / base
--   candidate, resto                       -> same_correlation_key / association           / base
--   corroborating, '...por flujo...'       -> flow_exact           / technical_correlation / support
--   corroborating, '...DNS...'             -> dns_same_domain      / temporal_coincidence  / context
--   contextual, 'behavior_scan_context_v01:...' -> host_time_window / temporal_coincidence / context
--   cualquier otro                         -> unclassified (se informa; no se inventa clase)
-- =====================================================================

BEGIN;
SET LOCAL application_name = 'pegaso-006b-backfill';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '006') THEN
        RAISE EXCEPTION '006b requiere la migración 006';
    END IF;
END $$;

WITH first_candidate AS (
    SELECT DISTINCT ON (ie.incident_id) ie.id
    FROM public.incident_events ie
    JOIN public.security_events se ON se.id = ie.security_event_id
    WHERE ie.relation_type = 'candidate'
    ORDER BY ie.incident_id, se.event_time, ie.added_at, ie.id
),
classified AS (
    SELECT
        ie.id,
        CASE
            WHEN ie.relation_type = 'candidate' AND fc.id IS NOT NULL THEN 'seed'
            WHEN ie.relation_type = 'candidate'                        THEN 'same_correlation_key'
            WHEN ie.relation_type = 'corroborating' AND ie.relation_reason ILIKE '%por flujo%' THEN 'flow_exact'
            WHEN ie.relation_type = 'corroborating' AND ie.relation_reason ILIKE '%DNS%'       THEN 'dns_same_domain'
            WHEN ie.relation_type = 'contextual' AND ie.relation_reason LIKE 'behavior_scan_context_v01:%' THEN 'host_time_window'
            ELSE 'unclassified'
        END AS basis
    FROM public.incident_events ie
    LEFT JOIN first_candidate fc ON fc.id = ie.id
    WHERE ie.association_basis IS NULL
)
UPDATE public.incident_events ie
SET association_basis     = c.basis,
    link_class            = CASE c.basis
                                WHEN 'seed'                 THEN 'association'
                                WHEN 'same_correlation_key' THEN 'association'
                                WHEN 'flow_exact'           THEN 'technical_correlation'
                                WHEN 'dns_same_domain'      THEN 'temporal_coincidence'
                                WHEN 'host_time_window'     THEN 'temporal_coincidence'
                            END,
    evidence_role         = CASE c.basis
                                WHEN 'seed'                 THEN 'base'
                                WHEN 'same_correlation_key' THEN 'base'
                                WHEN 'flow_exact'           THEN 'support'
                                WHEN 'dns_same_domain'      THEN 'context'
                                WHEN 'host_time_window'     THEN 'context'
                            END,
    method                = 'legacy:' || ie.relation_type,
    method_version        = 'pre-006',
    match_details         = jsonb_build_object('legacy_reason', ie.relation_reason),
    created_by            = 'backfill:006b',
    classification_source = 'backfill',
    classified_at         = now()
FROM classified c
WHERE ie.id = c.id;

UPDATE public.incident_relations
SET method                = COALESCE(relation_metadata ->> 'correlation_method', 'manual_sql'),
    method_version        = 'manual-2026-10-13',
    created_by            = 'manual:no_registrado',
    match_details         = jsonb_build_object('legacy_metadata', relation_metadata),
    classification_source = 'backfill'
WHERE method IS NULL;

DO $$
DECLARE
    n_unclassified bigint;
BEGIN
    SELECT count(*) INTO n_unclassified
    FROM public.incident_events WHERE association_basis = 'unclassified';
    RAISE NOTICE '006b: vínculos sin clasificar = %', n_unclassified;
END $$;

COMMIT;

SELECT relation_type, association_basis, link_class, evidence_role, count(*) AS n
FROM public.incident_events
GROUP BY 1, 2, 3, 4
ORDER BY n DESC;
