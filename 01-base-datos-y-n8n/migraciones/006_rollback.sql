-- =====================================================================
-- PEGASO 006 — Reversión
--
-- Elimina SOLO los objetos creados por 006 y las columnas que agregó.
-- No toca filas existentes de security_events, incidents,
-- incident_events ni incident_relations (sus columnas originales quedan
-- intactas; las columnas nuevas se reconstruyen ejecutando de nuevo 006 y 006b).
--
-- Salvaguarda: se ABORTA si ya hay evidencia preservada, decisiones de
-- analistas, estados de caso, conclusiones o cambios registrados que no
-- provengan del backfill 006b. En ese caso hay que exportar esos datos y
-- decidir de forma explícita; este script nunca los descarta.
-- =====================================================================

BEGIN;

DO $$
DECLARE
    t text;
    n bigint;
BEGIN
    FOREACH t IN ARRAY ARRAY['evidence_original', 'analyst_link_decisions', 'analyst_relation_decisions',
                             'case_status_history', 'analyst_conclusions']
    LOOP
        IF to_regclass('public.' || t) IS NOT NULL THEN
            EXECUTE format('SELECT count(*) FROM public.%I', t) INTO n;
            IF n > 0 THEN
                RAISE EXCEPTION 'Reversión abortada: public.% contiene % filas (evidencia o decisiones). Exportar y decidir antes de revertir.', t, n;
            END IF;
        END IF;
    END LOOP;

    IF to_regclass('public.pegaso_schema_migrations') IS NOT NULL THEN
        SELECT count(*) INTO n FROM public.pegaso_schema_migrations WHERE version <> '006';
        IF n > 0 THEN
            RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 006 registradas; revertirlas primero.';
        END IF;
    END IF;

    IF to_regclass('public.evidence_change_log') IS NOT NULL THEN
        SELECT count(*) INTO n FROM public.evidence_change_log
        WHERE application_name IS DISTINCT FROM 'pegaso-006b-backfill';
        IF n > 0 THEN
            RAISE EXCEPTION 'Reversión abortada: evidence_change_log contiene % cambios que no provienen del backfill 006b.', n;
        END IF;
    END IF;
END $$;

DROP VIEW IF EXISTS public.case_current_status_v1;
DROP VIEW IF EXISTS public.incident_relation_current_v1;
DROP VIEW IF EXISTS public.evidence_link_v1;
DROP VIEW IF EXISTS public.event_origin_v1;

DROP TRIGGER IF EXISTS trg_incident_events_change_log ON public.incident_events;
DROP TRIGGER IF EXISTS trg_incident_relations_change_log ON public.incident_relations;

DROP TABLE IF EXISTS public.analyst_conclusions;
DROP TABLE IF EXISTS public.case_status_history;
DROP TABLE IF EXISTS public.analyst_relation_decisions;
DROP TABLE IF EXISTS public.analyst_link_decisions;
DROP TABLE IF EXISTS public.evidence_original;
DROP TABLE IF EXISTS public.evidence_change_log;
DROP TABLE IF EXISTS public.episode_policy;
DROP TABLE IF EXISTS public.sensor_catalog;

DROP FUNCTION IF EXISTS public.pegaso_evidence_original_hash();
DROP FUNCTION IF EXISTS public.pegaso_log_row_change();
DROP FUNCTION IF EXISTS public.pegaso_reject_change();

ALTER TABLE public.incident_events
    DROP CONSTRAINT IF EXISTS incident_events_association_basis_check,
    DROP CONSTRAINT IF EXISTS incident_events_link_class_check,
    DROP CONSTRAINT IF EXISTS incident_events_evidence_role_check,
    DROP CONSTRAINT IF EXISTS incident_events_classification_source_check,
    DROP COLUMN IF EXISTS association_basis,
    DROP COLUMN IF EXISTS link_class,
    DROP COLUMN IF EXISTS evidence_role,
    DROP COLUMN IF EXISTS method,
    DROP COLUMN IF EXISTS method_version,
    DROP COLUMN IF EXISTS match_details,
    DROP COLUMN IF EXISTS created_by,
    DROP COLUMN IF EXISTS classification_source,
    DROP COLUMN IF EXISTS classified_at;

ALTER TABLE public.incident_relations
    DROP CONSTRAINT IF EXISTS incident_relations_classification_source_check,
    DROP COLUMN IF EXISTS method,
    DROP COLUMN IF EXISTS method_version,
    DROP COLUMN IF EXISTS created_by,
    DROP COLUMN IF EXISTS match_details,
    DROP COLUMN IF EXISTS classification_source;

COMMENT ON COLUMN public.incident_relations.relation_type IS NULL;

ALTER TABLE public.source_product_catalog
    DROP COLUMN IF EXISTS event_time_field,
    DROP COLUMN IF EXISTS event_time_semantics;

DROP TABLE IF EXISTS public.pegaso_schema_migrations;

COMMIT;
