-- =====================================================================
-- PEGASO 011 — Reversión
-- Aborta si ya hay trabajos v0.5 o en estado superseded (son historial: hay
-- que decidir antes qué hacer con ellos). Si no, quita las columnas, el
-- índice, el estado nuevo y la cuenta pegaso_priority.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '011') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 011 registradas';
    END IF;
    IF EXISTS (SELECT 1 FROM public.pegaso_ai_jobs WHERE status = 'superseded' OR analysis_version = 'correlated-ai-0.5') THEN
        RAISE EXCEPTION 'Reversión abortada: ya hay trabajos v0.5 o superseded (historial); revisar antes de revertir';
    END IF;

    DROP INDEX IF EXISTS public.pegaso_ai_jobs_v05_one_pending_idx;
    DROP INDEX IF EXISTS public.pegaso_ai_jobs_assessment_idx;
    ALTER TABLE public.pegaso_ai_jobs DROP COLUMN IF EXISTS priority_assessment_id,
                                      DROP COLUMN IF EXISTS closed_reason,
                                      DROP COLUMN IF EXISTS next_attempt_at;
    ALTER TABLE public.pegaso_ai_jobs DROP CONSTRAINT IF EXISTS pegaso_ai_jobs_status_check;
    ALTER TABLE public.pegaso_ai_jobs ADD CONSTRAINT pegaso_ai_jobs_status_check
        CHECK (status = ANY (ARRAY['pending', 'running', 'completed', 'failed']));

    -- Permiso nuevo de 011. Los de pegaso_ai_jobs ya los usaba la cola v0.4: se conservan.
    REVOKE SELECT ON public.analyst_conclusions FROM pegaso_app;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_priority') THEN
        REVOKE pegaso_priority_writer FROM pegaso_priority;
        DROP OWNED BY pegaso_priority;
        BEGIN
            DROP ROLE pegaso_priority;
        EXCEPTION WHEN dependent_objects_still_exist THEN
            RAISE NOTICE 'El rol pegaso_priority se conserva: tiene permisos u objetos en otra base de datos del servidor';
        END;
    END IF;

    DELETE FROM public.pegaso_schema_migrations WHERE version = '011';
END $$;

COMMIT;
