-- =====================================================================
-- PEGASO 008 — Reversión
-- Elimina la vista de pendientes y el usuario pegaso_evidence.
-- La tabla evidence_retrieval_attempt solo se elimina si está vacía: si ya
-- registra intentos, se conserva (es evidencia de auditoría) y se avisa.
-- Los originales ya guardados en evidence_original NO se tocan.
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '008') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 008 registradas';
    END IF;

    DROP VIEW IF EXISTS public.evidence_pending_v1;

    IF to_regclass('public.evidence_retrieval_attempt') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM public.evidence_retrieval_attempt) THEN
            REVOKE ALL ON public.evidence_retrieval_attempt FROM pegaso_evidence_writer;
            RAISE NOTICE 'evidence_retrieval_attempt tiene filas: se conserva (sin permisos de escritura)';
        ELSE
            DROP TABLE public.evidence_retrieval_attempt;
        END IF;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_evidence') THEN
        REVOKE pegaso_evidence_writer FROM pegaso_evidence;
        DROP OWNED BY pegaso_evidence;
        BEGIN
            DROP ROLE pegaso_evidence;
        EXCEPTION WHEN dependent_objects_still_exist THEN
            RAISE NOTICE 'El rol pegaso_evidence se conserva: tiene permisos u objetos en otra base de datos del servidor';
        END;
    END IF;

    DELETE FROM public.pegaso_schema_migrations WHERE version = '008';
END $$;

COMMIT;
