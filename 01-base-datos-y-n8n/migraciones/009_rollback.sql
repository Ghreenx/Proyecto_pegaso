-- =====================================================================
-- PEGASO 009 — Reversión
-- Elimina las vistas y el catálogo de la política v1 y el rol
-- pegaso_priority_writer. priority_assessment solo se elimina si está
-- vacía: si ya guarda evaluaciones, se conserva (es historial auditable),
-- junto con el catálogo de versiones que referencia, y se avisa.
-- No toca ninguna vista ni tabla del modelo v0.1.
-- =====================================================================

BEGIN;

DO $$
DECLARE keep boolean := false;
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '009') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 009 registradas';
    END IF;

    DROP VIEW IF EXISTS public.priority_v01_vs_v1;
    DROP VIEW IF EXISTS public.priority_current_v1;
    DROP VIEW IF EXISTS public.priority_v1_episode;
    DROP VIEW IF EXISTS public.priority_v1_evidence;

    IF to_regclass('public.priority_assessment') IS NOT NULL THEN
        IF EXISTS (SELECT 1 FROM public.priority_assessment) THEN
            keep := true;
            REVOKE ALL ON public.priority_assessment FROM pegaso_priority_writer;
            RAISE NOTICE 'priority_assessment tiene filas: se conserva (sin permisos de escritura), con priority_policy_versions';
        ELSE
            DROP TABLE public.priority_assessment;
        END IF;
    END IF;

    DROP TABLE IF EXISTS public.priority_ids_category_v1;
    DROP TABLE IF EXISTS public.priority_policy_rules;
    IF NOT keep THEN
        DROP TABLE IF EXISTS public.priority_policy_versions;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_priority_writer') THEN
        REVOKE pegaso_reader FROM pegaso_priority_writer;
        DROP OWNED BY pegaso_priority_writer;
        BEGIN
            DROP ROLE pegaso_priority_writer;
        EXCEPTION WHEN dependent_objects_still_exist THEN
            RAISE NOTICE 'El rol pegaso_priority_writer se conserva: tiene permisos u objetos en otra base de datos del servidor';
        END;
    END IF;

    DELETE FROM public.pegaso_schema_migrations WHERE version = '009';
END $$;

COMMIT;
