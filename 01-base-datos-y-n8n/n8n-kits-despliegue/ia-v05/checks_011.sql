-- Comprobaciones de 011 en producción. Todo dentro de una transacción que se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '011') THEN
        RAISE EXCEPTION '011 no figura en pegaso_schema_migrations';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_priority' AND rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb) THEN
        RAISE EXCEPTION 'no existe el usuario pegaso_priority con LOGIN y sin privilegios de administración';
    END IF;
    IF NOT pg_has_role('pegaso_priority', 'pegaso_priority_writer', 'MEMBER') THEN
        RAISE EXCEPTION 'pegaso_priority no es miembro de pegaso_priority_writer';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'pegaso_ai_jobs_status_check'
                   AND pg_get_constraintdef(oid) LIKE '%superseded%') THEN
        RAISE EXCEPTION 'pegaso_ai_jobs no admite el estado superseded';
    END IF;
    IF (SELECT count(*) FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'pegaso_ai_jobs'
        AND column_name IN ('priority_assessment_id', 'closed_reason', 'next_attempt_at')) <> 3 THEN
        RAISE EXCEPTION 'faltan columnas nuevas en pegaso_ai_jobs';
    END IF;
    IF to_regclass('public.pegaso_ai_jobs_v05_one_pending_idx') IS NULL OR to_regclass('public.pegaso_ai_jobs_one_running_idx') IS NULL THEN
        RAISE EXCEPTION 'faltan los índices de un pendiente v0.5 por episodio o de un solo trabajo en ejecución';
    END IF;
    IF NOT (has_table_privilege('pegaso_app', 'public.pegaso_ai_jobs', 'SELECT')
            AND has_table_privilege('pegaso_app', 'public.pegaso_ai_jobs', 'INSERT')
            AND has_table_privilege('pegaso_app', 'public.pegaso_ai_jobs', 'UPDATE')
            AND has_table_privilege('pegaso_app', 'public.analyst_conclusions', 'SELECT')) THEN
        RAISE EXCEPTION 'pegaso_app no tiene los permisos de la cola';
    END IF;
END $$;

SET LOCAL ROLE pegaso_priority;
DO $$
DECLARE n bigint;
BEGIN
    SELECT count(*) INTO n FROM public.priority_v1_episode;                       -- puede evaluar
    INSERT INTO public.priority_assessment (incident_id, policy_version, priority, evaluation_status, disposition, reasons, evidence_fingerprint, assessed_by)
    SELECT incident_id, 'v1', priority, evaluation_status, disposition, reasons, evidence_fingerprint, 'checks_011'
    FROM public.priority_v1_episode ORDER BY incident_id LIMIT 1;                 -- puede guardar (se deshace)
    BEGIN
        UPDATE public.priority_assessment SET assessed_by = assessed_by WHERE false;
        RAISE EXCEPTION 'pegaso_priority pudo hacer UPDATE en priority_assessment';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        UPDATE public.pegaso_ai_jobs SET status = status WHERE false;
        RAISE EXCEPTION 'pegaso_priority pudo hacer UPDATE en pegaso_ai_jobs';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        UPDATE public.security_events SET status = status WHERE false;
        RAISE EXCEPTION 'pegaso_priority pudo hacer UPDATE en security_events';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        UPDATE public.incidents SET priority = priority WHERE false;
        RAISE EXCEPTION 'pegaso_priority pudo hacer UPDATE en incidents';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RAISE NOTICE 'OK: pruebas de 011 (episodios evaluables: %; pegaso_priority solo lee y añade evaluaciones)', n;
END $$;
RESET ROLE;

ROLLBACK;
