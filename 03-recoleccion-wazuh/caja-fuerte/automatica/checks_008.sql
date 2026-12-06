-- Comprobaciones de 008 en producción. Todo dentro de una transacción que se DESHACE.
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '008') THEN
        RAISE EXCEPTION '008 no figura en pegaso_schema_migrations';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_evidence' AND rolcanlogin) THEN
        RAISE EXCEPTION 'no existe el usuario pegaso_evidence con LOGIN';
    END IF;
    IF NOT pg_has_role('pegaso_evidence', 'pegaso_evidence_writer', 'MEMBER') THEN
        RAISE EXCEPTION 'pegaso_evidence no es miembro de pegaso_evidence_writer';
    END IF;
END $$;

SET LOCAL ROLE pegaso_evidence;
DO $$
DECLARE n bigint;
BEGIN
    SELECT count(*) INTO n FROM public.evidence_pending_v1;          -- puede leer pendientes
    INSERT INTO public.evidence_retrieval_attempt (security_event_id, status, attempted_by)
    SELECT id, 'error', 'checks_008' FROM public.security_events ORDER BY id LIMIT 1;   -- puede añadir intentos (se deshace)
    BEGIN
        UPDATE public.evidence_original SET retrieved_by = retrieved_by WHERE false;
        RAISE EXCEPTION 'pegaso_evidence pudo hacer UPDATE en evidence_original';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        DELETE FROM public.evidence_retrieval_attempt WHERE false;
        RAISE EXCEPTION 'pegaso_evidence pudo hacer DELETE en evidence_retrieval_attempt';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        UPDATE public.security_events SET status = status WHERE false;
        RAISE EXCEPTION 'pegaso_evidence pudo hacer UPDATE en security_events';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    BEGIN
        INSERT INTO public.incident_events (incident_id, security_event_id, relation_type) SELECT 0, 0, 'x' WHERE false;
        RAISE EXCEPTION 'pegaso_evidence pudo hacer INSERT en incident_events';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RAISE NOTICE 'OK: pruebas de 008 (pendientes legibles: %; solo lectura e INSERT)', n;
END $$;
RESET ROLE;

ROLLBACK;
