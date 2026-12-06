-- =====================================================================
-- PEGASO 007 — Reversión
-- Quita los permisos que agregó 007 y elimina los tres roles de grupo.
-- Aborta si alguno de esos roles tiene miembros (cuentas reales): hay que
-- quitarlos de forma explícita antes de revertir.
-- =====================================================================

BEGIN;

DO $$
DECLARE
    r text;
BEGIN
    IF EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version > '007') THEN
        RAISE EXCEPTION 'Reversión abortada: hay migraciones posteriores a 007 registradas';
    END IF;

    FOREACH r IN ARRAY ARRAY['pegaso_reader', 'pegaso_analyst', 'pegaso_evidence_writer'] LOOP
        IF EXISTS (
            SELECT 1
            FROM pg_auth_members m
            JOIN pg_roles g ON g.oid = m.roleid
            JOIN pg_roles u ON u.oid = m.member
            WHERE g.rolname = r
              AND u.rolname NOT IN ('pegaso_analyst', 'pegaso_evidence_writer')
        ) THEN
            RAISE EXCEPTION 'Reversión abortada: el rol % tiene miembros; quitarlos antes de revertir', r;
        END IF;
    END LOOP;

    REVOKE SELECT ON public.episode_policy, public.sensor_catalog, public.pegaso_schema_migrations,
                     public.event_origin_v1, public.evidence_link_v1,
                     public.incident_relation_current_v1, public.case_current_status_v1
           FROM pegaso_app;

    FOREACH r IN ARRAY ARRAY['pegaso_analyst', 'pegaso_evidence_writer', 'pegaso_reader'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) THEN
            EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I', r);
            EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', r);
            EXECUTE format('REVOKE ALL ON SCHEMA public FROM %I', r);
            EXECUTE format('DROP ROLE %I', r);
        END IF;
    END LOOP;
END $$;

DELETE FROM public.pegaso_schema_migrations WHERE version = '007';

COMMIT;
