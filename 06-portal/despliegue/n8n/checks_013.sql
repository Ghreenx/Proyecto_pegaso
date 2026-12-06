-- Comprobaciones de 013 (portal del analista) en producción. Todo se DESHACE, incluida la prueba funcional.
BEGIN;
SET LOCAL lock_timeout = '5s';
DO $$
DECLARE n_views int; n_ep bigint; n_inc bigint;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '013') THEN
        RAISE EXCEPTION '013 no figura en pegaso_schema_migrations';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_portal' AND rolcanlogin AND NOT rolsuper AND NOT rolcreaterole AND NOT rolcreatedb) THEN
        RAISE EXCEPTION 'no existe la cuenta pegaso_portal con LOGIN y sin privilegios de administración';
    END IF;
    SELECT count(*) INTO n_views FROM pg_views WHERE schemaname = 'portal';
    IF n_views <> 9 THEN RAISE EXCEPTION 'el esquema portal tiene % vistas (esperadas 9)', n_views; END IF;
    IF has_table_privilege('pegaso_portal', 'public.security_events', 'SELECT') OR has_table_privilege('pegaso_portal', 'public.incidents', 'SELECT')
       OR has_table_privilege('pegaso_portal', 'public.case_status_history', 'UPDATE') OR has_table_privilege('pegaso_portal', 'public.case_status_history', 'DELETE') THEN
        RAISE EXCEPTION 'pegaso_portal tiene más permisos de los previstos';
    END IF;
    IF NOT (has_table_privilege('pegaso_portal', 'public.case_status_history', 'INSERT') AND has_table_privilege('pegaso_portal', 'public.ai_review_decisions', 'INSERT')
            AND has_table_privilege('pegaso_portal', 'portal.episodios', 'SELECT') AND has_table_privilege('pegaso_portal', 'portal.eventos', 'SELECT')) THEN
        RAISE EXCEPTION 'faltan permisos de pegaso_portal';
    END IF;
END $$;

SET LOCAL ROLE pegaso_portal;
DO $$
DECLARE n_ep bigint; n_ev bigint; ep bigint;
BEGIN
    SELECT count(*) INTO n_ep FROM portal.episodios;
    SELECT count(*) INTO n_ev FROM portal.eventos WHERE hora > now() - interval '1 day';
    SELECT episodio INTO ep FROM portal.episodios ORDER BY episodio LIMIT 1;
    IF ep IS NOT NULL THEN
        INSERT INTO public.case_status_history (incident_id, status, actor) VALUES (ep, 'in_progress', 'checks_013');   -- se deshace
    END IF;
    BEGIN
        PERFORM 1 FROM public.security_events LIMIT 1;
        RAISE EXCEPTION 'pegaso_portal pudo leer security_events';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
    RAISE NOTICE 'OK: pruebas de 013 (% episodios y % eventos del último día visibles para el portal; solo lee vistas y añade decisiones)', n_ep, n_ev;
END $$;
RESET ROLE;
ROLLBACK;
