-- =====================================================================
-- PEGASO 007 — Roles y permisos mínimos v1
--
-- Requiere 006. Contexto (producción, 2026-10-15): las tablas de PEGASO
-- pertenecen a pegaso_app; los objetos de 006 los creó el superusuario n8n,
-- así que pegaso_app no tiene permisos sobre ellos.
--
-- Qué hace (solo permisos; no cambia datos ni estructura):
--   * pegaso_app (workflows): lectura de los catálogos y vistas nuevas de 006.
--   * Crea tres roles de GRUPO sin login (las cuentas reales, con su
--     contraseña, se crean aparte y se hacen miembros de estos grupos):
--       pegaso_reader          lectura de todas las tablas y vistas de PEGASO
--                              (salvo ti_lookup_attempts y ti_provider_control)
--       pegaso_analyst         lectura + INSERT de decisiones, estados de caso
--                              y conclusiones
--       pegaso_evidence_writer lectura + INSERT en evidence_original
--   * Ningún rol recibe UPDATE ni DELETE. La evidencia sigue siendo append-only
--     y queda en manos de un dueño distinto de quien escribe.
--
-- Idempotente. Reversión: 007_rollback.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '006') THEN
        RAISE EXCEPTION '007 requiere la migración 006';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        RAISE EXCEPTION 'No existe el rol pegaso_app';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_reader') THEN
        CREATE ROLE pegaso_reader NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_analyst') THEN
        CREATE ROLE pegaso_analyst NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_evidence_writer') THEN
        CREATE ROLE pegaso_evidence_writer NOLOGIN;
    END IF;
END $$;

COMMENT ON ROLE pegaso_reader IS 'PEGASO: lectura de eventos, episodios, evidencia, decisiones y vistas (grupo sin login).';
COMMENT ON ROLE pegaso_analyst IS 'PEGASO: lectura + registro de decisiones, estados de caso y conclusiones (grupo sin login).';
COMMENT ON ROLE pegaso_evidence_writer IS 'PEGASO: lectura + instantáneas en evidence_original (grupo sin login).';

GRANT pegaso_reader TO pegaso_analyst;
GRANT pegaso_reader TO pegaso_evidence_writer;

-- ---------------------------------------------------------------------
-- Lectura
-- ---------------------------------------------------------------------
GRANT USAGE ON SCHEMA public TO pegaso_reader;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO pegaso_reader;          -- incluye vistas
REVOKE SELECT ON public.ti_lookup_attempts, public.ti_provider_control FROM pegaso_reader;

-- ---------------------------------------------------------------------
-- Escritura acotada (solo INSERT; las tablas son append-only por trigger)
-- ---------------------------------------------------------------------
GRANT INSERT ON public.analyst_link_decisions, public.analyst_relation_decisions,
                public.case_status_history, public.analyst_conclusions
      TO pegaso_analyst;
GRANT USAGE ON SEQUENCE public.analyst_link_decisions_id_seq, public.analyst_relation_decisions_id_seq,
                        public.case_status_history_id_seq, public.analyst_conclusions_id_seq
      TO pegaso_analyst;

GRANT INSERT ON public.evidence_original TO pegaso_evidence_writer;
GRANT USAGE ON SEQUENCE public.evidence_original_id_seq TO pegaso_evidence_writer;

-- ---------------------------------------------------------------------
-- pegaso_app (workflows): lectura de lo nuevo de 006
-- ---------------------------------------------------------------------
GRANT SELECT ON public.episode_policy, public.sensor_catalog, public.pegaso_schema_migrations,
                public.event_origin_v1, public.evidence_link_v1,
                public.incident_relation_current_v1, public.case_current_status_v1
      TO pegaso_app;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('007', 'Roles y permisos mínimos v1: pegaso_reader, pegaso_analyst, pegaso_evidence_writer; lectura de objetos 006 para pegaso_app')
ON CONFLICT (version) DO NOTHING;

COMMIT;
