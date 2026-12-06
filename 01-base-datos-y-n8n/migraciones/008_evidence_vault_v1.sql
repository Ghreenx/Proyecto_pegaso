-- =====================================================================
-- PEGASO 008 — Caja fuerte automática v1
--
-- Requiere 006 y 007. Aditiva: no cambia datos ni objetos existentes.
--
-- Qué hace:
--   * Crea el usuario pegaso_evidence (LOGIN), miembro del grupo
--     pegaso_evidence_writer: puede leer y AÑADIR originales, nada más.
--     Se crea SIN contraseña, así que no puede iniciar sesión hasta que el
--     operador se la asigne en el servidor (\password pegaso_evidence).
--     La contraseña solo se guarda en las credenciales de n8n.
--   * evidence_retrieval_attempt (append-only): cada intento de copia que
--     no terminó en la caja fuerte (no encontrado, ambiguo, error...), para
--     no reintentar sin límite y poder auditarlo.
--   * evidence_pending_v1: eventos vinculados a episodios que aún no tienen
--     original en la caja fuerte, con lo necesario para recuperarlo.
--
-- Idempotente. Reversión: 008_rollback.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '007') THEN
        RAISE EXCEPTION '008 requiere la migración 007';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_evidence') THEN
        CREATE ROLE pegaso_evidence LOGIN INHERIT CONNECTION LIMIT 5;
    END IF;
END $$;

COMMENT ON ROLE pegaso_evidence IS
    'PEGASO: cuenta del workflow Evidence Vault (n8n). Miembro de pegaso_evidence_writer: lectura + INSERT en evidence_original y evidence_retrieval_attempt.';
GRANT pegaso_evidence_writer TO pegaso_evidence;

-- ---------------------------------------------------------------------
-- Intentos de copia fallidos (append-only)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.evidence_retrieval_attempt (
    id                 bigserial PRIMARY KEY,
    security_event_id  bigint NOT NULL REFERENCES public.security_events (id) ON DELETE RESTRICT,
    attempted_at       timestamptz NOT NULL DEFAULT now(),
    status             text NOT NULL CHECK (status IN ('not_found', 'ambiguous', 'error', 'unsupported')),
    detail             jsonb NOT NULL DEFAULT '{}'::jsonb,
    attempted_by       text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_retrieval_attempt_event
    ON public.evidence_retrieval_attempt (security_event_id, attempted_at DESC);

COMMENT ON TABLE public.evidence_retrieval_attempt IS
    'Intentos de copiar un original a evidence_original que no lo consiguieron (not_found, ambiguous, error, unsupported). Append-only.';

CREATE OR REPLACE TRIGGER trg_evidence_retrieval_attempt_append_only
    BEFORE UPDATE OR DELETE ON public.evidence_retrieval_attempt
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

-- ---------------------------------------------------------------------
-- Pendientes: vinculados a episodios y sin original
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW public.evidence_pending_v1 AS
WITH linked AS (
    SELECT security_event_id, min(added_at) AS first_linked_at
    FROM public.incident_events
    GROUP BY security_event_id
), attempts AS (
    SELECT security_event_id,
           count(*)                                         AS failed_attempts,
           max(attempted_at)                                AS last_attempt_at,
           (array_agg(status ORDER BY attempted_at DESC))[1] AS last_status
    FROM public.evidence_retrieval_attempt
    GROUP BY security_event_id
)
SELECT
    se.id                                               AS security_event_id,
    se.source_product,
    se.route,
    l.first_linked_at,
    CASE
        WHEN se.wazuh_alert_id IS NOT NULL                                   THEN 'wazuh_alert'
        WHEN se.raw_event #>> '{provenance,archive_record}' IS NOT NULL       THEN 'embedded_archive'
        WHEN se.raw_event #>> '{provenance,archive_id}' IS NOT NULL           THEN 'wazuh_archive'
        ELSE 'unknown'
    END                                                 AS retrieval_kind,
    se.wazuh_alert_id,
    CASE WHEN se.wazuh_alert_id ~ '^[0-9]+(\.[0-9]+)?$'
         THEN 'wazuh-alerts-4.x-' || to_char(
                  to_timestamp(split_part(se.wazuh_alert_id, '.', 1)::double precision) AT TIME ZONE 'UTC',
                  'YYYY.MM.DD')
    END                                                 AS wazuh_index_hint,
    se.raw_event #>> '{provenance,archive_id}'          AS archive_id,
    se.raw_event #>> '{provenance,archive_file}'        AS archive_file,
    CASE WHEN se.raw_event #>> '{provenance,archive_offset}' ~ '^[0-9]+$'
         THEN (se.raw_event #>> '{provenance,archive_offset}')::bigint END AS archive_offset,
    se.raw_event #>> '{provenance,archive_sha256}'      AS archive_sha256,
    coalesce(a.failed_attempts, 0)                      AS failed_attempts,
    a.last_attempt_at,
    a.last_status
FROM public.security_events se
JOIN linked l ON l.security_event_id = se.id
LEFT JOIN attempts a ON a.security_event_id = se.id
WHERE NOT EXISTS (SELECT 1 FROM public.evidence_original eo WHERE eo.security_event_id = se.id);

COMMENT ON VIEW public.evidence_pending_v1 IS
    'Eventos vinculados a algún episodio sin original en evidence_original. retrieval_kind: wazuh_alert (Indexer por id), embedded_archive (registro incrustado por Discovery), wazuh_archive (archives por offset+sha256), unknown.';

-- ---------------------------------------------------------------------
-- Permisos (solo lectura e INSERT)
-- ---------------------------------------------------------------------
GRANT SELECT, INSERT ON public.evidence_retrieval_attempt TO pegaso_evidence_writer;
GRANT USAGE ON SEQUENCE public.evidence_retrieval_attempt_id_seq TO pegaso_evidence_writer;
GRANT SELECT ON public.evidence_retrieval_attempt, public.evidence_pending_v1 TO pegaso_reader;
GRANT SELECT ON public.evidence_pending_v1 TO pegaso_evidence_writer;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('008', 'Caja fuerte automática v1: usuario pegaso_evidence, evidence_retrieval_attempt y evidence_pending_v1')
ON CONFLICT (version) DO NOTHING;

COMMIT;
