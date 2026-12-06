-- =====================================================================
-- PEGASO 006 — Trazabilidad y contratos de datos v1 (migración aditiva)
--
-- Diseño aprobado: docs/fase2/contratos-y-trazabilidad.md (2026-10-15)
--   - Log original: opción C' (referencia + instantánea en evidence_original)
--   - Episodios: inactividad 30 min o duración máxima 24 h (episode_policy v1)
--   - Esquema: columnas nulables + tablas nuevas; nada existente se borra
--
-- Qué hace:
--   * Agrega columnas NULLABLE a incident_events, incident_relations y
--     source_product_catalog (no cambia filas existentes salvo completar
--     las dos columnas nuevas del catálogo de 5 productos).
--   * Crea tablas nuevas append-only: evidence_original, evidence_change_log,
--     analyst_link_decisions, analyst_relation_decisions,
--     case_status_history, analyst_conclusions; y catálogos sensor_catalog,
--     episode_policy, pegaso_schema_migrations.
--   * Crea vistas nuevas *_v1. No modifica ninguna vista existente.
--   * Registra cambios (UPDATE/DELETE) de incident_events e
--     incident_relations en evidence_change_log.
--
-- Idempotente (puede ejecutarse dos veces). Reversión: 006_rollback.sql
-- Ejecutar con: psql -v ON_ERROR_STOP=1 -f 006_traceability_v1.sql
-- =====================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS public.pegaso_schema_migrations (
    version      text PRIMARY KEY,
    description  text NOT NULL,
    applied_at   timestamptz NOT NULL DEFAULT now(),
    applied_by   text NOT NULL DEFAULT current_user
);

-- ---------------------------------------------------------------------
-- 1. Vínculos evento -> episodio: clasificación explícita
-- ---------------------------------------------------------------------
ALTER TABLE public.incident_events
    ADD COLUMN IF NOT EXISTS association_basis     text,
    ADD COLUMN IF NOT EXISTS link_class            text,
    ADD COLUMN IF NOT EXISTS evidence_role         text,
    ADD COLUMN IF NOT EXISTS method                text,
    ADD COLUMN IF NOT EXISTS method_version        text,
    ADD COLUMN IF NOT EXISTS match_details         jsonb,
    ADD COLUMN IF NOT EXISTS created_by            text,
    ADD COLUMN IF NOT EXISTS classification_source text,
    ADD COLUMN IF NOT EXISTS classified_at         timestamptz;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'incident_events_association_basis_check') THEN
        ALTER TABLE public.incident_events ADD CONSTRAINT incident_events_association_basis_check
            CHECK (association_basis IS NULL OR association_basis IN
                   ('seed', 'same_correlation_key', 'flow_exact', 'community_id',
                    'dns_same_domain', 'host_time_window', 'analyst', 'unclassified'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'incident_events_link_class_check') THEN
        ALTER TABLE public.incident_events ADD CONSTRAINT incident_events_link_class_check
            CHECK (link_class IS NULL OR link_class IN
                   ('association', 'temporal_coincidence', 'technical_correlation'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'incident_events_evidence_role_check') THEN
        ALTER TABLE public.incident_events ADD CONSTRAINT incident_events_evidence_role_check
            CHECK (evidence_role IS NULL OR evidence_role IN ('base', 'support', 'context'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'incident_events_classification_source_check') THEN
        ALTER TABLE public.incident_events ADD CONSTRAINT incident_events_classification_source_check
            CHECK (classification_source IS NULL OR classification_source IN ('workflow', 'backfill', 'analyst'));
    END IF;
END $$;

COMMENT ON COLUMN public.incident_events.association_basis IS
    'Regla que produjo el vínculo: seed (abre episodio), same_correlation_key (amplía), flow_exact (mismo flujo, otra fuente, ±10 s), community_id, dns_same_domain (mismo host y dominio), host_time_window (mismo host/sitio y ventana), analyst.';
COMMENT ON COLUMN public.incident_events.link_class IS
    'association | temporal_coincidence | technical_correlation. La corroboración independiente NO es un tipo de vínculo: se calcula en la evaluación.';
COMMENT ON COLUMN public.incident_events.evidence_role IS
    'base (sustenta el episodio) | support (correlación técnica) | context (coincidencia).';

-- ---------------------------------------------------------------------
-- 2. Relaciones entre episodios: método y autoría
-- ---------------------------------------------------------------------
ALTER TABLE public.incident_relations
    ADD COLUMN IF NOT EXISTS method                text,
    ADD COLUMN IF NOT EXISTS method_version        text,
    ADD COLUMN IF NOT EXISTS created_by            text,
    ADD COLUMN IF NOT EXISTS match_details         jsonb,
    ADD COLUMN IF NOT EXISTS classification_source text;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'incident_relations_classification_source_check') THEN
        ALTER TABLE public.incident_relations ADD CONSTRAINT incident_relations_classification_source_check
            CHECK (classification_source IS NULL OR classification_source IN ('workflow', 'backfill', 'analyst', 'job'));
    END IF;
END $$;

COMMENT ON COLUMN public.incident_relations.relation_type IS
    'cross_family_temporal | continuation (episodio que sucede a otro cerrado por duración máxima, episode_policy v1).';

-- ---------------------------------------------------------------------
-- 3. Semántica temporal por fuente
-- ---------------------------------------------------------------------
ALTER TABLE public.source_product_catalog
    ADD COLUMN IF NOT EXISTS event_time_field     text,
    ADD COLUMN IF NOT EXISTS event_time_semantics text;

UPDATE public.source_product_catalog AS c
SET event_time_field = v.field, event_time_semantics = v.semantics
FROM (VALUES
    ('FortiGate',             'data.eventtime',     'device_log_time'),
    ('Suricata',              'data.timestamp',     'packet_time'),
    ('Zeek',                  'data.ts',            'zeek_record_ts'),
    ('Isolation Forest',      'data.window_start',  'window_start_5m'),
    ('Destination Discovery', 'archives.timestamp', 'wazuh_archive_timestamp')
) AS v(product, field, semantics)
WHERE c.source_product = v.product
  AND c.event_time_field IS NULL
  AND c.event_time_semantics IS NULL;

COMMENT ON COLUMN public.source_product_catalog.event_time_semantics IS
    'Significado de security_events.event_time para la fuente. device_log_time: hora del log del FortiGate (en logs de tráfico suele ser el cierre de sesión; pendiente de verificar). wazuh_archive_timestamp: hora del registro en archives.json.';

-- ---------------------------------------------------------------------
-- 4. Catálogo de sensores (reemplaza mapeos fijos en código)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.sensor_catalog (
    key_type        text NOT NULL CHECK (key_type IN ('device_serial', 'device_name', 'agent_name')),
    key_value       text NOT NULL,
    site            text NOT NULL,
    source_product  text REFERENCES public.source_product_catalog (source_product),
    description     text,
    PRIMARY KEY (key_type, key_value)
);

INSERT INTO public.sensor_catalog (key_type, key_value, site, source_product, description) VALUES
    ('device_serial', 'TU_SERIE_FORTIGATE', 'p5',  'FortiGate', 'FortiGate-40F; mapeo usado por Destination Discovery (Build Candidate Event)'),
    ('device_name',   'FortiGate-40F',    'p5',  'FortiGate', 'Mapeo de pegaso_normalizer.classify'),
    ('device_name',   'ROYAL_CENTER',     'p14', 'FortiGate', 'Mapeo de pegaso_normalizer.classify'),
    ('agent_name',    'sensor-p5',        'p5',  NULL,        'Agente Wazuh del sensor Zeek/Suricata (sensor)')
ON CONFLICT (key_type, key_value) DO NOTHING;

-- ---------------------------------------------------------------------
-- 5. Política de episodios (versionada; la adopta el workflow en un paso posterior)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.episode_policy (
    policy_version        text PRIMARY KEY,
    inactivity_minutes    integer NOT NULL CHECK (inactivity_minutes > 0),
    max_duration_minutes  integer CHECK (max_duration_minutes IS NULL OR max_duration_minutes > 0),
    status                text NOT NULL CHECK (status IN ('approved', 'active', 'retired')),
    rationale             text NOT NULL,
    approved_at           timestamptz,
    activated_at          timestamptz,
    created_at            timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.episode_policy (policy_version, inactivity_minutes, max_duration_minutes, status, rationale, approved_at) VALUES
    ('legacy-v0', 30, NULL, 'active',
     'Comportamiento observado de Create or Update Incident (2026-10-15): el evento amplía el episodio si cae a ±30 min de last_seen; sin duración máxima.',
     NULL),
    ('v1', 30, 1440, 'approved',
     'Aprobado 2026-10-15: cierre técnico por 30 min de inactividad o 24 h de duración; el evento siguiente abre un episodio nuevo con relación continuation hacia el anterior.',
     '2026-10-15T00:00:00Z')
ON CONFLICT (policy_version) DO NOTHING;

-- ---------------------------------------------------------------------
-- 6. Funciones comunes
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.pegaso_reject_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'La tabla % es append-only: no se permite %', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'insufficient_privilege';
END $$;

CREATE TABLE IF NOT EXISTS public.evidence_change_log (
    id                bigserial PRIMARY KEY,
    table_name        text NOT NULL,
    row_id            bigint NOT NULL,
    operation         text NOT NULL CHECK (operation IN ('UPDATE', 'DELETE')),
    old_row           jsonb NOT NULL,
    new_row           jsonb,
    changed_at        timestamptz NOT NULL DEFAULT now(),
    db_user           text NOT NULL DEFAULT session_user,
    application_name  text DEFAULT current_setting('application_name', true)
);
CREATE INDEX IF NOT EXISTS idx_evidence_change_log_row ON public.evidence_change_log (table_name, row_id);

-- SECURITY DEFINER: los workflows pueden conectarse con un rol sin permisos
-- sobre evidence_change_log (p. ej. pegaso_app). El registro se escribe con
-- los permisos del dueño de la función, de modo que un upsert de un workflow
-- nunca falla por el historial. db_user guarda session_user (rol real).
CREATE OR REPLACE FUNCTION public.pegaso_log_row_change() RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND to_jsonb(OLD) = to_jsonb(NEW) THEN
        RETURN NULL;   -- upsert sin cambios: no se registra
    END IF;
    INSERT INTO public.evidence_change_log (table_name, row_id, operation, old_row, new_row)
    VALUES (TG_TABLE_NAME, OLD.id, TG_OP, to_jsonb(OLD),
            CASE WHEN TG_OP = 'UPDATE' THEN to_jsonb(NEW) END);
    RETURN NULL;
END $$;

CREATE OR REPLACE TRIGGER trg_incident_events_change_log
    AFTER UPDATE OR DELETE ON public.incident_events
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_log_row_change();

CREATE OR REPLACE TRIGGER trg_incident_relations_change_log
    AFTER UPDATE OR DELETE ON public.incident_relations
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_log_row_change();

CREATE OR REPLACE TRIGGER trg_evidence_change_log_append_only
    BEFORE UPDATE OR DELETE ON public.evidence_change_log
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

-- ---------------------------------------------------------------------
-- 7. Registro original preservado (cadena de custodia)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.evidence_original (
    id                 bigserial PRIMARY KEY,
    security_event_id  bigint NOT NULL REFERENCES public.security_events (id) ON DELETE RESTRICT,
    origin_kind        text NOT NULL CHECK (origin_kind IN ('wazuh_alert', 'wazuh_archive', 'embedded')),
    origin_ref         text NOT NULL,
    source_location    text,
    document_text      text NOT NULL,
    document           jsonb NOT NULL,
    document_sha256    text NOT NULL CHECK (document_sha256 ~ '^[0-9a-f]{64}$'),
    retrieved_at       timestamptz NOT NULL DEFAULT now(),
    retrieved_by       text NOT NULL,
    retrieval_method   text NOT NULL,
    UNIQUE (security_event_id, document_sha256)
);
CREATE INDEX IF NOT EXISTS idx_evidence_original_event ON public.evidence_original (security_event_id);

COMMENT ON TABLE public.evidence_original IS
    'Copia del registro original (alerta de Wazuh Indexer, registro de archives.json o registro incrustado) tomada al vincular el evento o al abrirlo. document_sha256 = sha256 del texto exacto recuperado (document_text, UTF-8). Append-only.';

CREATE OR REPLACE FUNCTION public.pegaso_evidence_original_hash() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.document := NEW.document_text::jsonb;
    NEW.document_sha256 := encode(sha256(convert_to(NEW.document_text, 'UTF8')), 'hex');
    RETURN NEW;
END $$;

CREATE OR REPLACE TRIGGER trg_evidence_original_hash
    BEFORE INSERT ON public.evidence_original
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_evidence_original_hash();

CREATE OR REPLACE TRIGGER trg_evidence_original_append_only
    BEFORE UPDATE OR DELETE ON public.evidence_original
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

-- ---------------------------------------------------------------------
-- 8. Decisiones humanas, estado del caso y conclusiones (append-only)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.analyst_link_decisions (
    id                 bigserial PRIMARY KEY,
    incident_event_id  bigint NOT NULL REFERENCES public.incident_events (id) ON DELETE RESTRICT,
    decision           text NOT NULL CHECK (decision IN ('confirmed', 'rejected')),
    reason             text NOT NULL CHECK (length(btrim(reason)) > 0),
    analyst            text NOT NULL,
    decided_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_analyst_link_decisions_link ON public.analyst_link_decisions (incident_event_id);

CREATE TABLE IF NOT EXISTS public.analyst_relation_decisions (
    id                    bigserial PRIMARY KEY,
    incident_relation_id  bigint NOT NULL REFERENCES public.incident_relations (id) ON DELETE RESTRICT,
    decision              text NOT NULL CHECK (decision IN ('validated', 'rejected')),
    reason                text NOT NULL CHECK (length(btrim(reason)) > 0),
    analyst               text NOT NULL,
    decided_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_analyst_relation_decisions_rel ON public.analyst_relation_decisions (incident_relation_id);

CREATE TABLE IF NOT EXISTS public.case_status_history (
    id           bigserial PRIMARY KEY,
    incident_id  bigint NOT NULL REFERENCES public.incidents (id) ON DELETE RESTRICT,
    status       text NOT NULL CHECK (status IN ('open', 'in_progress', 'resolved', 'closed', 'reopened')),
    reason       text,
    actor        text NOT NULL,
    changed_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT case_status_history_reason_required
        CHECK (status NOT IN ('resolved', 'closed', 'reopened') OR length(btrim(coalesce(reason, ''))) > 0)
);
CREATE INDEX IF NOT EXISTS idx_case_status_history_incident ON public.case_status_history (incident_id, changed_at DESC);

CREATE TABLE IF NOT EXISTS public.analyst_conclusions (
    id                  bigserial PRIMARY KEY,
    incident_id         bigint NOT NULL REFERENCES public.incidents (id) ON DELETE RESTRICT,
    classification      text NOT NULL CHECK (classification IN
                            ('confirmed_malicious', 'authorized_activity', 'benign', 'false_positive', 'inconclusive')),
    conclusion          text NOT NULL CHECK (length(btrim(conclusion)) > 0),
    evidence_event_ids  bigint[] NOT NULL DEFAULT '{}',
    analyst             text NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_analyst_conclusions_incident ON public.analyst_conclusions (incident_id, created_at DESC);

CREATE OR REPLACE TRIGGER trg_analyst_link_decisions_append_only
    BEFORE UPDATE OR DELETE ON public.analyst_link_decisions
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();
CREATE OR REPLACE TRIGGER trg_analyst_relation_decisions_append_only
    BEFORE UPDATE OR DELETE ON public.analyst_relation_decisions
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();
CREATE OR REPLACE TRIGGER trg_case_status_history_append_only
    BEFORE UPDATE OR DELETE ON public.case_status_history
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();
CREATE OR REPLACE TRIGGER trg_analyst_conclusions_append_only
    BEFORE UPDATE OR DELETE ON public.analyst_conclusions
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

-- ---------------------------------------------------------------------
-- 9. Vistas v1 (nuevas; no reemplazan ninguna existente)
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW public.event_origin_v1 AS
SELECT
    se.id                     AS security_event_id,
    se.source_product,
    se.route,
    se.event_time,
    se.ingested_at,
    CASE
        WHEN se.wazuh_alert_id IS NOT NULL THEN 'wazuh_alert'
        WHEN se.raw_event #>> '{provenance,archive_id}' IS NOT NULL THEN 'wazuh_archive'
        WHEN se.raw_event #>> '{provenance,original_event_id}' IS NOT NULL THEN 'derived'
        ELSE 'unknown'
    END                       AS origin_kind,
    se.wazuh_alert_id,
    CASE WHEN se.wazuh_alert_id ~ '^[0-9]+(\.[0-9]+)?$'
         THEN to_timestamp(split_part(se.wazuh_alert_id, '.', 1)::double precision)
    END                       AS wazuh_alert_time,
    CASE WHEN se.wazuh_alert_id ~ '^[0-9]+(\.[0-9]+)?$'
         THEN 'wazuh-alerts-4.x-' || to_char(
                  to_timestamp(split_part(se.wazuh_alert_id, '.', 1)::double precision) AT TIME ZONE 'UTC',
                  'YYYY.MM.DD')
    END                       AS wazuh_index_hint,
    se.raw_event #>> '{wazuh,location}'                AS wazuh_location,
    se.raw_event #>> '{provenance,original_event_id}'  AS derived_from_ref,
    se.raw_event #>> '{provenance,archive_id}'         AS archive_id,
    se.raw_event #>> '{provenance,archive_timestamp}'  AS archive_timestamp,
    c.event_time_field,
    c.event_time_semantics,
    EXTRACT(EPOCH FROM (se.ingested_at - se.event_time))  AS ingest_delay_seconds,
    (SELECT count(*) FROM public.evidence_original eo WHERE eo.security_event_id = se.id) AS originals_preserved
FROM public.security_events se
LEFT JOIN public.source_product_catalog c ON c.source_product = se.source_product;

COMMENT ON VIEW public.event_origin_v1 IS
    'Procedencia de cada evento. wazuh_index_hint se deriva de la hora codificada en el ID de alerta (UTC) y es solo una pista: el recuperador busca en wazuh-alerts-* si no lo encuentra.';

CREATE OR REPLACE VIEW public.evidence_link_v1 AS
SELECT
    ie.id AS incident_event_id,
    ie.incident_id,
    ie.security_event_id,
    ie.relation_type,
    ie.relation_reason,
    ie.added_at,
    ie.association_basis,
    ie.link_class,
    ie.evidence_role,
    ie.method,
    ie.method_version,
    ie.match_details,
    ie.created_by,
    ie.classification_source,
    ie.classified_at,
    d.decision   AS analyst_decision,
    d.analyst    AS decided_by,
    d.decided_at,
    d.reason     AS decision_reason
FROM public.incident_events ie
LEFT JOIN LATERAL (
    SELECT x.decision, x.analyst, x.decided_at, x.reason
    FROM public.analyst_link_decisions x
    WHERE x.incident_event_id = ie.id
    ORDER BY x.decided_at DESC, x.id DESC
    LIMIT 1
) d ON true;

CREATE OR REPLACE VIEW public.incident_relation_current_v1 AS
SELECT
    r.id AS incident_relation_id,
    r.incident_id_a,
    r.incident_id_b,
    r.relation_type,
    r.relation_status AS system_status,
    COALESCE(d.decision, r.relation_status) AS effective_status,
    r.method,
    r.method_version,
    r.created_by,
    r.classification_source,
    d.analyst    AS decided_by,
    d.decided_at,
    d.reason     AS decision_reason
FROM public.incident_relations r
LEFT JOIN LATERAL (
    SELECT x.decision, x.analyst, x.decided_at, x.reason
    FROM public.analyst_relation_decisions x
    WHERE x.incident_relation_id = r.id
    ORDER BY x.decided_at DESC, x.id DESC
    LIMIT 1
) d ON true;

CREATE OR REPLACE VIEW public.case_current_status_v1 AS
SELECT
    i.id AS incident_id,
    COALESCE(h.status, 'open') AS case_status,
    CASE WHEN h.id IS NULL THEN 'default' ELSE 'case_status_history' END AS status_source,
    h.actor,
    h.reason,
    h.changed_at
FROM public.incidents i
LEFT JOIN LATERAL (
    SELECT x.id, x.status, x.actor, x.reason, x.changed_at
    FROM public.case_status_history x
    WHERE x.incident_id = i.id
    ORDER BY x.changed_at DESC, x.id DESC
    LIMIT 1
) h ON true;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('006', 'Trazabilidad y contratos v1: clasificación de vínculos, evidence_original, decisiones, estado del caso, episode_policy, sensor_catalog')
ON CONFLICT (version) DO NOTHING;

COMMIT;
