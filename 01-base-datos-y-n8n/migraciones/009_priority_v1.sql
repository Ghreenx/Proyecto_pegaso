-- =====================================================================
-- PEGASO 009 — Política de prioridad v1 (en paralelo; NO activa)
--
-- Requiere 006, 007 y 008. Aditiva: crea objetos nuevos y no modifica ni
-- reemplaza ninguna vista ni tabla del modelo v0.1.
-- Diseño aprobado por Leonardo el 2026-10-16:
--   docs/fase3/prioridad-diagnostico-y-diseno.md
--
--   * priority_policy_versions / priority_policy_rules: catálogo versionado
--     de reglas (sin pesos ni puntuaciones; cada regla tiene id y motivo).
--   * priority_ids_category_v1: clase de especificidad de cada categoría ET.
--   * priority_v1_evidence: evaluación de cada evidencia base (dim. 1 y 2).
--   * priority_v1_episode: nivel del episodio (máximo), corroboración (C1/C2),
--     impacto (A1), estado (completa/parcial/indeterminada), disposición
--     (contexto operativo) y razones.
--   * priority_assessment (append-only) + priority_current_v1: persistencia
--     versionada de los resultados (se rellena con un "snapshot" explícito).
--   * priority_v01_vs_v1: comparación con el modelo anterior.
--   * Rol de grupo pegaso_priority_writer (sin login): INSERT en
--     priority_assessment.
--
-- Idempotente. Reversión: 009_rollback.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '008') THEN
        RAISE EXCEPTION '009 requiere la migración 008';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_priority_writer') THEN
        CREATE ROLE pegaso_priority_writer NOLOGIN;
    END IF;
END $$;
COMMENT ON ROLE pegaso_priority_writer IS 'PEGASO: grupo sin login; lectura + INSERT en priority_assessment.';
GRANT pegaso_reader TO pegaso_priority_writer;

-- ---------------------------------------------------------------------
-- 1. Catálogo de la política
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.priority_policy_versions (
    policy_version  text PRIMARY KEY,
    status          text NOT NULL CHECK (status IN ('draft', 'parallel', 'active', 'retired')),
    description     text NOT NULL,
    approved_by     text,
    approved_at     timestamptz,
    design_ref      text
);

CREATE TABLE IF NOT EXISTS public.priority_policy_rules (
    policy_version  text NOT NULL REFERENCES public.priority_policy_versions (policy_version),
    rule_id         text NOT NULL,
    dimension       text NOT NULL,
    outcome_level   text,
    description     text NOT NULL,
    PRIMARY KEY (policy_version, rule_id)
);

CREATE TABLE IF NOT EXISTS public.priority_ids_category_v1 (
    et_category  text PRIMARY KEY,
    specificity  text NOT NULL CHECK (specificity IN ('especifica', 'heuristica', 'informativa')),
    rationale    text NOT NULL
);

INSERT INTO public.priority_policy_versions (policy_version, status, description, approved_by, approved_at, design_ref)
VALUES ('v1', 'parallel',
        'Política ordinal P0-P4 + INDETERMINADO, determinista y sin pesos: evaluación por evidencia, máximo por episodio, corroboración técnica o validada, impacto por inventario y contexto operativo sin borrar la prioridad técnica.',
        'Leonardo', '2026-10-16', 'docs/fase3/prioridad-diagnostico-y-diseno.md')
ON CONFLICT (policy_version) DO NOTHING;

INSERT INTO public.priority_policy_rules (policy_version, rule_id, dimension, outcome_level, description) VALUES
 ('v1', 'B1', 'naturaleza', 'P1', 'Anomalía Behavior (Isolation Forest): señal débil. La rareza y la cantidad de eventos no elevan el nivel; solo ordenan dentro de P1.'),
 ('v1', 'I1', 'naturaleza', 'P3', 'IDS de categoría específica de actividad maliciosa, severidad Major/Critical y confianza Medium/High.'),
 ('v1', 'I2', 'naturaleza', 'P3', 'IDS específico con severidad Critical y confianza High: P3 y detección crítica y específica (habilita A1).'),
 ('v1', 'I3', 'naturaleza', 'P2', 'IDS de categoría heurística o de política (DNS, DYN_DNS, HUNTING, POLICY, SCAN) con severidad Major/Critical.'),
 ('v1', 'I4', 'naturaleza', 'P0', 'IDS informativo: severidad Informational/Minor en categorías informativas o heurísticas.'),
 ('v1', 'I5', 'naturaleza', 'INDETERMINADO', 'IDS sin metadata suficiente (severidad, confianza o categoría desconocidas).'),
 ('v1', 'I9', 'naturaleza', 'INDETERMINADO', 'IDS con una combinación de categoría y severidad para la que v1 no tiene regla.'),
 ('v1', 'T1', 'resultado', 'P3', 'IOC listado y conexión permitida o sesión observada (accept, pass, close, client-rst, server-rst, ip-conn).'),
 ('v1', 'T2', 'resultado', 'P2', 'IOC listado y conexión rechazada (deny, blocked, drop): intento hacia infraestructura listada.'),
 ('v1', 'T3', 'resultado', 'P2', 'IOC listado con resultado desconocido (timeout o sin acción).'),
 ('v1', 'T4', 'naturaleza', 'P1', 'Solo señal de reputación (AbuseIPDB > 0). Una puntuación 0 no rebaja nada.'),
 ('v1', 'T5', 'naturaleza', 'INDETERMINADO', 'Datos TI no válidos o ausentes (p. ej. puerto que no coincide, sin registros de proveedor).'),
 ('v1', 'F9', 'naturaleza', 'INDETERMINADO', 'Evidencia base de una fuente sin reglas en v1 (p. ej. FortiGate firewall.traffic).'),
 ('v1', 'E0', 'agregacion', 'P0', 'Episodio sin evidencia base: la evaluación es posible y no hay nada accionable.'),
 ('v1', 'E1', 'agregacion', NULL, 'El episodio toma el máximo de sus evidencias evaluadas; sin suma ni compensación.'),
 ('v1', 'E2', 'agregacion', NULL, 'Hay evidencia indeterminada y el máximo determinado es menor que P3: estado parcial, se muestra el nivel mínimo seguro.'),
 ('v1', 'E3', 'agregacion', 'INDETERMINADO', 'Toda la evidencia base es indeterminada.'),
 ('v1', 'C1', 'corroboracion', NULL, 'Solo cuenta como corroboración la correlación técnica (flow_exact) o una relación validada por un analista. La coincidencia temporal y las continuaciones no cuentan.'),
 ('v1', 'C2', 'corroboracion', 'P2', 'Anomalía Behavior con corroboración técnica o validada de IDS/TI de nivel P2 o superior: deja de ser aislada.'),
 ('v1', 'A1', 'impacto', 'P4', 'Evidencia de nivel P3 y alto impacto: activo inventariado con criticidad high, o detección I2.'),
 ('v1', 'A0', 'impacto', NULL, 'Nivel P3 sin activo inventariado: impacto indeterminado (no se inventa criticidad).'),
 ('v1', 'X1', 'contexto', NULL, 'Episodio sintético o con conclusión authorized_activity: se conserva la prioridad técnica y la disposición pasa a actividad_autorizada.')
ON CONFLICT (policy_version, rule_id) DO NOTHING;

INSERT INTO public.priority_ids_category_v1 (et_category, specificity, rationale) VALUES
 ('MALWARE', 'especifica', 'Firma de familia o comportamiento de malware.'),
 ('MOBILE_MALWARE', 'especifica', 'Variante móvil de MALWARE.'),
 ('TROJAN', 'especifica', 'Firma de troyano (nombre histórico de ET).'),
 ('CNC', 'especifica', 'Comunicación de mando y control.'),
 ('EXPLOIT', 'especifica', 'Intento de explotación de una vulnerabilidad concreta.'),
 ('EXPLOIT_KIT', 'especifica', 'Kit de explotación.'),
 ('ATTACK_RESPONSE', 'especifica', 'Respuesta que indica un ataque con éxito.'),
 ('PHISHING', 'especifica', 'Página o flujo de phishing.'),
 ('WEB_SPECIFIC_APPS', 'especifica', 'Ataque a una aplicación web concreta.'),
 ('WEB_SERVER', 'especifica', 'Ataque web contra un servidor.'),
 ('WEB_CLIENT', 'especifica', 'Ataque web contra un cliente.'),
 ('DNS', 'heuristica', 'Heurística de DNS (TLD, patrones de dominio).'),
 ('DYN_DNS', 'heuristica', 'Uso de DNS dinámico.'),
 ('HUNTING', 'heuristica', 'Firma de caza: baja especificidad por diseño.'),
 ('POLICY', 'heuristica', 'Violación de política, no actividad maliciosa por sí misma.'),
 ('SCAN', 'heuristica', 'Escaneo o tráfico de reconocimiento.'),
 ('INFO', 'informativa', 'Información de contexto.'),
 ('FILE_SHARING', 'informativa', 'Uso de servicios de compartición de archivos.'),
 ('REMOTE_ACCESS', 'informativa', 'Uso de herramientas de acceso remoto.')
ON CONFLICT (et_category) DO NOTHING;

-- ---------------------------------------------------------------------
-- 2. Evaluación de cada evidencia base (dimensiones 1 y 2)
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW public.priority_v1_evidence AS
WITH base AS (
    SELECT ie.incident_id, se.id AS security_event_id, se.source_product, se.event_class, se.event_time,
           se.detection_signature, se.extensions, se.raw_event
    FROM public.incident_events ie
    JOIN public.security_events se ON se.id = ie.security_event_id
    WHERE se.route = 'candidate'
      AND coalesce(ie.evidence_role, CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) = 'base'
), ids AS (
    SELECT b.*,
           b.extensions #>> '{suricata,metadata,signature_severity,0}' AS severity,
           b.extensions #>> '{suricata,metadata,confidence,0}'         AS confidence,
           substring(b.detection_signature FROM '^ET ([A-Z_0-9]+) ')   AS et_category
    FROM base b WHERE b.source_product = 'Suricata'
), ids_eval AS (
    SELECT i.incident_id, i.security_event_id, i.event_time, 'ids'::text AS family,
           CASE
               WHEN i.severity IS NULL OR c.specificity IS NULL
                    OR (c.specificity = 'especifica' AND i.confidence IS NULL)                         THEN 'I5'
               WHEN c.specificity = 'especifica' AND i.severity = 'Critical' AND i.confidence = 'High'   THEN 'I2'
               WHEN c.specificity = 'especifica' AND i.severity IN ('Major', 'Critical')
                    AND i.confidence IN ('Medium', 'High')                                              THEN 'I1'
               WHEN c.specificity = 'heuristica' AND i.severity IN ('Major', 'Critical')                THEN 'I3'
               WHEN c.specificity IN ('heuristica', 'informativa') AND i.severity IN ('Informational', 'Minor') THEN 'I4'
               ELSE 'I9'
           END AS rule_id,
           NULL::text AS outcome,
           jsonb_build_object('signature', i.detection_signature, 'et_category', i.et_category,
                              'specificity', c.specificity, 'severity', i.severity, 'confidence', i.confidence) AS detail
    FROM ids i LEFT JOIN public.priority_ids_category_v1 c ON c.et_category = i.et_category
), ti AS (
    SELECT b.*, coalesce(b.raw_event #>> '{event,action}', b.extensions #>> '{firewall,action}') AS action,
           q.listed_provider_count, q.listed_providers, q.reputation_provider_count, q.invalid_port_provider_count
    FROM base b LEFT JOIN public.ti_event_evidence_quality q ON q.event_id = b.security_event_id
    WHERE b.source_product = 'Destination Discovery'
), ti_eval AS (
    SELECT t.incident_id, t.security_event_id, t.event_time, 'ti'::text AS family,
           CASE
               WHEN coalesce(t.listed_provider_count, 0) > 0 AND lower(t.action) IN ('accept', 'pass', 'close', 'client-rst', 'server-rst', 'ip-conn') THEN 'T1'
               WHEN coalesce(t.listed_provider_count, 0) > 0 AND lower(t.action) IN ('deny', 'blocked', 'drop') THEN 'T2'
               WHEN coalesce(t.listed_provider_count, 0) > 0 THEN 'T3'
               WHEN coalesce(t.reputation_provider_count, 0) > 0 THEN 'T4'
               ELSE 'T5'
           END AS rule_id,
           CASE
               WHEN lower(t.action) IN ('accept', 'pass', 'close', 'client-rst', 'server-rst', 'ip-conn') THEN 'permitida'
               WHEN lower(t.action) IN ('deny', 'blocked', 'drop') THEN 'rechazada'
               ELSE 'desconocida'
           END AS outcome,
           jsonb_build_object('action', t.action, 'listed_providers', t.listed_providers,
                              'listed_provider_count', t.listed_provider_count, 'reputation_provider_count', t.reputation_provider_count,
                              'invalid_port_provider_count', t.invalid_port_provider_count) AS detail
    FROM ti t
), beh_eval AS (
    SELECT b.incident_id, b.security_event_id, b.event_time, 'behavior'::text AS family, 'B1'::text AS rule_id,
           NULL::text AS outcome, jsonb_build_object('model', b.extensions #>> '{behavioral,model}') AS detail
    FROM base b WHERE b.event_class = 'behavioral_anomaly'
), other_eval AS (
    SELECT b.incident_id, b.security_event_id, b.event_time, 'otra'::text AS family, 'F9'::text AS rule_id,
           NULL::text AS outcome, jsonb_build_object('source_product', b.source_product, 'event_class', b.event_class) AS detail
    FROM base b
    WHERE b.source_product NOT IN ('Suricata', 'Destination Discovery') AND b.event_class IS DISTINCT FROM 'behavioral_anomaly'
), allev AS (
    SELECT * FROM ids_eval UNION ALL SELECT * FROM ti_eval UNION ALL SELECT * FROM beh_eval UNION ALL SELECT * FROM other_eval
)
SELECT a.incident_id, a.security_event_id, a.event_time, a.family, a.rule_id,
       CASE r.outcome_level WHEN 'P0' THEN 0 WHEN 'P1' THEN 1 WHEN 'P2' THEN 2 WHEN 'P3' THEN 3 WHEN 'P4' THEN 4 END AS level_num,
       r.outcome_level AS level,
       (a.rule_id = 'I2') AS critical_specific,
       a.outcome, a.detail
FROM allev a
JOIN public.priority_policy_rules r ON r.policy_version = 'v1' AND r.rule_id = a.rule_id;

COMMENT ON VIEW public.priority_v1_evidence IS
    'Política v1: evaluación de cada evidencia base de cada episodio (regla, nivel, resultado observado y detalle). level_num NULL = INDETERMINADO.';

-- ---------------------------------------------------------------------
-- 3. Nivel del episodio
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW public.priority_v1_episode AS
WITH pe AS MATERIALIZED (
    SELECT * FROM public.priority_v1_evidence
), ev AS (
    SELECT incident_id,
           count(*)                                                  AS evidence_count,
           count(*) FILTER (WHERE level_num IS NULL)                 AS indeterminate_count,
           max(level_num)                                            AS max_level,
           bool_or(critical_specific AND level_num IS NOT NULL)      AS has_critical_specific,
           array_agg(DISTINCT family ORDER BY family)                AS families,
           count(DISTINCT event_time) FILTER (WHERE family = 'behavior') AS behavior_windows,
           max(level_num) FILTER (WHERE family IN ('ids', 'ti'))     AS ids_ti_level,
           string_agg(security_event_id || ':' || rule_id, ',' ORDER BY security_event_id, rule_id) AS evidence_list
    FROM pe GROUP BY incident_id
), rules AS (
    SELECT incident_id, jsonb_agg(jsonb_build_object('rule', rule_id, 'level', level, 'family', family, 'count', n,
                                                     'events', ids, 'example', example) ORDER BY coalesce(lvl, -1) DESC, rule_id) AS evidence_rules
    FROM (SELECT incident_id, rule_id, level, family, max(level_num) AS lvl, count(*) AS n,
                 (array_agg(security_event_id ORDER BY security_event_id))[1:5] AS ids,
                 (array_agg(detail ORDER BY security_event_id))[1] AS example
          FROM pe GROUP BY incident_id, rule_id, level, family) x
    GROUP BY incident_id
), validated_rel AS (
    -- Relaciones validadas por un analista (última decisión = validated), en ambos sentidos
    SELECT r.incident_id_a AS incident_id, r.incident_id_b AS other_id FROM public.incident_relations r
    WHERE (SELECT d.decision FROM public.analyst_relation_decisions d WHERE d.incident_relation_id = r.id ORDER BY d.decided_at DESC, d.id DESC LIMIT 1) = 'validated'
    UNION
    SELECT r.incident_id_b, r.incident_id_a FROM public.incident_relations r
    WHERE (SELECT d.decision FROM public.analyst_relation_decisions d WHERE d.incident_relation_id = r.id ORDER BY d.decided_at DESC, d.id DESC LIMIT 1) = 'validated'
), corro AS (
    SELECT i.id AS incident_id,
           EXISTS (SELECT 1 FROM public.incident_events x WHERE x.incident_id = i.id AND x.association_basis = 'flow_exact') AS technical_corroboration,
           EXISTS (SELECT 1 FROM validated_rel v WHERE v.incident_id = i.id) AS validated_relation,
           -- C2: relación validada por un analista con un episodio cuya evidencia IDS/TI es >= P2.
           -- (Una anomalía Behavior es un agregado por host y ventana: no hay flujo con el que hacer
           --  correlación técnica flow_exact, así que en la práctica C2 requiere validación humana.)
           EXISTS (SELECT 1 FROM validated_rel v JOIN ev o ON o.incident_id = v.other_id WHERE v.incident_id = i.id AND o.ids_ti_level >= 2) AS c2_support
    FROM public.incidents i
), ctx AS (
    SELECT i.id AS incident_id,
           (SELECT l.dataset_label FROM public.incident_dataset_labels l WHERE l.incident_id = i.id) AS dataset_label,
           (SELECT c.classification FROM public.analyst_conclusions c WHERE c.incident_id = i.id ORDER BY c.created_at DESC, c.id DESC LIMIT 1) AS last_conclusion,
           (SELECT a.criticality FROM public.asset_inventory a WHERE a.ip_address = i.primary_src_ip AND a.active LIMIT 1) AS asset_criticality
    FROM public.incidents i
), lvl AS (
    SELECT i.id AS incident_id, i.primary_src_ip, i.first_seen, i.last_seen,
           coalesce(e.evidence_count, 0) AS evidence_count, coalesce(e.indeterminate_count, 0) AS indeterminate_count,
           e.max_level, coalesce(e.has_critical_specific, false) AS has_critical_specific, e.families,
           coalesce(e.behavior_windows, 0) AS behavior_windows, e.evidence_list,
           c.technical_corroboration, c.validated_relation, c.c2_support,
           x.dataset_label, x.last_conclusion, x.asset_criticality,
           -- E1 (máximo) + C2 (anomalía corroborada) + A1 (impacto)
           CASE
               WHEN e.max_level IS NULL THEN NULL
               WHEN e.max_level = 3 AND (lower(x.asset_criticality) = 'high' OR coalesce(e.has_critical_specific, false)) THEN 4
               WHEN e.max_level = 1 AND c.c2_support AND 'behavior' = ANY (e.families) THEN 2
               ELSE e.max_level
           END AS final_level
    FROM public.incidents i
    LEFT JOIN ev e ON e.incident_id = i.id
    LEFT JOIN corro c ON c.incident_id = i.id
    LEFT JOIN ctx x ON x.incident_id = i.id
)
SELECT l.incident_id, l.primary_src_ip, l.first_seen, l.last_seen,
       'v1'::text AS policy_version,
       CASE
           WHEN l.evidence_count = 0 THEN 'P0'
           WHEN l.final_level IS NULL THEN 'INDETERMINADO'
           ELSE 'P' || l.final_level
       END AS priority,
       CASE WHEN l.evidence_count = 0 THEN 0 ELSE l.final_level END AS level_num,
       CASE
           WHEN l.evidence_count = 0 THEN 'completa'
           WHEN l.final_level IS NULL THEN 'indeterminada'
           WHEN l.indeterminate_count > 0 AND l.max_level < 3 THEN 'parcial'
           ELSE 'completa'
       END AS evaluation_status,
       CASE WHEN l.dataset_label = 'synthetic' OR l.last_conclusion = 'authorized_activity' THEN 'actividad_autorizada' ELSE 'ninguna' END AS disposition,
       l.evidence_count, l.indeterminate_count, l.families,
       (l.technical_corroboration OR l.validated_relation) AS corroborated,
       l.behavior_windows,
       CASE WHEN l.asset_criticality IS NULL THEN 'desconocida' ELSE lower(l.asset_criticality) END AS asset_criticality,
       -- Razones: reglas de evidencia + reglas de episodio aplicadas
       coalesce(r.evidence_rules, '[]'::jsonb)
       || CASE WHEN l.evidence_count = 0 THEN jsonb_build_array(jsonb_build_object('rule', 'E0', 'level', 'P0')) ELSE '[]'::jsonb END
       || CASE WHEN l.evidence_count > 0 AND l.final_level IS NULL THEN jsonb_build_array(jsonb_build_object('rule', 'E3', 'level', 'INDETERMINADO')) ELSE '[]'::jsonb END
       || CASE WHEN l.indeterminate_count > 0 AND l.max_level < 3 THEN jsonb_build_array(jsonb_build_object('rule', 'E2', 'status', 'parcial')) ELSE '[]'::jsonb END
       || CASE WHEN l.max_level = 1 AND l.c2_support AND 'behavior' = ANY (l.families) THEN jsonb_build_array(jsonb_build_object('rule', 'C2', 'level', 'P2')) ELSE '[]'::jsonb END
       || CASE WHEN l.max_level = 3 AND l.final_level = 4 THEN jsonb_build_array(jsonb_build_object('rule', 'A1', 'level', 'P4',
                    'por', CASE WHEN lower(l.asset_criticality) = 'high' THEN 'activo_high' ELSE 'deteccion_I2' END)) ELSE '[]'::jsonb END
       || CASE WHEN l.max_level = 3 AND l.final_level = 3 AND l.asset_criticality IS NULL THEN jsonb_build_array(jsonb_build_object('rule', 'A0', 'impacto', 'indeterminado')) ELSE '[]'::jsonb END
       || CASE WHEN l.dataset_label = 'synthetic' OR l.last_conclusion = 'authorized_activity' THEN jsonb_build_array(jsonb_build_object('rule', 'X1', 'disposition', 'actividad_autorizada')) ELSE '[]'::jsonb END
       AS reasons,
       md5(coalesce(l.evidence_list, '')
           || '|' || coalesce(l.dataset_label, '') || '|' || coalesce(l.last_conclusion, '') || '|' || coalesce(l.asset_criticality, '')
           || '|' || (l.technical_corroboration OR l.validated_relation)::text || '|' || coalesce(l.c2_support, false)::text) AS evidence_fingerprint
FROM lvl l
LEFT JOIN rules r ON r.incident_id = l.incident_id;

COMMENT ON VIEW public.priority_v1_episode IS
    'Política v1 calculada en vivo por episodio: prioridad (P0-P4 o INDETERMINADO), estado de evaluación, disposición operativa, razones (reglas aplicadas) y huella de la evidencia. No está activa: se usa en paralelo a v0.1.';

-- ---------------------------------------------------------------------
-- 4. Persistencia versionada (append-only)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.priority_assessment (
    id                    bigserial PRIMARY KEY,
    incident_id           bigint NOT NULL REFERENCES public.incidents (id) ON DELETE RESTRICT,
    policy_version        text NOT NULL REFERENCES public.priority_policy_versions (policy_version),
    assessed_at           timestamptz NOT NULL DEFAULT now(),
    priority              text NOT NULL CHECK (priority IN ('P0', 'P1', 'P2', 'P3', 'P4', 'INDETERMINADO')),
    evaluation_status     text NOT NULL CHECK (evaluation_status IN ('completa', 'parcial', 'indeterminada')),
    disposition           text NOT NULL CHECK (disposition IN ('ninguna', 'actividad_autorizada')),
    reasons               jsonb NOT NULL,
    evidence_fingerprint  text NOT NULL,
    assessed_by           text NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_priority_assessment_incident ON public.priority_assessment (incident_id, policy_version, assessed_at DESC, id DESC);

COMMENT ON TABLE public.priority_assessment IS
    'Historial append-only de evaluaciones de prioridad por política. Se añade una fila solo cuando cambia el resultado o la evidencia usada (huella).';

CREATE OR REPLACE TRIGGER trg_priority_assessment_append_only
    BEFORE UPDATE OR DELETE ON public.priority_assessment
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

CREATE OR REPLACE VIEW public.priority_current_v1 AS
SELECT DISTINCT ON (a.incident_id) a.*
FROM public.priority_assessment a
WHERE a.policy_version = 'v1'
ORDER BY a.incident_id, a.assessed_at DESC, a.id DESC;

COMMENT ON VIEW public.priority_current_v1 IS 'Última evaluación v1 guardada de cada episodio.';

-- ---------------------------------------------------------------------
-- 5. Comparación con v0.1
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW public.priority_v01_vs_v1 AS
SELECT e.incident_id,
       o.technical_priority_class AS v01_class,
       o.priority_tier            AS v01_tier,
       e.priority                 AS v1_priority,
       e.evaluation_status        AS v1_status,
       e.disposition              AS v1_disposition,
       CASE
           WHEN e.level_num IS NULL THEN 'a_indeterminado'
           WHEN o.priority_tier IS NULL THEN 'sin_v01'
           WHEN e.level_num > o.priority_tier THEN 'sube'
           WHEN e.level_num < o.priority_tier THEN 'baja'
           ELSE 'igual'
       END AS cambio,
       e.families, e.reasons
FROM public.priority_v1_episode e
LEFT JOIN public.incident_priority_ordinal_v01 o ON o.incident_id = e.incident_id;

COMMENT ON VIEW public.priority_v01_vs_v1 IS 'Comparación episodio a episodio entre v0.1 (vistas) y v1 (en vivo).';

-- ---------------------------------------------------------------------
-- 6. Permisos (lectura; INSERT solo en priority_assessment)
-- ---------------------------------------------------------------------
GRANT SELECT ON public.priority_policy_versions, public.priority_policy_rules, public.priority_ids_category_v1,
                public.priority_v1_evidence, public.priority_v1_episode, public.priority_assessment,
                public.priority_current_v1, public.priority_v01_vs_v1
      TO pegaso_reader, pegaso_app;
GRANT INSERT ON public.priority_assessment TO pegaso_priority_writer;
GRANT USAGE ON SEQUENCE public.priority_assessment_id_seq TO pegaso_priority_writer;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('009', 'Política de prioridad v1 en paralelo: catálogo de reglas, evaluación por evidencia y episodio, priority_assessment append-only y comparación con v0.1')
ON CONFLICT (version) DO NOTHING;

COMMIT;
