-- =====================================================================
-- PEGASO 024 — Razonamiento basado en casos (CBR), núcleo en la base
-- Aprobado por Leonardo el 2026-11-01 (docs/fase5/razonamiento-casos-diseno.md).
--
-- Requiere 023. Aditiva: no cambia ninguna tabla, vista ni workflow existente.
-- Da a la IA la posibilidad de reutilizar episodios pasados que el analista ya
-- decidió (razonamiento basado en casos), de forma determinista y explicable:
--   * analyst_response_actions (append-only): la ACCIÓN que tomó el analista
--     (aislar, preservar evidencia, bloquear, monitorizar...). Hoy no había
--     dónde registrarla (las cinco tablas de decisión son conclusión, estado,
--     vínculo, relación y revisión de IA).
--   * ai_case_retrievals (append-only): qué casos se recuperaron para cada
--     análisis y con qué puntaje. La escribe el encolado (cuenta pegaso_app).
--   * case_profile_v1: representación del caso (reglas, firmas/categorías,
--     puertos/protocolos, rasgos de anomalía, prioridad, tipo de activo).
--   * case_bank_v1: episodios CON una decisión del analista (el banco de casos).
--   * pegaso_case_similarity_v1(id, k, umbral): hasta k casos parecidos con su
--     puntaje y los atributos que coinciden (explicable). Pesos y umbral son
--     constantes nombradas, fáciles de ajustar.
-- La IA sigue EXPLICANDO, no decide; toda evaluación requiere revisión humana.
-- Idempotente. Reversión: 024_rollback.sql (se niega si ya hay acciones,
-- recuperaciones o feedback de casos).
-- =====================================================================

BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '023') THEN
        RAISE EXCEPTION '024 requiere la migración 023';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- 1. Acción tomada por el analista (append-only)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.analyst_response_actions (
    id           bigserial PRIMARY KEY,
    incident_id  bigint NOT NULL REFERENCES public.incidents (id) ON DELETE RESTRICT,
    action_type  text NOT NULL CHECK (action_type IN
                     ('contener_aislar', 'preservar_evidencia', 'bloquear', 'monitorizar', 'ninguna', 'otra')),
    detalle      text NOT NULL CHECK (length(btrim(detalle)) > 0),
    analyst      text NOT NULL CHECK (length(btrim(analyst)) > 0),
    decided_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_analyst_response_actions_incident
    ON public.analyst_response_actions (incident_id, decided_at DESC);
COMMENT ON TABLE public.analyst_response_actions IS
    'Acción tomada por el analista en un episodio (contención, preservación de evidencia, bloqueo, monitorización). Append-only; parte del banco de casos del CBR.';
CREATE OR REPLACE TRIGGER trg_analyst_response_actions_append_only
    BEFORE UPDATE OR DELETE ON public.analyst_response_actions
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

-- ---------------------------------------------------------------------
-- 2. Casos recuperados por análisis (append-only); la escribe el encolado
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.ai_case_retrievals (
    id                 bigserial PRIMARY KEY,
    job_id             bigint NOT NULL REFERENCES public.pegaso_ai_jobs (id) ON DELETE RESTRICT,
    case_incident_id   bigint NOT NULL REFERENCES public.incidents (id) ON DELETE RESTRICT,
    score              numeric NOT NULL,
    matched_attributes jsonb NOT NULL DEFAULT '{}'::jsonb,
    retrieved_at       timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_case_retrievals_job ON public.ai_case_retrievals (job_id);
COMMENT ON TABLE public.ai_case_retrievals IS
    'Casos parecidos recuperados para cada análisis de IA, con su puntaje y los atributos que coinciden. Si ningún caso supera el umbral, no hay filas (el flujo sigue igual). Append-only.';
CREATE OR REPLACE TRIGGER trg_ai_case_retrievals_append_only
    BEFORE UPDATE OR DELETE ON public.ai_case_retrievals
    FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

-- ---------------------------------------------------------------------
-- 3. Similitud de Jaccard entre dos conjuntos de texto (determinista)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.pegaso_jaccard(a text[], b text[]) RETURNS numeric
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE
        WHEN coalesce(cardinality(a), 0) = 0 OR coalesce(cardinality(b), 0) = 0 THEN 0::numeric
        ELSE (SELECT count(*)::numeric FROM (SELECT unnest(a) INTERSECT SELECT unnest(b)) i)
             / NULLIF((SELECT count(*)::numeric FROM (SELECT unnest(a) UNION SELECT unnest(b)) u), 0)
    END
$$;
COMMENT ON FUNCTION public.pegaso_jaccard(text[], text[]) IS
    'Índice de Jaccard |A∩B|/|A∪B| entre dos conjuntos de texto. 0 si alguno está vacío. Se usa en la similitud de casos (CBR).';

-- ---------------------------------------------------------------------
-- 4. Representación del caso (todos los episodios)
-- ---------------------------------------------------------------------
-- Rasgos de anomalía: buckets booleanos con umbrales fijos y documentados sobre
-- las 16 características del Isolation Forest (extensions.behavioral.features),
-- agregando el máximo por característica entre las ventanas del episodio.
CREATE OR REPLACE VIEW public.case_profile_v1 AS
SELECT
    i.id                                                      AS incident_id,
    i.summary,
    i.primary_src_ip,
    coalesce(c.priority, 'INDETERMINADO')                     AS priority,
    CASE coalesce(c.priority, 'INDETERMINADO')
         WHEN 'P4' THEN 4 WHEN 'P3' THEN 3 WHEN 'P2' THEN 2
         WHEN 'P1' THEN 1 WHEN 'P0' THEN 0 ELSE -1 END        AS priority_level,
    c.disposition,
    coalesce(rl.rules, '{}')                                  AS rules,
    coalesce(ev.categories, '{}')                             AS categories,
    coalesce(ev.ports, '{}')                                  AS ports,
    coalesce(an.buckets, '{}')                                AS anomaly_buckets,
    a.asset_type,
    a.criticality
FROM public.incidents i
LEFT JOIN public.priority_current_v1 c ON c.incident_id = i.id
LEFT JOIN LATERAL (
    SELECT array_agg(DISTINCT r ->> 'rule') AS rules
    FROM jsonb_array_elements(coalesce(c.reasons, '[]'::jsonb)) r
    WHERE r ->> 'rule' IS NOT NULL
) rl ON true
LEFT JOIN LATERAL (
    SELECT
        array_agg(DISTINCT se.detection_category) FILTER (WHERE se.detection_category IS NOT NULL) AS categories,
        array_agg(DISTINCT se.dst_port::text || '/' || coalesce(se.transport, '?'))
            FILTER (WHERE se.dst_port IS NOT NULL) AS ports
    FROM public.incident_events ie
    JOIN public.security_events se ON se.id = ie.security_event_id
    WHERE ie.incident_id = i.id
      AND coalesce(ie.evidence_role, CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) = 'base'
) ev ON true
LEFT JOIN LATERAL (
    SELECT array_remove(ARRAY[
        CASE WHEN max(coalesce((se.extensions #>> '{behavioral,features,unique_p5_s0_dst_ips}')::numeric, 0)) >= 5 THEN 'escaneo_horizontal' END,
        CASE WHEN max(coalesce((se.extensions #>> '{behavioral,features,unique_p5_s0_dst_ports}')::numeric, 0)) >= 5 THEN 'escaneo_vertical' END,
        CASE WHEN max(coalesce((se.extensions #>> '{behavioral,features,p5_tcp_s0_count}')::numeric, 0)) >= 3 THEN 's0_interno' END,
        CASE WHEN max(coalesce((se.extensions #>> '{behavioral,features,external_connections}')::numeric, 0)) >= 1 THEN 'salida_externa' END,
        CASE WHEN max(coalesce((se.extensions #>> '{behavioral,features,unique_dst_ips}')::numeric, 0)) >= 10 THEN 'abanico_destinos' END,
        CASE WHEN max(coalesce((se.extensions #>> '{behavioral,features,bytes_out}')::numeric, 0)
                    + coalesce((se.extensions #>> '{behavioral,features,bytes_in}')::numeric, 0)) >= 10000000 THEN 'volumen_alto' END
    ], NULL) AS buckets
    FROM public.incident_events ie
    JOIN public.security_events se ON se.id = ie.security_event_id
    WHERE ie.incident_id = i.id
      AND se.extensions #> '{behavioral,features}' IS NOT NULL
) an ON true
LEFT JOIN LATERAL (
    SELECT x.asset_type, x.criticality
    FROM public.asset_inventory x
    WHERE x.ip_address = i.primary_src_ip AND x.active
    ORDER BY x.updated_at DESC, x.id DESC LIMIT 1
) a ON true;
COMMENT ON VIEW public.case_profile_v1 IS
    'Representación del caso para el CBR: reglas aplicadas, categorías IDS, puertos/protocolos, rasgos de anomalía (buckets con umbrales fijos), prioridad y tipo de activo. Para todos los episodios.';

-- ---------------------------------------------------------------------
-- 5. Banco de casos: episodios con al menos una decisión del analista
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW public.case_bank_v1 AS
SELECT
    p.incident_id, p.summary, p.priority, p.priority_level, p.disposition,
    p.rules, p.categories, p.ports, p.anomaly_buckets, p.asset_type, p.criticality,
    concl.classification        AS conclusion,
    concl.conclusion            AS conclusion_text,
    rev.correction              AS ai_correction,
    act.action_type             AS action_taken,
    act.detalle                 AS action_detail,
    GREATEST(coalesce(concl.created_at, '-infinity'::timestamptz),
             coalesce(rev.decided_at, '-infinity'::timestamptz),
             coalesce(act.decided_at, '-infinity'::timestamptz)) AS decided_at
FROM public.case_profile_v1 p
LEFT JOIN LATERAL (
    SELECT x.classification, x.conclusion, x.created_at
    FROM public.analyst_conclusions x WHERE x.incident_id = p.incident_id
    ORDER BY x.created_at DESC, x.id DESC LIMIT 1
) concl ON true
LEFT JOIN LATERAL (
    SELECT d.decision, d.correction, d.decided_at
    FROM public.ai_review_decisions d JOIN public.pegaso_ai_jobs j ON j.id = d.job_id
    WHERE j.incident_id = p.incident_id
    ORDER BY d.decided_at DESC, d.id DESC LIMIT 1
) rev ON true
LEFT JOIN LATERAL (
    SELECT x.action_type, x.detalle, x.decided_at
    FROM public.analyst_response_actions x WHERE x.incident_id = p.incident_id
    ORDER BY x.decided_at DESC, x.id DESC LIMIT 1
) act ON true
WHERE concl.classification IS NOT NULL OR rev.decision IS NOT NULL OR act.action_type IS NOT NULL;
COMMENT ON VIEW public.case_bank_v1 IS
    'Banco de casos del CBR: episodios con una decisión del analista (conclusión, revisión de IA o acción tomada), con su conclusión, la corrección de la IA y la acción. La decisión vigente es la última de cada tipo.';

-- ---------------------------------------------------------------------
-- 6. Recuperación de casos parecidos (explicable, con umbral)
-- ---------------------------------------------------------------------
-- Pesos por atributo (suman 1,0) y umbral por defecto. Ajustables aquí.
CREATE OR REPLACE FUNCTION public.pegaso_case_similarity_v1(
    target_incident_id bigint,
    k integer DEFAULT 3,
    threshold numeric DEFAULT 0.35
) RETURNS TABLE (
    case_incident_id  bigint,
    score             numeric,
    matched_attributes jsonb,
    priority          text,
    conclusion        text,
    conclusion_text   text,
    ai_correction     text,
    action_taken      text,
    action_detail     text,
    summary           text
)
LANGUAGE sql STABLE AS $$
    WITH t AS (SELECT * FROM public.case_profile_v1 WHERE incident_id = target_incident_id)
    SELECT
        b.incident_id AS case_incident_id,
        round(p.w_rules + p.w_cat + p.w_ports + p.w_anom + p.w_prio + p.w_asset, 4) AS score,
        jsonb_build_object(
            'reglas',            round(p.w_rules, 4),
            'firmas_categorias', round(p.w_cat, 4),
            'puertos_protocolos',round(p.w_ports, 4),
            'rasgos_anomalia',   round(p.w_anom, 4),
            'prioridad',         round(p.w_prio, 4),
            'tipo_activo',       round(p.w_asset, 4)
        ) AS matched_attributes,
        b.priority, b.conclusion, b.conclusion_text, b.ai_correction,
        b.action_taken, b.action_detail, b.summary
    FROM public.case_bank_v1 b
    CROSS JOIN t
    CROSS JOIN LATERAL (
        SELECT
            0.30 * public.pegaso_jaccard(t.rules, b.rules)             AS w_rules,
            0.20 * public.pegaso_jaccard(t.categories, b.categories)   AS w_cat,
            0.15 * public.pegaso_jaccard(t.ports, b.ports)             AS w_ports,
            0.15 * public.pegaso_jaccard(t.anomaly_buckets, b.anomaly_buckets) AS w_anom,
            0.10 * CASE WHEN t.priority_level = b.priority_level THEN 1
                        WHEN abs(t.priority_level - b.priority_level) = 1 THEN 0.5 ELSE 0 END AS w_prio,
            0.10 * CASE WHEN t.asset_type IS NOT NULL AND t.asset_type = b.asset_type THEN 1 ELSE 0 END AS w_asset
    ) p
    WHERE b.incident_id <> target_incident_id
      AND (p.w_rules + p.w_cat + p.w_ports + p.w_anom + p.w_prio + p.w_asset) >= threshold
    ORDER BY score DESC, b.incident_id
    LIMIT greatest(k, 0);
$$;
COMMENT ON FUNCTION public.pegaso_case_similarity_v1(bigint, integer, numeric) IS
    'Hasta k casos del banco parecidos al episodio dado, con puntaje (solape ponderado: reglas 0,30; categorías 0,20; puertos/protocolos 0,15; anomalía 0,15; prioridad 0,10; tipo de activo 0,10) y los atributos que coinciden. Umbral por defecto 0,35.';

-- ---------------------------------------------------------------------
-- 7. Permisos (mínimo privilegio)
-- ---------------------------------------------------------------------
-- El encolado (pegaso_app) lee las vistas/función y registra las recuperaciones.
GRANT SELECT ON public.case_profile_v1, public.case_bank_v1 TO pegaso_app, pegaso_reader;
GRANT EXECUTE ON FUNCTION public.pegaso_jaccard(text[], text[]) TO pegaso_app, pegaso_reader;
GRANT EXECUTE ON FUNCTION public.pegaso_case_similarity_v1(bigint, integer, numeric) TO pegaso_app, pegaso_reader;
GRANT INSERT ON public.ai_case_retrievals TO pegaso_app;
GRANT USAGE ON SEQUENCE public.ai_case_retrievals_id_seq TO pegaso_app;
GRANT SELECT ON public.analyst_response_actions, public.ai_case_retrievals TO pegaso_reader;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('024', 'CBR: analyst_response_actions, ai_case_retrievals, case_profile_v1, case_bank_v1 y pegaso_case_similarity_v1 (solo añade)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
