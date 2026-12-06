-- =====================================================================
-- PEGASO 032 — Correlación multifuente: capa de PROPUESTA de relaciones
--
-- Requiere 006 (su dependencia REAL: columnas de trazabilidad en incident_events
-- e incident_relations y los disparadores de evidence_change_log). No depende de
-- 027–031 (migraciones de evaluación), para poder aplicarse sobre una base que aún
-- no las tenga. ADITIVA y reversible.
-- Diseño: docs/fase5/propuesta-correlacion-multifuente.md (v2, 2026-11-17).
--
-- Qué hace (NO toca el correlador base, ni flow_exact, ni Isolation Forest,
-- ni las reglas de nivel de prioridad):
--   1. Añade a incident_relations dos columnas NULLABLE con CHECK:
--        link_class        (temporal_coincidence | technical_correlation | security_corroboration)
--        association_basis (host_time_window | shared_destination | community_id | nat_translation | dns_same_domain | analyst)
--      (No duplica las columnas de 006: method, method_version, created_by,
--       match_details, classification_source YA existen.)
--   2. Crea cross_corr_windows_v1: ventanas por tipo de evidencia, como
--      PARÁMETROS EXPERIMENTALES (no constantes de código).
--   3. Añade dos índices de apoyo al acceso incremental y acotado.
--   4. pegaso_propose_relations_v1(incident_id): propone relaciones
--      'cross_family_temporal' (status 'candidate') entre episodios DISTINTOS.
--      BIDIRECCIONAL (da igual qué evidencia llegue primero). Descubre pares por
--      DOS vías:
--        a) mismo activo de origen + ventana  -> contextual o destino compartido;
--        b) traducción NAT observable del FortiGate (transip/sessionid) -> cruza
--           hosts (origen distinto antes/después de NAT).
--      Ventanas POR EVENTO (no solo solapamiento de episodios). NO escala
--      prioridad por sí sola. Idempotente: ON CONFLICT no duplica y solo SUBE
--      de nivel una relación 'candidate' ante evidencia más fuerte (evento
--      tardío); nunca degrada ni toca relaciones validated/rejected.
--   5. pegaso_propose_relations_window_v1(from,to): re-barrido idempotente de
--      una ventana (eventos tardíos / reprocesamiento).
--
-- Idempotente. Reversión: 032_rollback.sql
-- Ejecutar con: psql -v ON_ERROR_STOP=1 -f 032_cross_source_relations.sql
-- =====================================================================

BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '006') THEN
        RAISE EXCEPTION '032 requiere la migración 006';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- 1. Clasificación explícita de la relación (nivel + base de asociación)
-- ---------------------------------------------------------------------
ALTER TABLE public.incident_relations
    ADD COLUMN IF NOT EXISTS link_class        text,
    ADD COLUMN IF NOT EXISTS association_basis text;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'incident_relations_link_class_check') THEN
        ALTER TABLE public.incident_relations ADD CONSTRAINT incident_relations_link_class_check
            CHECK (link_class IS NULL OR link_class IN
                   ('temporal_coincidence', 'technical_correlation', 'security_corroboration'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'incident_relations_association_basis_check') THEN
        ALTER TABLE public.incident_relations ADD CONSTRAINT incident_relations_association_basis_check
            CHECK (association_basis IS NULL OR association_basis IN
                   ('host_time_window', 'shared_destination', 'community_id', 'nat_translation',
                    'dns_same_domain', 'analyst'));
    END IF;
END $$;

COMMENT ON COLUMN public.incident_relations.link_class IS
    'Nivel entre episodios: temporal_coincidence (contextual) | technical_correlation (comunicación o sesión concreta compartida) | security_corroboration (validada por analista como respaldo). Una coincidencia contextual NO es corroboración aunque se valide.';
COMMENT ON COLUMN public.incident_relations.association_basis IS
    'Qué sostiene la relación: host_time_window | shared_destination | community_id (reservado) | nat_translation (traducción observable del FortiGate) | dns_same_domain | analyst.';

-- ---------------------------------------------------------------------
-- 2. Ventanas temporales por tipo de evidencia (PARÁMETROS, no código)
--    Valores iniciales = hipótesis de prueba (se barren en la evaluación).
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.cross_corr_windows_v1 (
    evidence_kind  text PRIMARY KEY,
    pre_seconds    integer NOT NULL CHECK (pre_seconds  >= 0),
    post_seconds   integer NOT NULL CHECK (post_seconds >= 0),
    rationale      text NOT NULL,
    experimental   boolean NOT NULL DEFAULT true
);

INSERT INTO public.cross_corr_windows_v1 (evidence_kind, pre_seconds, post_seconds, rationale) VALUES
 ('anomaly',  60, 360, 'Agregado de 5 min (window_start). Tolerancia pre/post por retraso de ingesta.'),
 ('suricata', 10,  10, 'packet_time: evento puntual; misma ventana estricta que flow_exact.'),
 ('zeek',     60, 300, 'zeek_record_ts: el registro se escribe al CERRAR la conexión; se tolera la duración.'),
 ('fortigate',60, 900, 'device_log_time: en tráfico suele ser el CIERRE de sesión; el log puede retrasarse toda la sesión.'),
 ('otra',     60, 300, 'Valor por defecto para fuentes sin semántica temporal específica.')
ON CONFLICT (evidence_kind) DO NOTHING;

COMMENT ON TABLE public.cross_corr_windows_v1 IS
    'Ventanas de tolerancia temporal por tipo de evidencia para la correlación multifuente. Valores EXPERIMENTALES (hipótesis de prueba), ajustables sin tocar código.';

-- ---------------------------------------------------------------------
-- 3. Índices de apoyo al acceso incremental y acotado
-- ---------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_incidents_src_ip_last_seen
    ON public.incidents (primary_src_ip, last_seen DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_dstip_time
    ON public.security_events (dst_ip, event_time)
    WHERE route IN ('candidate', 'context');

-- ---------------------------------------------------------------------
-- 4. Función de propuesta por episodio (bidireccional, ventanas por evento)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.pegaso_propose_relations_v1(p_incident_id bigint)
RETURNS integer
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_count  integer := 0;
    v_coarse interval := interval '20 minutes';  -- prefiltro grueso; la decisión fina usa ventanas por evento
    v_natwin interval := interval '900 seconds';  -- tolerancia para ligar traducción NAT (cierre de sesión)
BEGIN
    WITH
    yo AS (
        SELECT i.id, i.primary_src_ip, i.first_seen, i.last_seen, i.correlation_key
        FROM public.incidents i
        WHERE i.id = p_incident_id
    ),
    yo_ev AS (
        SELECT se.id AS security_event_id, se.event_class, se.source_product,
               se.src_ip, se.src_port, se.dst_ip, se.dst_port, se.event_time, se.extensions,
               CASE
                   WHEN se.event_class = 'behavioral_anomaly' THEN 'anomaly'
                   WHEN se.source_product = 'Suricata'         THEN 'suricata'
                   WHEN se.source_product = 'Zeek'             THEN 'zeek'
                   WHEN se.source_product = 'FortiGate'        THEN 'fortigate'
                   ELSE 'otra'
               END AS kind
        FROM public.incident_events ie
        JOIN public.security_events se ON se.id = ie.security_event_id
        WHERE ie.incident_id = p_incident_id
    ),
    -- (a) VECINOS POR MISMO ACTIVO Y VENTANA (contextual / destino compartido)
    host_partners AS (
        SELECT o.id AS partner_id
        FROM public.incidents o
        CROSS JOIN yo
        WHERE yo.primary_src_ip IS NOT NULL
          AND o.primary_src_ip = yo.primary_src_ip
          AND o.id <> yo.id
          AND o.correlation_key IS DISTINCT FROM yo.correlation_key
          AND o.last_seen  >= yo.first_seen - v_coarse
          AND o.first_seen <= yo.last_seen  + v_coarse
    ),
    -- (b) VECINOS POR TRADUCCIÓN NAT (cruza hosts; solo con datos observables)
    nat_fwd AS (  -- traducción del FortiGate en ESTE episodio -> origen externo en otro
        SELECT ieg.incident_id AS partner_id,
               jsonb_build_object('tipo', 'transip',
                                  'transip', f.extensions #>> '{fortigate,transip}',
                                  'trandisp', f.extensions #>> '{fortigate,trandisp}',
                                  'sessionid', f.extensions #>> '{fortigate,sessionid}',
                                  'dst', host(f.dst_ip) || ':' || f.dst_port) AS detalle
        FROM yo_ev f
        JOIN public.security_events g
          ON g.src_ip   = (f.extensions #>> '{fortigate,transip}')::inet
         AND g.dst_ip   = f.dst_ip
         AND g.dst_port = f.dst_port
         AND g.event_time BETWEEN f.event_time - v_natwin AND f.event_time + v_natwin
        JOIN public.incident_events ieg ON ieg.security_event_id = g.id AND ieg.incident_id <> p_incident_id
        WHERE f.kind = 'fortigate'
          AND (f.extensions #>> '{fortigate,trandisp}') ILIKE '%snat%'
          AND (f.extensions #>> '{fortigate,transip}') IS NOT NULL
    ),
    nat_rev AS (  -- origen observado en ESTE episodio <- traducción del FortiGate en otro
        SELECT ief.incident_id AS partner_id,
               jsonb_build_object('tipo', 'transip',
                                  'transip', f.extensions #>> '{fortigate,transip}',
                                  'trandisp', f.extensions #>> '{fortigate,trandisp}',
                                  'sessionid', f.extensions #>> '{fortigate,sessionid}',
                                  'dst', host(f.dst_ip) || ':' || f.dst_port) AS detalle
        FROM yo_ev g
        JOIN public.security_events f
          ON f.source_product = 'FortiGate'
         AND (f.extensions #>> '{fortigate,trandisp}') ILIKE '%snat%'
         AND (f.extensions #>> '{fortigate,transip}') IS NOT NULL
         AND (f.extensions #>> '{fortigate,transip}')::inet = g.src_ip
         AND f.dst_ip   = g.dst_ip
         AND f.dst_port = g.dst_port
         AND f.event_time BETWEEN g.event_time - v_natwin AND g.event_time + v_natwin
        JOIN public.incident_events ief ON ief.security_event_id = f.id AND ief.incident_id <> p_incident_id
    ),
    nat_sess AS (  -- misma sessionid entre dos eventos FortiGate de episodios distintos
        SELECT ieg.incident_id AS partner_id,
               jsonb_build_object('tipo', 'sessionid',
                                  'sessionid', f.extensions #>> '{fortigate,sessionid}') AS detalle
        FROM yo_ev f
        JOIN public.security_events g
          ON g.source_product = 'FortiGate'
         AND (g.extensions #>> '{fortigate,sessionid}') = (f.extensions #>> '{fortigate,sessionid}')
        JOIN public.incident_events ieg ON ieg.security_event_id = g.id AND ieg.incident_id <> p_incident_id
        WHERE f.kind = 'fortigate'
          AND (f.extensions #>> '{fortigate,sessionid}') IS NOT NULL
    ),
    nat_partners AS (
        SELECT partner_id, jsonb_agg(DISTINCT detalle) AS nat_hits
        FROM (SELECT * FROM nat_fwd UNION ALL SELECT * FROM nat_rev UNION ALL SELECT * FROM nat_sess) u
        GROUP BY partner_id
    ),
    partners AS (
        SELECT partner_id FROM host_partners
        UNION
        SELECT partner_id FROM nat_partners
    ),
    -- Extremos de comunicación (destino ip:puerto + rango temporal) por evento,
    -- para ESTE episodio y sus vecinos por mismo activo.
    scope AS (
        SELECT id AS incident_id FROM yo
        UNION
        SELECT partner_id FROM host_partners
    ),
    ev AS (
        SELECT ie.incident_id, se.event_class, se.source_product,
               se.dst_ip, se.dst_port, se.event_time, se.extensions,
               CASE
                   WHEN se.event_class = 'behavioral_anomaly' THEN 'anomaly'
                   WHEN se.source_product = 'Suricata'         THEN 'suricata'
                   WHEN se.source_product = 'Zeek'             THEN 'zeek'
                   WHEN se.source_product = 'FortiGate'        THEN 'fortigate'
                   ELSE 'otra'
               END AS kind
        FROM public.incident_events ie
        JOIN public.security_events se ON se.id = ie.security_event_id
        WHERE ie.incident_id IN (SELECT incident_id FROM scope)
    ),
    endpoints AS (
        SELECT e.incident_id, e.dst_ip, e.dst_port,
               e.event_time - make_interval(secs => w.pre_seconds)  AS t_lo,
               e.event_time + make_interval(secs => w.post_seconds) AS t_hi
        FROM ev e
        JOIN public.cross_corr_windows_v1 w ON w.evidence_kind = e.kind
        WHERE e.event_class IS DISTINCT FROM 'behavioral_anomaly'
          AND e.dst_ip IS NOT NULL AND e.dst_port IS NOT NULL

        UNION ALL

        SELECT e.incident_id,
               (d ->> 'ip')::inet AS dst_ip,
               p::int             AS dst_port,
               ((e.extensions #>> '{behavioral,window_start}')::timestamptz)
                   - make_interval(secs => w.pre_seconds)                          AS t_lo,
               ((e.extensions #>> '{behavioral,window_start}')::timestamptz)
                   + interval '5 minutes' + make_interval(secs => w.post_seconds)  AS t_hi
        FROM ev e
        JOIN public.cross_corr_windows_v1 w ON w.evidence_kind = 'anomaly'
        CROSS JOIN LATERAL jsonb_array_elements(e.extensions #> '{behavioral,destinos}') AS d
        CROSS JOIN LATERAL jsonb_array_elements_text(d -> 'puertos') AS p
        WHERE e.event_class = 'behavioral_anomaly'
          AND e.extensions #> '{behavioral,destinos}' IS NOT NULL
          AND (e.extensions #>> '{behavioral,window_start}') IS NOT NULL
          AND (d ->> 'ip') IS NOT NULL
    ),
    yo_endpoints AS (
        SELECT * FROM endpoints WHERE incident_id = p_incident_id
    ),
    shared AS (  -- destino concreto compartido (solo entre vecinos del mismo activo)
        SELECT hp.partner_id,
               jsonb_agg(DISTINCT jsonb_build_object('dst_ip', host(ey.dst_ip), 'dst_port', ey.dst_port)) AS hits
        FROM host_partners hp
        JOIN endpoints ep     ON ep.incident_id = hp.partner_id
        JOIN yo_endpoints ey  ON ey.dst_ip = ep.dst_ip AND ey.dst_port = ep.dst_port
                             AND ey.t_lo <= ep.t_hi AND ep.t_lo <= ey.t_hi
        GROUP BY hp.partner_id
    ),
    decided AS (
        SELECT p.partner_id,
               CASE
                   WHEN np.partner_id IS NOT NULL THEN 'nat_translation'
                   WHEN s.partner_id  IS NOT NULL THEN 'shared_destination'
                   ELSE 'host_time_window'
               END AS association_basis,
               CASE
                   WHEN np.partner_id IS NOT NULL OR s.partner_id IS NOT NULL THEN 'technical_correlation'
                   ELSE 'temporal_coincidence'
               END AS link_class,
               COALESCE(s.hits, '[]'::jsonb)      AS shared_hits,
               COALESCE(np.nat_hits, '[]'::jsonb) AS nat_hits
        FROM partners p
        LEFT JOIN host_partners hp ON hp.partner_id = p.partner_id
        LEFT JOIN nat_partners  np ON np.partner_id = p.partner_id
        LEFT JOIN shared        s  ON s.partner_id  = p.partner_id
    ),
    ins AS (
        INSERT INTO public.incident_relations (
            incident_id_a, incident_id_b, relation_type, relation_status, relation_reason,
            shared_src_ip, evidence_families, relation_metadata,
            link_class, association_basis,
            method, method_version, created_by, match_details, classification_source
        )
        SELECT LEAST(yo.id, d.partner_id), GREATEST(yo.id, d.partner_id),
               'cross_family_temporal', 'candidate',
               CASE d.association_basis
                   WHEN 'nat_translation'    THEN 'Correlación técnica propuesta: traducción NAT observable del FortiGate (transip/sessionid) liga ambos episodios.'
                   WHEN 'shared_destination' THEN 'Correlación técnica propuesta: destino (ip:puerto) compartido entre fuentes distintas dentro de la ventana temporal.'
                   ELSE 'Coincidencia contextual propuesta: mismo activo de origen y ventana temporal solapada. No demuestra la misma comunicación ni la misma amenaza.'
               END,
               yo.primary_src_ip,
               (SELECT array_agg(DISTINCT fam) FROM (
                    SELECT CASE WHEN se.event_class = 'behavioral_anomaly' THEN 'behavior'
                                WHEN se.source_product = 'Suricata' THEN 'ids'
                                WHEN se.source_product = 'Zeek' THEN 'zeek'
                                WHEN se.source_product = 'FortiGate' THEN 'fortigate'
                                ELSE 'otra' END AS fam
                    FROM public.incident_events ie JOIN public.security_events se ON se.id = ie.security_event_id
                    WHERE ie.incident_id IN (yo.id, d.partner_id)
                ) f),
               jsonb_build_object('proposer', 'cross_source_v1',
                                  'shared_destinations', d.shared_hits, 'nat', d.nat_hits),
               d.link_class, d.association_basis,
               'cross_source', 'v1', 'system:pegaso:relation_proposer',
               jsonb_build_object('association_basis', d.association_basis,
                                  'shared_destinations', d.shared_hits, 'nat', d.nat_hits),
               'workflow'
        FROM decided d CROSS JOIN yo
        ON CONFLICT (incident_id_a, incident_id_b, relation_type) DO UPDATE SET
               link_class        = EXCLUDED.link_class,
               association_basis = EXCLUDED.association_basis,
               relation_reason   = EXCLUDED.relation_reason,
               match_details     = EXCLUDED.match_details,
               relation_metadata = EXCLUDED.relation_metadata
           WHERE incident_relations.relation_status = 'candidate'
             AND (CASE EXCLUDED.link_class
                      WHEN 'security_corroboration' THEN 3 WHEN 'technical_correlation' THEN 2 ELSE 1 END)
                 >
                 (CASE incident_relations.link_class
                      WHEN 'security_corroboration' THEN 3 WHEN 'technical_correlation' THEN 2 ELSE 1 END)
        RETURNING 1
    )
    SELECT count(*) INTO v_count FROM ins;

    RETURN v_count;
END;
$fn$;

COMMENT ON FUNCTION public.pegaso_propose_relations_v1(bigint) IS
    'Propone relaciones cross_family_temporal (status candidate) entre el episodio dado y otros episodios (mismo activo en ventana, o ligados por traducción NAT observable), bidireccional y con ventanas por evento. No escala prioridad por sí sola. Idempotente: no duplica y solo sube de nivel relaciones candidate ante evidencia más fuerte.';

-- ---------------------------------------------------------------------
-- 5. Re-barrido de una ventana (eventos tardíos / reprocesamiento)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.pegaso_propose_relations_window_v1(p_from timestamptz, p_to timestamptz)
RETURNS integer
LANGUAGE plpgsql
AS $fn$
DECLARE
    r record;
    v_total integer := 0;
    v_n integer;
BEGIN
    FOR r IN
        SELECT id FROM public.incidents
        WHERE last_seen >= p_from AND first_seen <= p_to
        ORDER BY id
    LOOP
        v_n := public.pegaso_propose_relations_v1(r.id);
        v_total := v_total + COALESCE(v_n, 0);
    END LOOP;
    RETURN v_total;
END;
$fn$;

COMMENT ON FUNCTION public.pegaso_propose_relations_window_v1(timestamptz, timestamptz) IS
    'Re-ejecuta la propuesta de relaciones para todos los episodios activos en [from,to]. Idempotente. Para eventos tardíos y reprocesamiento en copia.';

-- ---------------------------------------------------------------------
-- 6. Permisos
-- ---------------------------------------------------------------------
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_reader') THEN
        GRANT SELECT ON public.cross_corr_windows_v1 TO pegaso_reader;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        GRANT SELECT ON public.cross_corr_windows_v1 TO pegaso_app;
        GRANT EXECUTE ON FUNCTION public.pegaso_propose_relations_v1(bigint) TO pegaso_app;
        GRANT EXECUTE ON FUNCTION public.pegaso_propose_relations_window_v1(timestamptz, timestamptz) TO pegaso_app;
    END IF;
END $$;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('032', 'Correlación multifuente: capa de propuesta de relaciones (link_class/association_basis, ventanas por evidencia, función bidireccional e idempotente, NAT por traducción observable). No escala prioridad.')
ON CONFLICT (version) DO NOTHING;

COMMIT;
