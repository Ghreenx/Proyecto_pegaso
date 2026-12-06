-- =====================================================================
-- PEGASO 041 — Community ID: almacenamiento y correlación por flujo
--
-- Requiere 040. ADITIVA y reversible. Habilita el uso del Community ID (que el normalizador ya
-- preserva en network.community_id cuando el sensor lo emite):
--   1. Añade la columna security_events.community_id (text) + índice.
--   2. Extiende pegaso_propose_relations_v1 para proponer relaciones TÉCNICAS cuando dos eventos de
--      episodios distintos comparten el MISMO community_id (mismo flujo de red exacto, entre Suricata
--      y Zeek). association_basis='community_id' (ya reservado) y link_class='technical_correlation';
--      cuenta para C2/C3 como corroboración técnica. Es la clave de flujo más precisa (mejor que el
--      destino compartido). No depende del orden de llegada (bidireccional, como el resto).
--
-- La ingesta debe poblar security_events.community_id desde network.community_id del evento
-- normalizado (ver deploy/eval/correcciones-post-ata/GUIA.md). Idempotente. Reversión: 041_rollback.sql.
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '040') THEN
        RAISE EXCEPTION '041 requiere la migración 040';
    END IF;
END $$;

ALTER TABLE public.security_events ADD COLUMN IF NOT EXISTS community_id text;
CREATE INDEX IF NOT EXISTS idx_security_events_community_id
    ON public.security_events (community_id) WHERE community_id IS NOT NULL;
COMMENT ON COLUMN public.security_events.community_id IS
    'Community ID (clave de flujo de Suricata/Zeek) cuando el sensor lo emite. Poblado por la ingesta desde network.community_id. Usado por la correlación (association_basis=community_id).';

CREATE OR REPLACE FUNCTION public.pegaso_propose_relations_v1(p_incident_id bigint)
RETURNS integer
LANGUAGE plpgsql
AS $fn$
DECLARE
    v_count  integer := 0;
    v_coarse interval := interval '20 minutes';
    v_natwin interval := interval '900 seconds';
BEGIN
    WITH
    yo AS (
        SELECT i.id, i.primary_src_ip, i.first_seen, i.last_seen, i.correlation_key
        FROM public.incidents i WHERE i.id = p_incident_id
    ),
    yo_ev AS (
        SELECT se.id AS security_event_id, se.event_class, se.source_product,
               se.src_ip, se.src_port, se.dst_ip, se.dst_port, se.event_time, se.extensions, se.community_id,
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
    host_partners AS (
        SELECT o.id AS partner_id
        FROM public.incidents o CROSS JOIN yo
        WHERE yo.primary_src_ip IS NOT NULL
          AND o.primary_src_ip = yo.primary_src_ip
          AND o.id <> yo.id
          AND o.correlation_key IS DISTINCT FROM yo.correlation_key
          AND o.last_seen  >= yo.first_seen - v_coarse
          AND o.first_seen <= yo.last_seen  + v_coarse
    ),
    nat_fwd AS (
        SELECT ieg.incident_id AS partner_id,
               jsonb_build_object('tipo', 'transip', 'transip', f.extensions #>> '{fortigate,transip}',
                                  'trandisp', f.extensions #>> '{fortigate,trandisp}',
                                  'sessionid', f.extensions #>> '{fortigate,sessionid}',
                                  'dst', host(f.dst_ip) || ':' || f.dst_port) AS detalle
        FROM yo_ev f
        JOIN public.security_events g
          ON g.src_ip   = (f.extensions #>> '{fortigate,transip}')::inet
         AND g.dst_ip   = f.dst_ip AND g.dst_port = f.dst_port
         AND g.event_time BETWEEN f.event_time - v_natwin AND f.event_time + v_natwin
        JOIN public.incident_events ieg ON ieg.security_event_id = g.id AND ieg.incident_id <> p_incident_id
        WHERE f.kind = 'fortigate'
          AND (f.extensions #>> '{fortigate,trandisp}') ILIKE '%snat%'
          AND (f.extensions #>> '{fortigate,transip}') IS NOT NULL
    ),
    nat_rev AS (
        SELECT ief.incident_id AS partner_id,
               jsonb_build_object('tipo', 'transip', 'transip', f.extensions #>> '{fortigate,transip}',
                                  'trandisp', f.extensions #>> '{fortigate,trandisp}',
                                  'sessionid', f.extensions #>> '{fortigate,sessionid}',
                                  'dst', host(f.dst_ip) || ':' || f.dst_port) AS detalle
        FROM yo_ev g
        JOIN public.security_events f
          ON f.source_product = 'FortiGate'
         AND (f.extensions #>> '{fortigate,trandisp}') ILIKE '%snat%'
         AND (f.extensions #>> '{fortigate,transip}') IS NOT NULL
         AND (f.extensions #>> '{fortigate,transip}')::inet = g.src_ip
         AND f.dst_ip = g.dst_ip AND f.dst_port = g.dst_port
         AND f.event_time BETWEEN g.event_time - v_natwin AND g.event_time + v_natwin
        JOIN public.incident_events ief ON ief.security_event_id = f.id AND ief.incident_id <> p_incident_id
    ),
    nat_sess AS (
        SELECT ieg.incident_id AS partner_id,
               jsonb_build_object('tipo', 'sessionid', 'sessionid', f.extensions #>> '{fortigate,sessionid}',
                                  'devname', f.extensions #>> '{fortigate,devname}') AS detalle
        FROM yo_ev f
        JOIN public.security_events g
          ON g.source_product = 'FortiGate'
         AND (g.extensions #>> '{fortigate,sessionid}') = (f.extensions #>> '{fortigate,sessionid}')
         AND (g.extensions #>> '{fortigate,devname}') IS NOT DISTINCT FROM (f.extensions #>> '{fortigate,devname}')
         AND g.event_time BETWEEN f.event_time - v_natwin AND f.event_time + v_natwin
         AND g.id <> f.security_event_id
        JOIN public.incident_events ieg ON ieg.security_event_id = g.id AND ieg.incident_id <> p_incident_id
        WHERE f.kind = 'fortigate'
          AND (f.extensions #>> '{fortigate,sessionid}') IS NOT NULL
          AND (f.extensions #>> '{fortigate,devname}') IS NOT NULL
    ),
    nat_partners AS (
        SELECT partner_id, jsonb_agg(DISTINCT detalle) AS nat_hits
        FROM (SELECT * FROM nat_fwd UNION ALL SELECT * FROM nat_rev UNION ALL SELECT * FROM nat_sess) u
        GROUP BY partner_id
    ),
    cid_partners AS (  -- 041: mismo Community ID = mismo flujo exacto entre fuentes distintas
        SELECT ieg.incident_id AS partner_id,
               jsonb_agg(DISTINCT jsonb_build_object('community_id', f.community_id)) AS cid_hits
        FROM yo_ev f
        JOIN public.security_events g ON g.community_id = f.community_id AND g.id <> f.security_event_id
        JOIN public.incident_events ieg ON ieg.security_event_id = g.id AND ieg.incident_id <> p_incident_id
        WHERE f.community_id IS NOT NULL
        GROUP BY ieg.incident_id
    ),
    partners AS (
        SELECT partner_id FROM host_partners
        UNION SELECT partner_id FROM nat_partners
        UNION SELECT partner_id FROM cid_partners
    ),
    scope AS (
        SELECT id AS incident_id FROM yo UNION SELECT partner_id FROM host_partners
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

        SELECT e.incident_id, (d ->> 'ip')::inet AS dst_ip, p::int AS dst_port,
               ((e.extensions #>> '{behavioral,window_start}')::timestamptz) - make_interval(secs => w.pre_seconds) AS t_lo,
               ((e.extensions #>> '{behavioral,window_start}')::timestamptz) + interval '5 minutes' + make_interval(secs => w.post_seconds) AS t_hi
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
    shared AS (
        SELECT hp.partner_id,
               jsonb_agg(DISTINCT jsonb_build_object('dst_ip', host(ey.dst_ip), 'dst_port', ey.dst_port)) AS hits
        FROM host_partners hp
        JOIN endpoints ep     ON ep.incident_id = hp.partner_id
        JOIN yo_endpoints ey  ON ey.dst_ip = ep.dst_ip AND ey.dst_port = ep.dst_port
                             AND ey.t_lo <= ep.t_hi AND ep.t_lo <= ey.t_hi
        WHERE ey.dst_port <> 53
        GROUP BY hp.partner_id
    ),
    decided AS (
        SELECT p.partner_id,
               CASE
                   WHEN cp.partner_id IS NOT NULL THEN 'community_id'
                   WHEN np.partner_id IS NOT NULL THEN 'nat_translation'
                   WHEN s.partner_id  IS NOT NULL THEN 'shared_destination'
                   ELSE 'host_time_window'
               END AS association_basis,
               CASE
                   WHEN cp.partner_id IS NOT NULL OR np.partner_id IS NOT NULL OR s.partner_id IS NOT NULL THEN 'technical_correlation'
                   ELSE 'temporal_coincidence'
               END AS link_class,
               COALESCE(s.hits, '[]'::jsonb)      AS shared_hits,
               COALESCE(np.nat_hits, '[]'::jsonb) AS nat_hits,
               COALESCE(cp.cid_hits, '[]'::jsonb) AS cid_hits
        FROM partners p
        LEFT JOIN host_partners hp ON hp.partner_id = p.partner_id
        LEFT JOIN nat_partners  np ON np.partner_id = p.partner_id
        LEFT JOIN cid_partners  cp ON cp.partner_id = p.partner_id
        LEFT JOIN shared        s  ON s.partner_id  = p.partner_id
    ),
    ins AS (
        INSERT INTO public.incident_relations (
            incident_id_a, incident_id_b, relation_type, relation_status, relation_reason,
            shared_src_ip, evidence_families, relation_metadata, link_class, association_basis,
            method, method_version, created_by, match_details, classification_source
        )
        SELECT LEAST(yo.id, d.partner_id), GREATEST(yo.id, d.partner_id),
               'cross_family_temporal', 'candidate',
               CASE d.association_basis
                   WHEN 'community_id'       THEN 'Correlación técnica propuesta: mismo Community ID (flujo de red idéntico) entre fuentes distintas.'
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
               jsonb_build_object('proposer', 'cross_source_v1', 'shared_destinations', d.shared_hits, 'nat', d.nat_hits, 'community_id', d.cid_hits),
               d.link_class, d.association_basis,
               'cross_source', 'v1', 'system:pegaso:relation_proposer',
               jsonb_build_object('association_basis', d.association_basis, 'shared_destinations', d.shared_hits, 'nat', d.nat_hits, 'community_id', d.cid_hits),
               'workflow'
        FROM decided d CROSS JOIN yo
        ON CONFLICT (incident_id_a, incident_id_b, relation_type) DO UPDATE SET
               link_class        = EXCLUDED.link_class,
               association_basis = EXCLUDED.association_basis,
               relation_reason   = EXCLUDED.relation_reason,
               match_details     = EXCLUDED.match_details,
               relation_metadata = EXCLUDED.relation_metadata
           WHERE incident_relations.relation_status = 'candidate'
             AND (CASE EXCLUDED.link_class WHEN 'security_corroboration' THEN 3 WHEN 'technical_correlation' THEN 2 ELSE 1 END)
                 > (CASE incident_relations.link_class WHEN 'security_corroboration' THEN 3 WHEN 'technical_correlation' THEN 2 ELSE 1 END)
        RETURNING 1
    )
    SELECT count(*) INTO v_count FROM ins;
    RETURN v_count;
END;
$fn$;

REVOKE EXECUTE ON FUNCTION public.pegaso_propose_relations_v1(bigint) FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        GRANT EXECUTE ON FUNCTION public.pegaso_propose_relations_v1(bigint) TO pegaso_app;
    END IF;
END $$;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('041', 'Community ID: columna security_events.community_id + índice, y correlación técnica por community_id (mismo flujo entre fuentes). Cuenta para C2/C3.')
ON CONFLICT (version) DO NOTHING;

COMMIT;
