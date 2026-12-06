-- =====================================================================
-- PEGASO 037 — Correcciones de la revisión final de la correlación (Componente E)
--
-- Requiere 036. ADITIVA y reversible. NO amplía el alcance funcional, NO cambia niveles de
-- prioridad, NO reentrena nada. Corrige cuatro hallazgos de la revisión sobre la copia v030:
--
--   (#1) Las funciones de correlación tenían EXECUTE para PUBLIC (grant por defecto):
--        se REVOCA de PUBLIC y se deja solo a pegaso_app (menor privilegio).
--   (#5, BLOQUEANTE) Corroboración excesiva: un destino compartido en un RESOLUTOR DNS
--        (puerto 53, p. ej. 8.8.8.8:53 / 8.8.4.4:53) no es evidencia de la misma amenaza
--        (es infraestructura común). Se EXCLUYE el puerto 53 de 'shared_destination'. La
--        correlación de DNS por dominio corresponde a dns_same_domain, no al IP del resolutor.
--        No se tocan reglas ni niveles: solo deja de contarse un destino no significativo.
--   (#2) La correlación NAT por sessionid no exigía ventana temporal ni mismo dispositivo
--        (el sessionid del FortiGate se reutiliza): se añade ventana (v_natwin) y mismo devname.
--   (#6) portal.episodio_relaciones marcaba 'corroboracion_posible' con nivel>=2 sin exigir
--        que la evidencia del otro episodio fuera IDS/TI: se añade la familia ids/ti, alineándolo
--        con la condición real de C2 (035).
--
-- Idempotente. Reversión: 037_rollback.sql (restaura 032/034 y vuelve a conceder a PUBLIC).
-- Ejecutar con: psql -v ON_ERROR_STOP=1 -f 037_correlacion_hardening.sql
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '036') THEN
        RAISE EXCEPTION '037 requiere la migración 036';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- (#1) Menor privilegio: quitar EXECUTE de PUBLIC en las funciones de correlación
-- ---------------------------------------------------------------------
REVOKE EXECUTE ON FUNCTION public.pegaso_propose_relations_v1(bigint)                      FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.pegaso_propose_relations_window_v1(timestamptz, timestamptz) FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION public.pegaso_propose_relations_safe_v1(bigint)                 FROM PUBLIC;

-- ---------------------------------------------------------------------
-- (#5 + #2) Proponedor corregido: excluir resolutores DNS del destino compartido
--           y acotar la correlación NAT por sessionid (ventana + mismo dispositivo).
-- ---------------------------------------------------------------------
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
    nat_sess AS (  -- 037 (#2): misma sessionid EXIGE ventana temporal y MISMO dispositivo (devname)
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
    partners AS (
        SELECT partner_id FROM host_partners UNION SELECT partner_id FROM nat_partners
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
    shared AS (  -- destino concreto compartido (solo vecinos del mismo activo)
        SELECT hp.partner_id,
               jsonb_agg(DISTINCT jsonb_build_object('dst_ip', host(ey.dst_ip), 'dst_port', ey.dst_port)) AS hits
        FROM host_partners hp
        JOIN endpoints ep     ON ep.incident_id = hp.partner_id
        JOIN yo_endpoints ey  ON ey.dst_ip = ep.dst_ip AND ey.dst_port = ep.dst_port
                             AND ey.t_lo <= ep.t_hi AND ep.t_lo <= ey.t_hi
        WHERE ey.dst_port <> 53   -- 037 (#5): los resolutores DNS (puerto 53) son infraestructura
                                  -- compartida; co-usarlos NO es corroboración (evita C2 excesivo).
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
            shared_src_ip, evidence_families, relation_metadata, link_class, association_basis,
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
               jsonb_build_object('proposer', 'cross_source_v1', 'shared_destinations', d.shared_hits, 'nat', d.nat_hits),
               d.link_class, d.association_basis,
               'cross_source', 'v1', 'system:pegaso:relation_proposer',
               jsonb_build_object('association_basis', d.association_basis, 'shared_destinations', d.shared_hits, 'nat', d.nat_hits),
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

COMMENT ON FUNCTION public.pegaso_propose_relations_v1(bigint) IS
    'Propone relaciones cross_family_temporal (candidate). 037: excluye resolutores DNS (puerto 53) del destino compartido y acota la correlación NAT por sessionid (ventana + mismo dispositivo). No escala prioridad por sí sola. Idempotente.';

-- ---------------------------------------------------------------------
-- (#6) Portal: la corroboración elegible exige evidencia IDS/TI en el otro episodio
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW portal.episodio_relaciones AS
SELECT x.episodio,
       r.id AS relacion,
       (CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END) AS otro_episodio,
       r.relation_type AS tipo, r.relation_status AS estado_sistema,
       COALESCE(d.decision, r.relation_status) AS estado, r.method AS metodo,
       d.analyst AS decidido_por, d.decided_at AS decidido_en, d.reason AS motivo, d.decision_scope AS alcance,
       r.link_class AS nivel, r.association_basis AS base, r.relation_reason AS fundamento, r.match_details AS detalle,
       pe.priority AS otro_prioridad,
       -- Elegibilidad: relación técnica Y el otro episodio es IDS/TI >= P2 (alineado con C2 de 035).
       (r.link_class IN ('technical_correlation', 'security_corroboration')
        AND coalesce(pe.level_num, 0) >= 2
        AND ('ids' = ANY (coalesce(pe.families, ARRAY[]::text[])) OR 'ti' = ANY (coalesce(pe.families, ARRAY[]::text[])))
        AND 'behavior' <> ALL (coalesce(pe.families, ARRAY[]::text[]))) AS corroboracion_posible,
       CASE r.association_basis
           WHEN 'shared_destination' THEN 'Coincidencia de comunicación (destino ip:puerto). El top-10 de destinos de la anomalía no es exhaustivo.'
           WHEN 'nat_translation'    THEN 'Equivalencia por traducción NAT observada en el FortiGate (transip/sessionid).'
           WHEN 'host_time_window'   THEN 'Solo mismo activo de origen y ventana temporal: NO demuestra la misma comunicación ni la misma amenaza.'
           ELSE NULL
       END AS limitaciones
FROM public.incident_relations r
CROSS JOIN LATERAL (VALUES (r.incident_id_a), (r.incident_id_b)) x(episodio)
LEFT JOIN LATERAL (
    SELECT a.decision, a.decision_scope, a.analyst, a.decided_at, a.reason
    FROM public.analyst_relation_decisions a
    WHERE a.incident_relation_id = r.id ORDER BY a.decided_at DESC, a.id DESC LIMIT 1
) d ON true
LEFT JOIN public.priority_v1_episode pe
    ON pe.incident_id = (CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END);

COMMENT ON VIEW portal.episodio_relaciones IS
    'Relaciones por episodio con nivel, base, fundamento, límites, alcance de la última decisión y prioridad del otro episodio. 037: la corroboración elegible exige base técnica Y que el otro episodio sea IDS/TI >= P2 (alineado con C2).';

GRANT SELECT ON portal.episodio_relaciones TO pegaso_portal;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_reader') THEN
        GRANT SELECT ON portal.episodio_relaciones TO pegaso_reader;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        GRANT EXECUTE ON FUNCTION public.pegaso_propose_relations_v1(bigint) TO pegaso_app;
        GRANT EXECUTE ON FUNCTION public.pegaso_propose_relations_window_v1(timestamptz, timestamptz) TO pegaso_app;
        GRANT EXECUTE ON FUNCTION public.pegaso_propose_relations_safe_v1(bigint) TO pegaso_app;
    END IF;
END $$;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('037', 'Revisión final de correlación: EXECUTE fuera de PUBLIC; destino compartido excluye resolutores DNS (puerto 53); NAT por sessionid con ventana y mismo dispositivo; corroboración elegible del portal exige IDS/TI. No cambia niveles.')
ON CONFLICT (version) DO NOTHING;

COMMIT;
