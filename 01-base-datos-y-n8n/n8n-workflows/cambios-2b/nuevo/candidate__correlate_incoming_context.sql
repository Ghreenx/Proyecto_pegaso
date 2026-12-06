/* PEGASO - Ingest Candidate - "Correlate Incoming Context" - wf-2b-v1 (2026-10-15)
   Igual que la versión publicada; el vínculo se guarda además clasificado (006). */
WITH ctx AS (
    SELECT *
    FROM security_events
    WHERE id = {{ $json.id }}
),

matches AS (

    /* =====================================================
       NIVEL 1 - CORROBORACION EXACTA POR FLUJO
       ===================================================== */
    SELECT
        ie.incident_id,
        ctx.id AS security_event_id,
        c.id AS candidate_event_id,
        1 AS match_rank,

        ABS(
            EXTRACT(EPOCH FROM (
                ctx.event_time - c.event_time
            ))
        ) AS delta_seconds,

        'flow_exact' AS match_type

    FROM ctx

    JOIN security_events c
      ON c.route = 'candidate'

    JOIN incident_events ie
      ON ie.security_event_id = c.id
     AND ie.relation_type = 'candidate'

    WHERE ctx.route = 'context'

      /* Deben ser fuentes distintas */
      AND ctx.source_product IS DISTINCT FROM c.source_product

      /* Mismo flujo */
      AND ctx.src_ip = c.src_ip
      AND ctx.src_port = c.src_port
      AND ctx.dst_ip = c.dst_ip
      AND ctx.dst_port = c.dst_port

      /* Comparar protocolo cuando ambas fuentes lo conocen */
      AND (
            ctx.transport IS NULL
            OR c.transport IS NULL
            OR ctx.transport = c.transport
          )

      /* Ventana estricta */
      AND ctx.event_time BETWEEN
            c.event_time - INTERVAL '10 seconds'
            AND
            c.event_time + INTERVAL '10 seconds'


    UNION ALL


    /* =====================================================
       NIVEL 2 - CORRELACION DNS EXISTENTE
       ===================================================== */
    SELECT
        ie.incident_id,
        ctx.id AS security_event_id,
        c.id AS candidate_event_id,
        2 AS match_rank,

        ABS(
            EXTRACT(EPOCH FROM (
                ctx.event_time - c.event_time
            ))
        ) AS delta_seconds,

        'dns_context' AS match_type

    FROM ctx

    JOIN security_events c
      ON c.route = 'candidate'

    JOIN incident_events ie
      ON ie.security_event_id = c.id
     AND ie.relation_type = 'candidate'

    WHERE ctx.route = 'context'
      AND ctx.source_product IS DISTINCT FROM c.source_product

      AND ctx.src_ip = c.src_ip

      AND ctx.dns_query IS NOT NULL
      AND c.dns_query IS NOT NULL
      AND ctx.dns_query = c.dns_query

      AND ctx.event_time BETWEEN
            c.event_time - INTERVAL '5 minutes'
            AND
            c.event_time + INTERVAL '5 minutes'
),

best_match AS (
    SELECT *
    FROM matches
    ORDER BY
        match_rank,
        delta_seconds
    LIMIT 1
),

linked AS (
    INSERT INTO incident_events (
        incident_id,
        security_event_id,
        relation_type,
        relation_reason,
        association_basis,
        link_class,
        evidence_role,
        method,
        method_version,
        match_details,
        created_by,
        classification_source,
        classified_at
    )

    SELECT
        incident_id,
        security_event_id,
        'corroborating',

        CASE
            WHEN match_type = 'flow_exact'
            THEN
                'Corroboración multi-fuente por flujo: mismo origen, destino, puertos y ventana temporal'

            WHEN match_type = 'dns_context'
            THEN
                'Corroboración DNS: mismo host, dominio y ventana temporal'
        END,

        CASE WHEN match_type = 'flow_exact' THEN 'flow_exact' ELSE 'dns_same_domain' END,
        CASE WHEN match_type = 'flow_exact' THEN 'technical_correlation' ELSE 'temporal_coincidence' END,
        CASE WHEN match_type = 'flow_exact' THEN 'support' ELSE 'context' END,
        'ingest_candidate/correlate_incoming_context',
        'wf-2b-v1',
        jsonb_build_object(
            'match_type', match_type,
            'delta_seconds', ROUND(delta_seconds::numeric, 3),
            'candidate_event_id', candidate_event_id
        ),
        'system:n8n:dm0Q6oqZT2sBudJ7',
        'workflow',
        NOW()

    FROM best_match

    ON CONFLICT (incident_id, security_event_id)
    DO UPDATE SET
        relation_type         = EXCLUDED.relation_type,
        relation_reason       = EXCLUDED.relation_reason,
        association_basis     = EXCLUDED.association_basis,
        link_class            = EXCLUDED.link_class,
        evidence_role         = EXCLUDED.evidence_role,
        method                = EXCLUDED.method,
        method_version        = EXCLUDED.method_version,
        match_details         = EXCLUDED.match_details,
        created_by            = EXCLUDED.created_by,
        classification_source = EXCLUDED.classification_source,
        classified_at         = EXCLUDED.classified_at

    RETURNING
        incident_id,
        security_event_id
)

SELECT
    l.incident_id,
    l.security_event_id,
    b.candidate_event_id,
    b.match_type,
    ROUND(b.delta_seconds::numeric, 3) AS delta_seconds,
    'corroborating' AS relation_type

FROM linked l
JOIN best_match b
    ON b.incident_id = l.incident_id
   AND b.security_event_id = l.security_event_id;
