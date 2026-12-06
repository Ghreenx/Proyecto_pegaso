/* PEGASO - Ingest Candidate - "Correlate Existing Context" - wf-2b-v1 (2026-10-15)
   Igual que la versión publicada; el vínculo se guarda además clasificado (006):
   flow_exact -> technical_correlation/support; dns_context -> dns_same_domain/temporal_coincidence/context. */
WITH candidate AS (
    SELECT *
    FROM security_events
    WHERE id = {{ $json.security_event_id }}
),

/* =========================================================
   NIVEL 1: CORROBORACION POR FLUJO EXACTO
   ========================================================= */
exact_matches AS (
    SELECT
        x.id AS context_event_id,

        ABS(
            EXTRACT(EPOCH FROM (
                x.event_time - c.event_time
            ))
        ) AS delta_seconds,

        'flow_exact' AS match_type

    FROM candidate c

    JOIN security_events x
      ON x.route = 'context'

     /* Debe ser otra fuente */
     AND x.source_product IS DISTINCT FROM c.source_product

     /* Mismo flujo */
     AND x.src_ip = c.src_ip
     AND x.src_port = c.src_port
     AND x.dst_ip = c.dst_ip
     AND x.dst_port = c.dst_port

     /* Comparar protocolo cuando ambas fuentes lo conocen */
     AND (
            x.transport IS NULL
            OR c.transport IS NULL
            OR x.transport = c.transport
         )

     /* Puede haber llegado antes o después del candidate */
     AND x.event_time BETWEEN
            c.event_time - INTERVAL '10 seconds'
            AND
            c.event_time + INTERVAL '10 seconds'
),

/* =========================================================
   NIVEL 2: FALLBACK DNS
   Solo se usa si no hubo coincidencia exacta de flujo
   ========================================================= */
dns_fallback AS (
    SELECT
        x.id AS context_event_id,

        ABS(
            EXTRACT(EPOCH FROM (
                x.event_time - c.event_time
            ))
        ) AS delta_seconds,

        'dns_context' AS match_type

    FROM candidate c

    JOIN security_events x
      ON x.route = 'context'
     AND x.source_product IS DISTINCT FROM c.source_product
     AND x.src_ip = c.src_ip
     AND x.dns_query IS NOT NULL
     AND c.dns_query IS NOT NULL
     AND x.dns_query = c.dns_query

     AND x.event_time BETWEEN
            c.event_time - INTERVAL '5 minutes'
            AND
            c.event_time + INTERVAL '5 minutes'

    WHERE NOT EXISTS (
        SELECT 1
        FROM exact_matches
    )

    ORDER BY
        ABS(
            EXTRACT(EPOCH FROM (
                x.event_time - c.event_time
            ))
        )

    LIMIT 1
),

matches AS (
    SELECT * FROM exact_matches

    UNION ALL

    SELECT * FROM dns_fallback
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
        {{ $json.incident_id }}::bigint,
        m.context_event_id,
        'corroborating',

        CASE
            WHEN m.match_type = 'flow_exact'
            THEN
                'Corroboración multi-fuente por flujo: mismo origen, destino, puertos y ventana temporal'

            ELSE
                'Corroboración DNS: mismo host, dominio y ventana temporal'
        END,

        CASE WHEN m.match_type = 'flow_exact' THEN 'flow_exact' ELSE 'dns_same_domain' END,
        CASE WHEN m.match_type = 'flow_exact' THEN 'technical_correlation' ELSE 'temporal_coincidence' END,
        CASE WHEN m.match_type = 'flow_exact' THEN 'support' ELSE 'context' END,
        'ingest_candidate/correlate_existing_context',
        'wf-2b-v1',
        jsonb_build_object(
            'match_type', m.match_type,
            'delta_seconds', ROUND(m.delta_seconds::numeric, 3),
            'candidate_event_id', {{ $json.security_event_id }}::bigint
        ),
        'system:n8n:dm0Q6oqZT2sBudJ7',
        'workflow',
        NOW()

    FROM matches m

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
    m.match_type,
    ROUND(
        m.delta_seconds::numeric,
        3
    ) AS delta_seconds,
    'corroborating' AS relation_type

FROM linked l

JOIN matches m
    ON m.context_event_id = l.security_event_id;
