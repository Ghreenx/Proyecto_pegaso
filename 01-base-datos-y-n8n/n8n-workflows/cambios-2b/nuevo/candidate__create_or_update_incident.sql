/* =========================================================
   PEGASO - Ingest Candidate - "Create or Update Incident"
   Versión wf-2b-v1 (Fase 2b, 2026-10-15). Cambios respecto de la
   versión publicada e2ec5b33:
     - La ventana de episodio sale de episode_policy (status active):
       legacy-v0 = ±30 min sin duración máxima (igual que antes);
       v1 = ±30 min y máximo 24 h, con relación 'continuation'.
     - El vínculo candidato se guarda clasificado (columnas de 006).
     - La salida añade association_basis, episode_policy y
       continuation_created.
   El CTE "candidate" no cambia.
   ========================================================= */
WITH policy_eff AS (
    SELECT
        COALESCE(ap.policy_version, 'sin_politica_activa:legacy') AS policy_version,
        COALESCE(ap.inactivity_minutes, 30) AS inactivity_minutes,
        ap.max_duration_minutes
    FROM (SELECT 1) AS d
    LEFT JOIN LATERAL (
        SELECT ep.policy_version, ep.inactivity_minutes, ep.max_duration_minutes
        FROM episode_policy ep
        WHERE ep.status = 'active'
        ORDER BY ep.activated_at DESC NULLS LAST, ep.policy_version DESC
        LIMIT 1
    ) ap ON true
),

candidate AS (
    SELECT
        se.*,

        /* =====================================================
           CLAVE DE CORRELACIÓN
           ===================================================== */
        CASE
            /* 1. Candidato DNS */
            WHEN se.dns_query IS NOT NULL
             AND se.src_ip IS NOT NULL
            THEN
                'dns:'
                || host(se.src_ip)
                || ':'
                || lower(
                    trim(
                        trailing '.'
                        FROM se.dns_query
                    )
                )

            /* 2. Anomalía conductual */
            WHEN se.event_class = 'behavioral_anomaly'
             AND se.src_ip IS NOT NULL
            THEN
                'behavior:'
                || host(se.src_ip)
                || ':'
                || COALESCE(
                    NULLIF(
                        se.extensions #>> '{behavioral,model}',
                        ''
                    ),
                    'unknown'
                )

            /* 3. Candidato de red genérico */
            WHEN se.src_ip IS NOT NULL
             AND se.dst_ip IS NOT NULL
             AND se.dst_port IS NOT NULL
             AND se.transport IS NOT NULL
            THEN
                'flow:'
                || host(se.src_ip)
                || ':'
                || host(se.dst_ip)
                || ':'
                || se.dst_port::text
                || ':'
                || lower(se.transport)

            /* 4. Aviso de red AGREGADO POR ORIGEN (sin destino único): fuerza bruta SSH
               (Zeek SSH::Password_Guessing) o barrido de direcciones (Scan::Address_Scan).
               Clave por origen + firma del aviso, como la rama conductual por origen. */
            WHEN se.event_class = 'network.notice'
             AND se.src_ip IS NOT NULL
             AND se.detection_signature IS NOT NULL
            THEN
                'srcnotice:'
                || host(se.src_ip)
                || ':'
                || se.detection_signature

            ELSE NULL
        END AS correlation_key,


        /* =====================================================
           OBSERVABLE PRINCIPAL
           ===================================================== */
        CASE
            WHEN se.dns_query IS NOT NULL
            THEN
                se.dns_query

            WHEN se.event_class = 'behavioral_anomaly'
            THEN
                COALESCE(
                    se.extensions #>> '{behavioral,model}',
                    'behavioral_anomaly'
                )

            WHEN se.dst_ip IS NOT NULL
             AND se.dst_port IS NOT NULL
            THEN
                host(se.dst_ip)
                || ':'
                || se.dst_port::text

            ELSE NULL
        END AS incident_observable,


        /* =====================================================
           RESUMEN DEL INCIDENTE
           ===================================================== */
        CASE
            WHEN se.dns_query IS NOT NULL
            THEN
                'Consulta DNS potencialmente riesgosa detectada por '
                || COALESCE(
                    se.source_product,
                    se.source_type,
                    'fuente desconocida'
                )

            WHEN se.event_class = 'behavioral_anomaly'
            THEN
                'Anomalía de comportamiento de red detectada por '
                || COALESCE(
                    se.extensions #>> '{behavioral,model}',
                    se.source_product,
                    'módulo conductual'
                )

            ELSE
                'Actividad de red potencialmente riesgosa detectada por '
                || COALESCE(
                    se.source_product,
                    se.source_type,
                    'fuente desconocida'
                )
                || COALESCE(
                    ': ' || NULLIF(se.detection_signature, ''),
                    ': ' || NULLIF(se.detection_category, ''),
                    ''
                )
        END AS incident_summary

    FROM security_events se

    WHERE se.id = {{ $json.id }}

      /* Solo candidate puede abrir o ampliar incidentes */
      AND se.route = 'candidate'

      AND (
            /* DNS */
            (
                se.dns_query IS NOT NULL
                AND se.src_ip IS NOT NULL
            )

            OR

            /* Behavioral */
            (
                se.event_class = 'behavioral_anomaly'
                AND se.src_ip IS NOT NULL
            )

            OR

            /* Flujo genérico */
            (
                se.src_ip IS NOT NULL
                AND se.dst_ip IS NOT NULL
                AND se.dst_port IS NOT NULL
                AND se.transport IS NOT NULL
            )

            OR

            /* Aviso de red agregado por origen (sin destino): fuerza bruta SSH, barrido de direcciones */
            (
                se.event_class = 'network.notice'
                AND se.src_ip IS NOT NULL
                AND se.detection_signature IS NOT NULL
            )
      )
),


/* =========================================================
   BUSCAR EPISODIO EXISTENTE (según episode_policy activa)

   El evento amplía el episodio más reciente del mismo
   correlation_key si cae a ± inactivity_minutes de su
   last_seen (legacy-v0 y v1: 30 min).
   Con v1, además, el episodio no puede superar
   max_duration_minutes (24 h): si lo superaría, se abre un
   episodio nuevo y se registra la relación 'continuation'
   con el anterior. Con legacy-v0 (sin máximo) el
   comportamiento es idéntico al de la versión anterior.
   ========================================================= */
recent_incident AS (
    SELECT
        i.id,
        i.first_seen,
        i.last_seen

    FROM incidents i
    CROSS JOIN candidate c
    CROSS JOIN policy_eff p

    WHERE i.correlation_key = c.correlation_key

      AND c.event_time BETWEEN
            i.last_seen - make_interval(mins => p.inactivity_minutes)
            AND
            i.last_seen + make_interval(mins => p.inactivity_minutes)

    ORDER BY
        i.last_seen DESC

    LIMIT 1
),


/* Episodio que puede ampliarse sin superar la duración máxima */
continuable AS (
    SELECT r.id

    FROM recent_incident r
    CROSS JOIN candidate c
    CROSS JOIN policy_eff p

    WHERE p.max_duration_minutes IS NULL
       OR GREATEST(r.last_seen, c.event_time) - LEAST(r.first_seen, c.event_time)
              <= make_interval(mins => p.max_duration_minutes)
),


/* =========================================================
   ACTUALIZAR EPISODIO EXISTENTE
   ========================================================= */
existing_updated AS (
    UPDATE incidents i

    SET
        first_seen = LEAST(
            i.first_seen,
            c.event_time
        ),

        last_seen = GREATEST(
            i.last_seen,
            c.event_time
        ),

        updated_at = NOW()

    FROM candidate c
    CROSS JOIN continuable r

    WHERE i.id = r.id

    RETURNING
        i.id,
        i.incident_key
),


/* =========================================================
   CREAR NUEVO EPISODIO
   (no hay episodio reciente, o el reciente alcanzó la
   duración máxima de la política activa)
   ========================================================= */
new_incident AS (
    INSERT INTO incidents (
        incident_key,
        correlation_key,
        first_seen,
        last_seen,
        primary_src_ip,
        primary_observable,
        summary
    )

    SELECT
        c.correlation_key
        || ':'
        || to_char(
            c.event_time AT TIME ZONE 'UTC',
            'YYYYMMDD"T"HH24MISS.US'
        ),

        c.correlation_key,

        c.event_time,

        c.event_time,

        c.src_ip,

        c.incident_observable,

        c.incident_summary

    FROM candidate c

    WHERE NOT EXISTS (
        SELECT 1
        FROM continuable
    )

    ON CONFLICT (incident_key)
    DO UPDATE SET

        first_seen = LEAST(
            incidents.first_seen,
            EXCLUDED.first_seen
        ),

        last_seen = GREATEST(
            incidents.last_seen,
            EXCLUDED.last_seen
        ),

        updated_at = NOW()

    RETURNING
        id,
        incident_key
),


/* =========================================================
   RELACIÓN DE CONTINUACIÓN
   Solo cuando el episodio reciente existía pero alcanzó la
   duración máxima. No implica actividad nueva ni maliciosa.
   ========================================================= */
continuation AS (
    INSERT INTO incident_relations (
        incident_id_a,
        incident_id_b,
        relation_type,
        relation_status,
        relation_reason,
        shared_src_ip,
        temporal_gap_seconds,
        evidence_families,
        relation_metadata,
        method,
        method_version,
        created_by,
        match_details,
        classification_source
    )

    SELECT
        r.id,
        n.id,
        'continuation',
        'candidate',
        'Continuación del episodio ' || r.id
            || ': el patrón siguió activo y el episodio anterior alcanzó la duración máxima de '
            || p.max_duration_minutes || ' min (episode_policy ' || p.policy_version
            || '). No implica actividad nueva ni maliciosa.',
        c.src_ip,
        ROUND(EXTRACT(EPOCH FROM (c.event_time - r.last_seen))::numeric, 3),
        '{}'::text[],
        jsonb_build_object(
            'correlation_key', c.correlation_key,
            'previous_first_seen', r.first_seen,
            'previous_last_seen', r.last_seen,
            'new_event_time', c.event_time
        ),
        'episode_policy_max_duration',
        p.policy_version,
        'system:n8n:dm0Q6oqZT2sBudJ7',
        jsonb_build_object(
            'inactivity_minutes', p.inactivity_minutes,
            'max_duration_minutes', p.max_duration_minutes
        ),
        'workflow'

    FROM recent_incident r
    CROSS JOIN new_incident n
    CROSS JOIN candidate c
    CROSS JOIN policy_eff p

    WHERE NOT EXISTS (
        SELECT 1
        FROM continuable
    )
      AND r.id < n.id

    ON CONFLICT (incident_id_a, incident_id_b, relation_type)
    DO NOTHING

    RETURNING
        incident_id_a,
        incident_id_b
),


/* =========================================================
   INCIDENTE SELECCIONADO
   ========================================================= */
selected_incident AS (
    SELECT
        id,
        incident_key,
        false AS is_new
    FROM existing_updated

    UNION ALL

    SELECT
        id,
        incident_key,
        true AS is_new
    FROM new_incident
),


/* =========================================================
   ENLAZAR EVENTO CANDIDATO (con clasificación de 006)
   Si el vínculo ya existía (reenvío), se conserva su
   clasificación original.
   ========================================================= */
link_event AS (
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
        s.id,
        c.id,
        'candidate',

        CASE
            WHEN c.event_class = 'behavioral_anomaly'
            THEN
                'Anomalía conductual asociada al episodio activo'

            WHEN c.dns_query IS NOT NULL
            THEN
                'Evento DNS candidato asociado al episodio activo'

            ELSE
                'Evento de red candidato asociado al episodio activo'
        END,

        CASE WHEN s.is_new THEN 'seed' ELSE 'same_correlation_key' END,
        'association',
        'base',
        'ingest_candidate/create_or_update_incident',
        'wf-2b-v1',
        jsonb_build_object(
            'episode_policy', p.policy_version,
            'correlation_key', c.correlation_key,
            'continuation_of', (SELECT ct.incident_id_a FROM continuation ct LIMIT 1)
        ),
        'system:n8n:dm0Q6oqZT2sBudJ7',
        'workflow',
        NOW()

    FROM selected_incident s
    CROSS JOIN candidate c
    CROSS JOIN policy_eff p

    ON CONFLICT (
        incident_id,
        security_event_id
    )
    DO UPDATE SET

        relation_type =
            EXCLUDED.relation_type,

        relation_reason =
            EXCLUDED.relation_reason,

        association_basis     = COALESCE(incident_events.association_basis, EXCLUDED.association_basis),
        link_class            = COALESCE(incident_events.link_class, EXCLUDED.link_class),
        evidence_role         = COALESCE(incident_events.evidence_role, EXCLUDED.evidence_role),
        method                = COALESCE(incident_events.method, EXCLUDED.method),
        method_version        = COALESCE(incident_events.method_version, EXCLUDED.method_version),
        match_details         = COALESCE(incident_events.match_details, EXCLUDED.match_details),
        created_by            = COALESCE(incident_events.created_by, EXCLUDED.created_by),
        classification_source = COALESCE(incident_events.classification_source, EXCLUDED.classification_source),
        classified_at         = COALESCE(incident_events.classified_at, EXCLUDED.classified_at)

    RETURNING
        incident_id,
        security_event_id,
        association_basis
)


/* =========================================================
   SALIDA PARA EL SIGUIENTE NODO DE N8N
   (mismas columnas que antes, más tres informativas)
   ========================================================= */
SELECT
    l.incident_id,

    l.security_event_id,

    c.correlation_key,

    s.incident_key,

    'candidate' AS relation_type,

    l.association_basis,

    p.policy_version AS episode_policy,

    (SELECT count(*) FROM continuation) AS continuation_created

FROM link_event l

JOIN selected_incident s
  ON s.id = l.incident_id

CROSS JOIN candidate c
CROSS JOIN policy_eff p;
