WITH candidate AS (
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
      )
),


/* =========================================================
   BUSCAR EPISODIO EXISTENTE

   Si el mismo correlation_key tuvo actividad dentro de
   ±30 minutos respecto al último evento conocido,
   se considera parte del mismo episodio.
   ========================================================= */
recent_incident AS (
    SELECT
        i.id

    FROM incidents i
    CROSS JOIN candidate c

    WHERE i.correlation_key = c.correlation_key

      AND c.event_time BETWEEN
            i.last_seen - INTERVAL '30 minutes'
            AND
            i.last_seen + INTERVAL '30 minutes'

    ORDER BY
        i.last_seen DESC

    LIMIT 1
),


/* =========================================================
   ACTUALIZAR EPISODIO EXISTENTE

   IMPORTANTE:
   también retornamos incident_key para que el SELECT final
   no tenga que volver a consultar la tabla incidents.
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
    CROSS JOIN recent_incident r

    WHERE i.id = r.id

    RETURNING
        i.id,
        i.incident_key
),


/* =========================================================
   CREAR NUEVO EPISODIO

   Si no existe un episodio reciente, se crea uno nuevo.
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
        /*
         * correlation_key = patrón estable
         * incident_key    = episodio concreto
         */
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
        FROM recent_incident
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
   INCIDENTE SELECCIONADO

   Puede provenir de:
   - un episodio ya existente
   - un episodio recién creado

   Este CTE conserva incident_key.
   ========================================================= */
selected_incident AS (
    SELECT
        id,
        incident_key
    FROM existing_updated

    UNION ALL

    SELECT
        id,
        incident_key
    FROM new_incident
),


/* =========================================================
   ENLAZAR EVENTO CANDIDATO
   ========================================================= */
link_event AS (
    INSERT INTO incident_events (
        incident_id,
        security_event_id,
        relation_type,
        relation_reason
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
        END

    FROM selected_incident s
    CROSS JOIN candidate c

    ON CONFLICT (
        incident_id,
        security_event_id
    )
    DO UPDATE SET

        relation_type =
            EXCLUDED.relation_type,

        relation_reason =
            EXCLUDED.relation_reason

    RETURNING
        incident_id,
        security_event_id
)


/* =========================================================
   SALIDA PARA EL SIGUIENTE NODO DE N8N

   IMPORTANTE:
   ya NO hacemos JOIN contra la tabla incidents.

   Usamos selected_incident directamente para que incluso
   un incidente creado dentro de esta misma sentencia
   produzca salida y n8n continúe hacia
   "Correlate Existing Context".
   ========================================================= */
SELECT
    l.incident_id,

    l.security_event_id,

    c.correlation_key,

    s.incident_key,

    'candidate' AS relation_type

FROM link_event l

JOIN selected_incident s
  ON s.id = l.incident_id

CROSS JOIN candidate c;
