-- Single parameter: normalized result JSON. Errors NEVER enter the TI cache.
-- v3 (B1): las consultas aplazadas (deferred_rate_limit) ya no dejan una fila por flujo en ti_lookup_attempts: se
-- anotan en ti_lookup_queue, UNA fila por IP y día de cupo (día UTC), con cuántas veces se pidió, por qué no se
-- consultó (cupo_agotado, reserva o ritmo) y hasta 20 equipos internos que la pidieron. Lo demás, igual que en v2.
WITH payload AS (SELECT $1::jsonb AS p),
paused AS (
    INSERT INTO public.ti_provider_control
      (provider_key, blocked_until, manual_hold, reason)
    SELECT 'abuseipdb:check', (p->>'blocked_until')::timestamptz,
           COALESCE((p->>'manual_hold')::boolean, false), p->>'reason'
    FROM payload WHERE (p->>'pause_provider')::boolean IS TRUE
    ON CONFLICT (provider_key) DO UPDATE SET
      blocked_until = greatest(ti_provider_control.blocked_until, EXCLUDED.blocked_until),
      manual_hold = ti_provider_control.manual_hold OR EXCLUDED.manual_hold,
      reason = EXCLUDED.reason, updated_at = now()
    RETURNING provider_key
), audited AS (
    INSERT INTO public.ti_lookup_attempts
      (request_id, provider_key, lookup_status, indicator_value,
       request, http_status, reason, rate_headers)
    SELECT p #>> '{request,request_id}', 'abuseipdb:check', p->>'lookup_status',
           p #>> '{request,indicator_value}', p->'request',
           (p->>'http_status')::integer, p->>'reason', p->'rate_headers'
    FROM payload
    WHERE p->>'lookup_status' <> 'deferred_rate_limit'
    ON CONFLICT (request_id) DO NOTHING
    RETURNING request_id
), queued AS (
    INSERT INTO public.ti_lookup_queue AS q
      (provider_key, dia_cupo, indicator_value, last_reason, reasons, workflow_name, sources, last_request)
    SELECT 'abuseipdb:check', (now() AT TIME ZONE 'UTC')::date, p #>> '{request,indicator_value}',
           x.motivo, jsonb_build_object(x.motivo, 1), p #>> '{request,workflow_name}',
           CASE WHEN p #>> '{request,discovery_event,src_ip}' IS NULL THEN '{}'::text[]
                ELSE ARRAY[left(p #>> '{request,discovery_event,src_ip}', 64)] END,
           p->'request'
    FROM payload
    CROSS JOIN LATERAL (SELECT CASE WHEN p->>'defer_reason' IN ('cupo_agotado', 'reserva', 'ritmo') THEN p->>'defer_reason'
                                    ELSE 'cupo_agotado' END AS motivo) x
    WHERE p->>'lookup_status' = 'deferred_rate_limit'
      AND p #>> '{request,indicator_value}' IS NOT NULL
    ON CONFLICT (provider_key, dia_cupo, indicator_value) DO UPDATE SET
      last_requested_at = now(),
      request_count = q.request_count + 1,
      last_reason = EXCLUDED.last_reason,
      reasons = q.reasons || jsonb_build_object(EXCLUDED.last_reason,
                  coalesce(CASE WHEN q.reasons ->> EXCLUDED.last_reason ~ '^[0-9]{1,9}$' THEN (q.reasons ->> EXCLUDED.last_reason)::integer END, 0) + 1),
      sources = CASE WHEN cardinality(EXCLUDED.sources) = 0 OR EXCLUDED.sources[1] = ANY (q.sources) OR cardinality(q.sources) >= 20
                     THEN q.sources ELSE q.sources || EXCLUDED.sources END,
      workflow_name = EXCLUDED.workflow_name,
      last_request = EXCLUDED.last_request
    RETURNING 1
), cached AS (
    INSERT INTO public.threat_intelligence
      (indicator_type, indicator_value, provider, provider_score, verdict,
       metadata, raw_response, queried_at, expires_at)
    SELECT 'ip', p #>> '{ti_record,indicator_value}', 'AbuseIPDB',
           (p #>> '{ti_record,provider_score}')::numeric, NULL,
           p #> '{ti_record,metadata}', p->'raw_response',
           (p #>> '{ti_record,queried_at}')::timestamptz,
           (p #>> '{ti_record,expires_at}')::timestamptz
    FROM payload
    WHERE p->>'lookup_status' = 'success'
      AND (p->>'http_status')::integer = 200
      AND (p #>> '{ti_record,provider_score}')::numeric BETWEEN 0 AND 100
      AND lower(p #>> '{ti_record,indicator_value}') = lower(p #>> '{request,indicator_value}')
    ON CONFLICT (indicator_type, indicator_value, provider) DO UPDATE SET
      provider_score = EXCLUDED.provider_score, verdict = EXCLUDED.verdict,
      metadata = EXCLUDED.metadata, raw_response = EXCLUDED.raw_response,
      queried_at = EXCLUDED.queried_at, expires_at = EXCLUDED.expires_at,
      updated_at = now()
    RETURNING id
)
SELECT p->>'lookup_status' AS lookup_status,
       p->>'ti_status' AS ti_status,
       p->'discovery_event' AS discovery_event,
       p->'ti_records' AS ti_records,
       p->'request' AS request,
       p->>'reason' AS reason,
       (SELECT count(*) FROM cached) AS cached_rows,
       (SELECT count(*) FROM audited) AS audited_rows,
       (SELECT count(*) FROM queued) AS queued_rows,
       (SELECT count(*) FROM paused) AS pause_updates
FROM payload;
