-- v3 (B1, aprobado por Leonardo; docs/fase5/abuseipdb-motivo-y-cupo.md §3.3). Además del bloqueo compartido
-- (429 o retención manual en ti_provider_control; sin fila de control no se consulta, como antes), Destination
-- Discovery tiene RESERVA y RITMO:
--   * reserva: como máximo 950 consultas por día de cupo (día UTC: AbuseIPDB lo reinicia a las 19:00 de Ecuador);
--     las otras 50 quedan para Ingest Candidate (destinos de eventos candidatos), que no tiene estos límites;
--   * ritmo: como máximo 10 consultas en 15 minutos (unas 40 por hora), para que haya consultas todo el día.
-- Cuenta las consultas reales (no los aplazamientos) de cualquier versión de Discovery. Límite aproximado: dos
-- ejecuciones a la vez pueden pasar las dos. defer_reason: cupo_agotado | reserva | ritmo (NULL = se consulta).
WITH ctl AS (
    SELECT NOT manual_hold AND (blocked_until IS NULL OR blocked_until <= now()) AS libre, blocked_until, manual_hold
    FROM public.ti_provider_control
    WHERE provider_key = 'abuseipdb:check'
), uso AS (
    SELECT count(*) FILTER (WHERE recorded_at >= (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')) AS hoy,
           count(*) FILTER (WHERE recorded_at > now() - interval '15 minutes')                                    AS ultimos_15
    FROM public.ti_lookup_attempts
    WHERE provider_key = 'abuseipdb:check'
      AND lookup_status IN ('success', 'rate_limited', 'provider_error', 'invalid_response')
      AND recorded_at > now() - interval '25 hours'
      AND request ->> 'workflow_name' LIKE 'PEGASO - Destination Discovery%'
), decision AS (
    SELECT CASE WHEN NOT coalesce((SELECT libre FROM ctl), false) THEN 'cupo_agotado'
                WHEN uso.hoy >= 950                              THEN 'reserva'
                WHEN uso.ultimos_15 >= 10                        THEN 'ritmo'
           END AS defer_reason,
           uso.hoy, uso.ultimos_15
    FROM uso
)
SELECT ($1::jsonb)->'request'                          AS request,
       d.defer_reason IS NULL                          AS api_allowed,
       d.defer_reason,
       d.hoy                                           AS discovery_consultas_hoy,
       d.ultimos_15                                    AS discovery_consultas_15min,
       (SELECT blocked_until FROM ctl)                 AS blocked_until,
       COALESCE((SELECT manual_hold FROM ctl), true)   AS manual_hold
FROM decision d;
