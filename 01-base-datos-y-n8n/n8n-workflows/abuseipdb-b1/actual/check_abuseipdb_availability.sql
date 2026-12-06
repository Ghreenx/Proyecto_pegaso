-- A missing control row fails closed; install the proposed migration first.
SELECT ($1::jsonb)->'request' AS request,
       COALESCE((SELECT NOT manual_hold
                    AND (blocked_until IS NULL OR blocked_until <= now())
                 FROM public.ti_provider_control
                 WHERE provider_key = 'abuseipdb:check'), false) AS api_allowed,
       (SELECT blocked_until FROM public.ti_provider_control
        WHERE provider_key = 'abuseipdb:check') AS blocked_until,
       COALESCE((SELECT manual_hold FROM public.ti_provider_control
                 WHERE provider_key = 'abuseipdb:check'), true) AS manual_hold;
