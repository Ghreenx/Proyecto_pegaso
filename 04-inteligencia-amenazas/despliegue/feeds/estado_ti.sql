-- Carga de IOC: estado de ThreatFox y URLhaus (SOLO LECTURA). Horas de Ecuador (UTC-5).
-- vigentes = los que Destination Discovery puede usar ahora (expires_at > now()).
SELECT 'ti|' || provider || '|vigentes=' || count(*) FILTER (WHERE expires_at > now())
       || '|ip_vigentes=' || count(*) FILTER (WHERE expires_at > now() AND indicator_type = 'ip')
       || '|filas=' || count(*)
       || '|ultima_actualizacion=' || coalesce(to_char(max(updated_at) AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI'), '-')
       || '|minutos_desde=' || coalesce(round((extract(epoch FROM now() - max(updated_at)) / 60)::numeric)::text, '-')
FROM public.threat_intelligence
WHERE provider IN ('ThreatFox', 'URLhaus')
GROUP BY provider ORDER BY provider;
