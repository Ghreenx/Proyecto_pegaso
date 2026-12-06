-- IA v0.6 (Groq): medición previa de la cola, SOLO LECTURA. Horas de Ecuador (UTC-5). Últimos 14 días.
-- Sirve para comparar el volumen con los límites gratuitos de Groq (peticiones y tokens por minuto y por día).
SELECT 'trabajos_por_dia|' || to_char(dia, 'YYYY-MM-DD') || '|creados=' || n || '|terminados=' || c || '|fallidos=' || f
FROM (SELECT (created_at AT TIME ZONE INTERVAL '-05:00')::date AS dia, count(*) AS n,
             count(*) FILTER (WHERE status = 'completed') AS c, count(*) FILTER (WHERE status = 'failed') AS f
      FROM public.pegaso_ai_jobs
      WHERE analysis_version = 'correlated-ai-0.5' AND created_at > now() - interval '14 days'
      GROUP BY (created_at AT TIME ZONE INTERVAL '-05:00')::date) s
ORDER BY dia;

SELECT 'trabajos_14_dias|dias_con_trabajos=' || count(*) || '|total=' || coalesce(sum(n), 0) || '|maximo_en_un_dia=' || coalesce(max(n), 0)
FROM (SELECT count(*) AS n FROM public.pegaso_ai_jobs
      WHERE analysis_version = 'correlated-ai-0.5' AND created_at > now() - interval '14 days'
      GROUP BY (created_at AT TIME ZONE INTERVAL '-05:00')::date) s;

SELECT 'contexto_caracteres|n=' || count(*)
       || '|mediana=' || coalesce((percentile_cont(0.5) WITHIN GROUP (ORDER BY length(context_payload::text)))::int, 0)
       || '|p90=' || coalesce((percentile_cont(0.9) WITHIN GROUP (ORDER BY length(context_payload::text)))::int, 0)
       || '|maximo=' || coalesce(max(length(context_payload::text)), 0)
FROM public.pegaso_ai_jobs
WHERE analysis_version = 'correlated-ai-0.5' AND created_at > now() - interval '14 days';

SELECT 'p2_o_mas_vigentes|' || priority || '=' || count(*)
FROM public.priority_current_v1
WHERE priority IN ('P2', 'P3', 'P4') AND disposition = 'ninguna'
GROUP BY priority ORDER BY priority DESC;

-- Carril bajo (P1/P0): va directo al modelo local, acotado a 20 por ejecución del encolado. Sirve para
-- dimensionar la carga local antes de publicar (cuántos episodios leves esperan explicación).
SELECT 'p1_p0_vigentes|' || priority || '=' || count(*)
FROM public.priority_current_v1
WHERE priority IN ('P0', 'P1') AND disposition = 'ninguna'
GROUP BY priority ORDER BY priority DESC;

-- De esos, los RECIENTES (últimos 7 días) son los que el encolado realmente mete al carril bajo
-- (el histórico viejo no se analiza). Compara este número con "p1_p0_vigentes" para ver cuánto se acota.
SELECT 'p1_p0_recientes_7d|' || priority || '=' || count(*)
FROM public.priority_current_v1
WHERE priority IN ('P0', 'P1') AND disposition = 'ninguna' AND assessed_at > now() - interval '7 days'
GROUP BY priority ORDER BY priority DESC;

SELECT 'cola_ahora|' || status || '=' || count(*)
FROM public.pegaso_ai_jobs
WHERE analysis_version = 'correlated-ai-0.5' AND status IN ('pending', 'running', 'failed')
GROUP BY status ORDER BY status;

SELECT 'modelo_local_minutos|n=' || count(*)
       || '|mediana=' || coalesce(round((percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM finished_at - started_at)) / 60)::numeric, 1), 0)
FROM public.pegaso_ai_jobs
WHERE analysis_version = 'correlated-ai-0.5' AND status = 'completed' AND started_at IS NOT NULL AND finished_at > now() - interval '14 days';
