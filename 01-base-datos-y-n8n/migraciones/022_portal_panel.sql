-- =====================================================================
-- PEGASO 022 — Portal: vistas de resumen para la pestaña de inicio (tablero)
--
-- Requiere 021. Añade tres vistas de solo lectura en el esquema portal que
-- agregan sobre public.security_events (que pegaso_portal no puede leer
-- directamente), para el tablero del portal:
--   * portal.panel_eventos_dia  — eventos por día (hora de Ecuador), últimos 7 días
--   * portal.panel_ti           — eventos en listas de amenazas y con reputación (30 días)
--   * portal.panel_anomalias    — anomalías de comportamiento y cuántas marcadas (7 días)
-- El resto del tablero (prioridad, casos, IA, pendientes, episodios por día) se
-- calcula en el portal sobre las vistas portal.episodios y portal.evaluaciones_ia,
-- que ya existen. Solo lectura; no toca tablas, datos, workflows ni reglas.
-- Idempotente. Reversión: 022_rollback.sql.
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '021') THEN
        RAISE EXCEPTION '022 requiere la migración 021';
    END IF;
END $$;

CREATE OR REPLACE VIEW portal.panel_eventos_dia AS
SELECT (se.event_time AT TIME ZONE 'America/Guayaquil')::date AS dia, count(*) AS n
FROM public.security_events se
WHERE se.event_time > (now() - interval '7 days')
GROUP BY 1 ORDER BY 1;
COMMENT ON VIEW portal.panel_eventos_dia IS 'Tablero: eventos por día (hora de Ecuador), últimos 7 días.';

CREATE OR REPLACE VIEW portal.panel_ti AS
SELECT count(*) FILTER (WHERE (se.extensions #>> '{threat_intelligence,status}') = 'positive_ti')      AS en_listas,
       count(*) FILTER (WHERE (se.extensions #>> '{threat_intelligence,status}') = 'reputation_signal') AS con_reputacion
FROM public.security_events se
WHERE se.event_time > (now() - interval '30 days')
  AND se.extensions ? 'threat_intelligence';
COMMENT ON VIEW portal.panel_ti IS 'Tablero: eventos en listas de amenazas y con reputación de AbuseIPDB (últimos 30 días).';

CREATE OR REPLACE VIEW portal.panel_anomalias AS
SELECT count(*) AS total,
       count(*) FILTER (WHERE (se.extensions #>> '{behavioral,anomaly_score}') ~ '^[0-9]+(\.[0-9]+)?$'
                        AND (se.extensions #>> '{behavioral,anomaly_score}')::numeric >= 0.5) AS marcadas
FROM public.security_events se
WHERE se.event_class = 'behavioral_anomaly' AND se.event_time > (now() - interval '7 days');
COMMENT ON VIEW portal.panel_anomalias IS 'Tablero: anomalías de comportamiento y cuántas por encima del umbral 0,5 (últimos 7 días).';

GRANT SELECT ON portal.panel_eventos_dia, portal.panel_ti, portal.panel_anomalias TO pegaso_portal;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('022', 'Portal: vistas de resumen del tablero (panel_eventos_dia, panel_ti, panel_anomalias)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
