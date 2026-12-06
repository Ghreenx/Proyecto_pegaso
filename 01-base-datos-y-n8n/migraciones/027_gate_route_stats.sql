-- =====================================================================
-- PEGASO 027 — Conteos por corrida de la compuerta (métricas de volumen)
--
-- La compuerta (pegaso_gate.py) ya cuenta por ruta (candidate, context,
-- health, review, suppress) y por motivo, pero no lo persiste; la ruta
-- `suppress` (ruido descartado) NO se guarda como evento, así que no se puede
-- reconstruir desde security_events. Con `pegaso_gate.py --stats-out` la
-- compuerta escribe una fila TSV por ruta y motivo en cada corrida; esta
-- migración crea la tabla donde se cargan y las vistas diarias para medir la
-- reducción de volumen. Es aditiva y no cambia el pipeline existente.
-- =====================================================================
BEGIN;

CREATE TABLE IF NOT EXISTS public.gate_stat_rows (
    id            bigserial PRIMARY KEY,
    run_uid       uuid        NOT NULL,
    run_ts        timestamptz NOT NULL,
    gate_version  text        NOT NULL,
    kind          text        NOT NULL CHECK (kind IN ('route', 'reason', 'meta')),
    key           text        NOT NULL,
    events        bigint      NOT NULL CHECK (events >= 0),
    loaded_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (run_uid, kind, key)
);
CREATE INDEX IF NOT EXISTS idx_gate_stat_rows_run_ts ON public.gate_stat_rows (run_ts);

COMMENT ON TABLE public.gate_stat_rows IS
    'Conteos por corrida de la compuerta (pegaso_gate --stats-out): kind=route|reason|meta. Incluye la ruta suppress, que no se guarda como evento. Carga idempotente por (run_uid, kind, key).';

-- Conteo diario por ruta (día de Ecuador)
CREATE OR REPLACE VIEW public.gate_route_daily_v1 AS
SELECT (run_ts AT TIME ZONE 'America/Guayaquil')::date AS dia,
       key                                              AS route,
       sum(events)                                      AS events
FROM public.gate_stat_rows
WHERE kind = 'route'
GROUP BY 1, 2;

COMMENT ON VIEW public.gate_route_daily_v1 IS 'Eventos por ruta y por día (zona Ecuador) a partir de los conteos de la compuerta.';

-- Reducción de volumen por día: total procesado, suprimido (ruido) y %
CREATE OR REPLACE VIEW public.gate_volume_daily_v1 AS
WITH d AS (
    SELECT (run_ts AT TIME ZONE 'America/Guayaquil')::date AS dia, key AS route, sum(events) AS events
    FROM public.gate_stat_rows
    WHERE kind = 'route'
    GROUP BY 1, 2
)
SELECT dia,
       sum(events)                                                        AS total,
       coalesce(sum(events) FILTER (WHERE route = 'suppress'), 0)         AS suprimidos,
       coalesce(sum(events) FILTER (WHERE route <> 'suppress'), 0)        AS conservados,
       round(100.0 * coalesce(sum(events) FILTER (WHERE route = 'suppress'), 0)
             / NULLIF(sum(events), 0), 2)                                 AS pct_suprimido
FROM d
GROUP BY dia;

COMMENT ON VIEW public.gate_volume_daily_v1 IS 'Reducción de volumen de la compuerta por día: total, suprimidos (ruido), conservados y porcentaje suprimido.';

-- Permisos (lectura para el portal/análisis; INSERT para el rol del pipeline)
GRANT SELECT ON public.gate_stat_rows, public.gate_route_daily_v1, public.gate_volume_daily_v1 TO pegaso_reader;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        GRANT SELECT, INSERT ON public.gate_stat_rows TO pegaso_app;
        GRANT USAGE ON SEQUENCE public.gate_stat_rows_id_seq TO pegaso_app;
    END IF;
END $$;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('027', 'Conteos por corrida de la compuerta (gate_stat_rows) + vistas diarias de volumen; alimentado por pegaso_gate --stats-out')
ON CONFLICT (version) DO NOTHING;

COMMIT;
