-- =====================================================================
-- PEGASO 016 — Demanda de AbuseIPDB: una fila por IP y día de cupo (B1)
--
-- Requiere 015. Aprobado por Leonardo el 2026-10-16/17
-- (docs/fase5/abuseipdb-motivo-y-cupo.md, §3.3 B1).
--
-- Hasta ahora cada flujo que no se podía consultar dejaba una fila en
-- ti_lookup_attempts (de 50 000 a 110 000 al día, ~1 KB cada una). Con
-- Destination Discovery v3, las consultas aplazadas se anotan aquí: UNA fila
-- por proveedor, día de cupo (día UTC: AbuseIPDB reinicia el cupo a las
-- 00:00 UTC, 19:00 en Ecuador) e IP, con cuántas veces se pidió, por qué no
-- se consultó (cupo agotado, ritmo o reserva para candidatos), hasta 20
-- equipos internos que la pidieron y la última petición. ti_lookup_attempts
-- queda solo para las consultas reales.
-- Solo añade una tabla; no toca datos existentes, reglas ni el portal.
-- Idempotente. Reversión: 016_rollback.sql (se niega si la tabla ya tiene filas).
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '015') THEN
        RAISE EXCEPTION '016 requiere la migración 015';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        RAISE EXCEPTION 'No existe el rol pegaso_app';
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS public.ti_lookup_queue (
    provider_key        text        NOT NULL,
    dia_cupo            date        NOT NULL,
    indicator_value     text        NOT NULL,
    first_requested_at  timestamptz NOT NULL DEFAULT now(),
    last_requested_at   timestamptz NOT NULL DEFAULT now(),
    request_count       integer     NOT NULL DEFAULT 1 CHECK (request_count >= 1),
    last_reason         text        NOT NULL CHECK (last_reason IN ('cupo_agotado', 'ritmo', 'reserva')),
    reasons             jsonb       NOT NULL DEFAULT '{}'::jsonb,
    workflow_name       text,
    sources             text[]      NOT NULL DEFAULT '{}' CHECK (cardinality(sources) <= 20),
    last_request        jsonb,
    PRIMARY KEY (provider_key, dia_cupo, indicator_value)
);
CREATE INDEX IF NOT EXISTS idx_ti_lookup_queue_dia ON public.ti_lookup_queue (dia_cupo, provider_key);
COMMENT ON TABLE public.ti_lookup_queue IS
    'Demanda de consultas de TI que no se hicieron (B1): una fila por proveedor, día de cupo (UTC) e IP. reasons: veces por motivo '
    '(cupo_agotado, ritmo, reserva); sources: hasta 20 equipos internos que la pidieron. Las consultas reales siguen en ti_lookup_attempts.';

-- La escribe n8n (pegaso_app), igual que ti_lookup_attempts; como en 007, sin lectura para pegaso_reader (lleva IP internas)
GRANT SELECT, INSERT, UPDATE ON public.ti_lookup_queue TO pegaso_app;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('016', 'Demanda de AbuseIPDB: ti_lookup_queue, una fila por IP y día de cupo (B1)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
