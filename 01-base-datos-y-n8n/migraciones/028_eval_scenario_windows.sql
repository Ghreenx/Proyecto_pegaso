-- =====================================================================
-- PEGASO 028 — Ventanas de escenario fuera del banco de casos (evaluación)
--
-- Para la evaluación (punto 3 del tutor), los episodios generados por las
-- pruebas de ataque NO deben entrar en el banco de casos del CBR: contaminarían
-- el razonamiento basado en casos con episodios artificiales. Esta migración:
--   * crea eval_scenario_windows: IP de la estación de ataque + ventana de
--     tiempo de cada escenario (se cargan al fijar las pruebas).
--   * redefine case_bank_v1 para EXCLUIR los episodios cuya IP y período caen
--     dentro de una ventana de escenario.
--
-- Requiere 024 (define case_bank_v1 y case_profile_v1). Aditiva: solo añade una
-- tabla y acota una vista; no toca datos ni otras vistas/tablas. Idempotente.
-- Reversión: 028_rollback.sql (restaura case_bank_v1 y borra la tabla).
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '024') THEN
        RAISE EXCEPTION '028 requiere la migración 024';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- 1. Ventanas de escenario (IP de la estación + rango de tiempo)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.eval_scenario_windows (
    id          bigserial PRIMARY KEY,
    station_ip  inet NOT NULL,
    from_ts     timestamptz NOT NULL,
    to_ts       timestamptz NOT NULL,
    scenario    text NOT NULL CHECK (length(btrim(scenario)) > 0),
    note        text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    CHECK (to_ts >= from_ts)
);
CREATE INDEX IF NOT EXISTS idx_eval_scenario_windows_ip ON public.eval_scenario_windows (station_ip);
COMMENT ON TABLE public.eval_scenario_windows IS
    'Ventanas de las pruebas de ataque (IP de la estación + rango de tiempo). Los episodios que caen aquí se excluyen del banco de casos del CBR (case_bank_v1). Se cargan al fijar la evaluación.';

-- ---------------------------------------------------------------------
-- 2. Banco de casos excluyendo los episodios de escenario
--    (idéntico a 024, con un filtro NOT EXISTS al final)
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW public.case_bank_v1 AS
SELECT
    p.incident_id, p.summary, p.priority, p.priority_level, p.disposition,
    p.rules, p.categories, p.ports, p.anomaly_buckets, p.asset_type, p.criticality,
    concl.classification        AS conclusion,
    concl.conclusion            AS conclusion_text,
    rev.correction              AS ai_correction,
    act.action_type             AS action_taken,
    act.detalle                 AS action_detail,
    GREATEST(coalesce(concl.created_at, '-infinity'::timestamptz),
             coalesce(rev.decided_at, '-infinity'::timestamptz),
             coalesce(act.decided_at, '-infinity'::timestamptz)) AS decided_at
FROM public.case_profile_v1 p
LEFT JOIN LATERAL (
    SELECT x.classification, x.conclusion, x.created_at
    FROM public.analyst_conclusions x WHERE x.incident_id = p.incident_id
    ORDER BY x.created_at DESC, x.id DESC LIMIT 1
) concl ON true
LEFT JOIN LATERAL (
    SELECT d.decision, d.correction, d.decided_at
    FROM public.ai_review_decisions d JOIN public.pegaso_ai_jobs j ON j.id = d.job_id
    WHERE j.incident_id = p.incident_id
    ORDER BY d.decided_at DESC, d.id DESC LIMIT 1
) rev ON true
LEFT JOIN LATERAL (
    SELECT x.action_type, x.detalle, x.decided_at
    FROM public.analyst_response_actions x WHERE x.incident_id = p.incident_id
    ORDER BY x.decided_at DESC, x.id DESC LIMIT 1
) act ON true
WHERE (concl.classification IS NOT NULL OR rev.decision IS NOT NULL OR act.action_type IS NOT NULL)
  -- 028: fuera los episodios de las pruebas de ataque (IP de la estación dentro de su ventana)
  AND NOT EXISTS (
      SELECT 1
      FROM public.eval_scenario_windows w
      JOIN public.incidents i2 ON i2.id = p.incident_id
      WHERE i2.primary_src_ip = w.station_ip
        AND i2.first_seen IS NOT NULL AND i2.last_seen IS NOT NULL
        AND i2.first_seen <= w.to_ts
        AND i2.last_seen  >= w.from_ts
  );
COMMENT ON VIEW public.case_bank_v1 IS
    'Banco de casos del CBR: episodios con una decisión del analista, EXCLUIDOS los episodios de escenario (eval_scenario_windows). La decisión vigente es la última de cada tipo.';

-- ---------------------------------------------------------------------
-- 3. Permisos (igual que 024)
-- ---------------------------------------------------------------------
GRANT SELECT ON public.eval_scenario_windows TO pegaso_app, pegaso_reader;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('028', 'Evaluación: eval_scenario_windows y case_bank_v1 excluye los episodios de escenario (solo añade/acota)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
