-- =====================================================================
-- PEGASO 025 — Portal: razonamiento basado en casos (CBR)
-- Aprobado por Leonardo el 2026-11-01 (docs/fase5/razonamiento-casos-diseno.md).
--
-- Requiere 024. Aditiva: no cambia ninguna vista ni tabla existente.
--   * ai_case_feedback (append-only): el analista marca si un caso recuperado
--     le sirvió. Solo se puede marcar un caso que se recuperó para ese análisis.
--   * Vistas del portal: casos_similares (recuperados por trabajo, con puntaje,
--     atributos y si se marcaron útiles), casos_citados (los que la IA citó) y
--     acciones (acciones tomadas por episodio).
--   * Permisos de la cuenta pegaso_portal: INSERT en analyst_response_actions
--     (024) y ai_case_feedback; SELECT en las vistas nuevas.
-- Idempotente. Reversión: 025_rollback.sql (se niega si ya hay feedback de casos).
-- =====================================================================

BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '024') THEN
        RAISE EXCEPTION '025 requiere la migración 024';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- 1. ¿Le sirvió el caso recuperado? (append-only)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.ai_case_feedback (
    id                bigserial PRIMARY KEY,
    job_id            bigint NOT NULL REFERENCES public.pegaso_ai_jobs (id) ON DELETE RESTRICT,
    case_incident_id  bigint NOT NULL REFERENCES public.incidents (id) ON DELETE RESTRICT,
    util              boolean NOT NULL,
    nota              text,
    analyst           text NOT NULL CHECK (length(btrim(analyst)) > 0),
    decided_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ai_case_feedback_job ON public.ai_case_feedback (job_id, decided_at DESC);
COMMENT ON TABLE public.ai_case_feedback IS
    'El analista marca si un caso recuperado por el CBR le sirvió para el análisis. Append-only. La marca vigente es la última de cada (trabajo, caso).';

-- Solo se puede marcar un caso que de verdad se recuperó para ese análisis.
CREATE OR REPLACE FUNCTION public.pegaso_ai_case_feedback_check() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.ai_case_retrievals r
                   WHERE r.job_id = NEW.job_id AND r.case_incident_id = NEW.case_incident_id) THEN
        RAISE EXCEPTION 'solo se puede marcar la utilidad de un caso recuperado para ese análisis (trabajo %, caso %)',
            NEW.job_id, NEW.case_incident_id;
    END IF;
    RETURN NEW;
END $$;
CREATE OR REPLACE TRIGGER trg_ai_case_feedback_check
    BEFORE INSERT ON public.ai_case_feedback FOR EACH ROW EXECUTE FUNCTION public.pegaso_ai_case_feedback_check();
CREATE OR REPLACE TRIGGER trg_ai_case_feedback_append_only
    BEFORE UPDATE OR DELETE ON public.ai_case_feedback FOR EACH ROW EXECUTE FUNCTION public.pegaso_reject_change();

-- ---------------------------------------------------------------------
-- 2. Vistas del portal
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW portal.casos_similares AS
SELECT r.job_id              AS trabajo,
       j.incident_id         AS episodio,
       r.case_incident_id    AS caso,
       r.score               AS puntaje,
       r.matched_attributes  AS atributos,
       r.retrieved_at        AS recuperado,
       b.summary             AS caso_resumen,
       b.priority            AS caso_prioridad,
       b.conclusion          AS caso_conclusion,
       b.ai_correction       AS caso_correccion,
       b.action_taken        AS caso_accion,
       b.action_detail       AS caso_accion_detalle,
       fb.util               AS marcado_util,
       fb.nota               AS util_nota,
       fb.analyst            AS util_por,
       fb.decided_at         AS util_en
FROM public.ai_case_retrievals r
JOIN public.pegaso_ai_jobs j ON j.id = r.job_id
LEFT JOIN public.case_bank_v1 b ON b.incident_id = r.case_incident_id
LEFT JOIN LATERAL (
    SELECT f.util, f.nota, f.analyst, f.decided_at
    FROM public.ai_case_feedback f
    WHERE f.job_id = r.job_id AND f.case_incident_id = r.case_incident_id
    ORDER BY f.decided_at DESC, f.id DESC LIMIT 1
) fb ON true;
COMMENT ON VIEW portal.casos_similares IS
    'Casos parecidos recuperados para cada análisis de IA, con puntaje, atributos que coinciden, el caso (resumen, conclusión, corrección, acción) y si el analista lo marcó útil.';

CREATE OR REPLACE VIEW portal.casos_citados AS
SELECT j.id          AS trabajo,
       j.incident_id AS episodio,
       c.value::bigint AS caso
FROM public.pegaso_ai_jobs j
CROSS JOIN LATERAL jsonb_array_elements_text(
    CASE WHEN jsonb_typeof(j.analysis_result #> '{analysis,casos_citados}') = 'array'
         THEN j.analysis_result #> '{analysis,casos_citados}' ELSE '[]'::jsonb END) c(value)
WHERE c.value ~ '^[0-9]+$';
COMMENT ON VIEW portal.casos_citados IS
    'Casos que la IA dijo haber usado (campo casos_citados del análisis). El validador garantiza que son casos presentes en el contexto.';

CREATE OR REPLACE VIEW portal.acciones AS
SELECT a.incident_id AS episodio, a.action_type AS tipo, a.detalle,
       a.analyst AS analista, a.decided_at AS cuando
FROM public.analyst_response_actions a;
COMMENT ON VIEW portal.acciones IS 'Acciones tomadas por el analista en cada episodio (append-only).';

-- ---------------------------------------------------------------------
-- 3. Permisos de la cuenta del portal (mínimo privilegio)
-- ---------------------------------------------------------------------
GRANT INSERT ON public.analyst_response_actions, public.ai_case_feedback TO pegaso_portal;
GRANT USAGE ON SEQUENCE public.analyst_response_actions_id_seq, public.ai_case_feedback_id_seq TO pegaso_portal;
GRANT SELECT ON portal.casos_similares, portal.casos_citados, portal.acciones TO pegaso_portal;
GRANT SELECT ON public.ai_case_feedback TO pegaso_reader;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('025', 'Portal CBR: ai_case_feedback, vistas casos_similares/casos_citados/acciones y permisos del portal (solo añade)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
