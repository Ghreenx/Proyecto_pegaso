-- =====================================================================
-- PEGASO 011 — Cola IA v0.5 (Fase 4), aprobada por Leonardo el 2026-10-16
--
-- Requiere 010. Aditiva; no cambia el comportamiento de la cola v0.4:
--   * pegaso_ai_jobs: estado nuevo 'superseded' (trabajo reemplazado por
--     otro más reciente; queda en el historial), y columnas opcionales:
--       priority_assessment_id  evaluación de prioridad v1 que originó el trabajo
--       closed_reason           motivo de superseded o de un fallo definitivo
--       next_attempt_at         reintento programado de un fallo de infraestructura
--     Índice que impide más de un trabajo pendiente por episodio en v0.5.
--   * Permisos para la cuenta pegaso_app de la cola: SELECT/INSERT/UPDATE en pegaso_ai_jobs
--     (tabla de n8n) y SELECT en analyst_conclusions (contexto de la IA).
--   * Cuenta pegaso_priority (LOGIN, sin contraseña hasta asignarla),
--     miembro de pegaso_priority_writer: guarda las evaluaciones de prioridad
--     desde n8n cada 5 minutos.
-- El cierre de los pendientes de la cola v0.4 NO se hace aquí: se hace al
-- activar la cola v0.5 (kit de activación), para no dejar la IA sin trabajo.
-- Idempotente. Reversión: 011_rollback.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '010') THEN
        RAISE EXCEPTION '011 requiere la migración 010';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_priority') THEN
        CREATE ROLE pegaso_priority LOGIN INHERIT CONNECTION LIMIT 5;
    END IF;
END $$;
COMMENT ON ROLE pegaso_priority IS
    'PEGASO: cuenta de n8n que guarda las evaluaciones de prioridad v1 (miembro de pegaso_priority_writer).';
GRANT pegaso_priority_writer TO pegaso_priority;

ALTER TABLE public.pegaso_ai_jobs DROP CONSTRAINT IF EXISTS pegaso_ai_jobs_status_check;
ALTER TABLE public.pegaso_ai_jobs ADD CONSTRAINT pegaso_ai_jobs_status_check
    CHECK (status = ANY (ARRAY['pending', 'running', 'completed', 'failed', 'superseded']));

ALTER TABLE public.pegaso_ai_jobs
    ADD COLUMN IF NOT EXISTS priority_assessment_id bigint REFERENCES public.priority_assessment (id),
    ADD COLUMN IF NOT EXISTS closed_reason text,
    ADD COLUMN IF NOT EXISTS next_attempt_at timestamptz;

COMMENT ON COLUMN public.pegaso_ai_jobs.priority_assessment_id IS 'Evaluación de prioridad v1 (priority_assessment) que originó el trabajo (cola v0.5).';
COMMENT ON COLUMN public.pegaso_ai_jobs.closed_reason IS 'Motivo de superseded o de un fallo que no se reintenta.';
COMMENT ON COLUMN public.pegaso_ai_jobs.next_attempt_at IS 'Hora a partir de la cual se puede reintentar un fallo de infraestructura (cola v0.5).';

-- pegaso_ai_jobs pertenece a n8n y los workflows de la cola usan la cuenta pegaso_app: se dejan
-- explícitos los permisos que la cola necesita (si ya existían, no cambia nada).
GRANT SELECT, INSERT, UPDATE ON public.pegaso_ai_jobs TO pegaso_app;
-- El contexto de la IA incluye la última conclusión del analista (solo lectura).
GRANT SELECT ON public.analyst_conclusions TO pegaso_app;

CREATE UNIQUE INDEX IF NOT EXISTS pegaso_ai_jobs_v05_one_pending_idx
    ON public.pegaso_ai_jobs (incident_id)
    WHERE status = 'pending' AND analysis_version = 'correlated-ai-0.5';
CREATE INDEX IF NOT EXISTS pegaso_ai_jobs_assessment_idx ON public.pegaso_ai_jobs (priority_assessment_id);

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('011', 'Cola IA v0.5: estado superseded, enlace con priority_assessment, reintentos y cuenta pegaso_priority')
ON CONFLICT (version) DO NOTHING;

COMMIT;
