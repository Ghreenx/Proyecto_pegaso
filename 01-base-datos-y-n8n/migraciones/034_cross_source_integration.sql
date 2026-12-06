-- =====================================================================
-- PEGASO 034 — Integración de la correlación multifuente (n8n + portal)
--
-- Requiere 033. ADITIVA y reversible. Diseño: docs/fase5/propuesta-correlacion-multifuente.md.
--
-- Qué hace (no toca el correlador base, flow_exact, Isolation Forest ni las
-- reglas de nivel):
--   1. pegaso_propose_relations_safe_v1(incident_id): envoltura NO BLOQUEANTE
--      de pegaso_propose_relations_v1. Si algo falla, avisa (WARNING) y
--      devuelve -1 en vez de lanzar error, para que un fallo del proponedor
--      NUNCA impida la ingesta ni la creación del episodio en n8n.
--   2. Amplía portal.episodio_relaciones para exponer el NIVEL de la relación
--      (link_class), su BASE (association_basis), el FUNDAMENTO y el detalle,
--      el ALCANCE de la última decisión (decision_scope), la prioridad del
--      otro episodio y si la corroboración es ELEGIBLE (base técnica + el otro
--      lado es IDS/TI >= P2). Así el analista ve evidencias, fundamento y
--      límites ANTES de decidir, y el portal puede impedir corroborar sin
--      criterios de seguridad suficientes.
--
-- Idempotente. Reversión: 034_rollback.sql
-- =====================================================================
BEGIN;
SET LOCAL lock_timeout = '5s';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '033') THEN
        RAISE EXCEPTION '034 requiere la migración 033';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- 1. Envoltura no bloqueante del proponedor (para el nodo de n8n)
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.pegaso_propose_relations_safe_v1(p_incident_id bigint)
RETURNS integer
LANGUAGE plpgsql
AS $fn$
DECLARE v_n integer;
BEGIN
    v_n := public.pegaso_propose_relations_v1(p_incident_id);
    RETURN v_n;
EXCEPTION WHEN OTHERS THEN
    -- NUNCA propaga el error: la ingesta y el episodio ya están creados.
    RAISE WARNING 'pegaso_propose_relations_safe_v1(%): propuesta de relaciones omitida por error: %', p_incident_id, SQLERRM;
    RETURN -1;
END;
$fn$;

COMMENT ON FUNCTION public.pegaso_propose_relations_safe_v1(bigint) IS
    'Envoltura NO bloqueante de pegaso_propose_relations_v1 para el carril de ingesta de n8n: ante cualquier error, avisa y devuelve -1 en vez de lanzar, para no impedir la ingesta ni la creación del episodio.';

-- ---------------------------------------------------------------------
-- 2. Portal: relaciones con nivel, fundamento, límites y elegibilidad
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW portal.episodio_relaciones AS
SELECT x.episodio,
       r.id AS relacion,
       (CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END) AS otro_episodio,
       r.relation_type                         AS tipo,
       r.relation_status                       AS estado_sistema,
       COALESCE(d.decision, r.relation_status) AS estado,
       r.method                                AS metodo,
       d.analyst                               AS decidido_por,
       d.decided_at                            AS decidido_en,
       d.reason                                AS motivo,
       d.decision_scope                        AS alcance,
       r.link_class                            AS nivel,
       r.association_basis                     AS base,
       r.relation_reason                       AS fundamento,
       r.match_details                         AS detalle,
       pe.priority                             AS otro_prioridad,
       -- Elegibilidad para corroboración (criterio de seguridad suficiente):
       -- la relación debe ser técnica Y el otro episodio debe ser IDS/TI >= P2.
       (r.link_class IN ('technical_correlation', 'security_corroboration')
        AND coalesce(pe.level_num, 0) >= 2
        AND 'behavior' <> ALL (coalesce(pe.families, ARRAY[]::text[]))) AS corroboracion_posible,
       -- Límite legible según la base de la relación.
       CASE r.association_basis
           WHEN 'shared_destination' THEN 'Coincidencia de comunicación (destino ip:puerto). El top-10 de destinos de la anomalía no es exhaustivo.'
           WHEN 'nat_translation'    THEN 'Equivalencia por traducción NAT observada en el FortiGate (transip/sessionid).'
           WHEN 'host_time_window'   THEN 'Solo mismo activo de origen y ventana temporal: NO demuestra la misma comunicación ni la misma amenaza.'
           ELSE NULL
       END AS limitaciones
FROM public.incident_relations r
CROSS JOIN LATERAL (VALUES (r.incident_id_a), (r.incident_id_b)) x(episodio)
LEFT JOIN LATERAL (
    SELECT a.decision, a.decision_scope, a.analyst, a.decided_at, a.reason
    FROM public.analyst_relation_decisions a
    WHERE a.incident_relation_id = r.id
    ORDER BY a.decided_at DESC, a.id DESC LIMIT 1
) d ON true
LEFT JOIN public.priority_v1_episode pe
    ON pe.incident_id = (CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END);

COMMENT ON VIEW portal.episodio_relaciones IS
    'Relaciones de cada episodio con otros, con nivel (contextual/técnica/corroboración), base, fundamento, límites, alcance de la última decisión, prioridad del otro episodio y si la corroboración es elegible (base técnica + otro lado IDS/TI>=P2). Desde 034.';

GRANT SELECT ON portal.episodio_relaciones TO pegaso_portal;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_reader') THEN
        GRANT SELECT ON portal.episodio_relaciones TO pegaso_reader;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_app') THEN
        GRANT EXECUTE ON FUNCTION public.pegaso_propose_relations_safe_v1(bigint) TO pegaso_app;
    END IF;
END $$;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('034', 'Integración multifuente: envoltura no bloqueante del proponedor y portal.episodio_relaciones con nivel, fundamento, límites y elegibilidad de corroboración.')
ON CONFLICT (version) DO NOTHING;

COMMIT;
