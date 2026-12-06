-- =====================================================================
-- PEGASO 049 — portal.episodio_relaciones: prioridad del OTRO episodio
-- desde la versión GUARDADA (snapshot), no desde la vista viva.
--
-- Problema: la definición de 037 hace LEFT JOIN a public.priority_v1_episode,
-- que internamente usa "WITH pe AS MATERIALIZED (SELECT * FROM priority_v1_evidence)".
-- Eso MATERIALIZA la evaluación de TODOS los episodios (con C2..C6) en cada lectura.
-- Con la base ya grande, abrir la ficha de un episodio supera statement_timeout
-- (20 s en el portal) y devuelve 500. El listado no se ve afectado porque usa la
-- versión guardada.
--
-- Arreglo: tomar la prioridad del otro episodio de la última evaluación GUARDADA
-- (public.priority_assessment, policy_version 'v1'), con un lookup indexado por
-- incident_id (idx_priority_assessment_incident) y LIMIT 1. Es lo que ya usa el
-- resto del portal (priority_current_v1), así que además queda CONSISTENTE.
--
-- Se derivan level_num y families de la fila guardada, de forma equivalente a la
-- vista viva:
--   level_num = Pn -> n ; INDETERMINADO -> NULL  (P0 -> 0)
--   families  = familias presentes en 'reasons' (cada evidencia aporta su familia)
-- La columna 'corroboracion_posible' y 'otro_prioridad' conservan su significado.
--
-- ADITIVA y reversible (049_rollback.sql restaura la definición de 037).
-- Mismas columnas, mismo orden y tipos => CREATE OR REPLACE VIEW (sin DROP).
-- No toca el correlador, ni las reglas de prioridad, ni la vista viva.
-- Ejecutar con: psql -v ON_ERROR_STOP=1 -f 049_portal_relaciones_snapshot.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '037') THEN
        RAISE EXCEPTION '049 requiere la migración 037 (define portal.episodio_relaciones con nivel/base/elegibilidad)';
    END IF;
END $$;

CREATE OR REPLACE VIEW portal.episodio_relaciones AS
SELECT x.episodio,
       r.id AS relacion,
       (CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END) AS otro_episodio,
       r.relation_type AS tipo, r.relation_status AS estado_sistema,
       COALESCE(d.decision, r.relation_status) AS estado, r.method AS metodo,
       d.analyst AS decidido_por, d.decided_at AS decidido_en, d.reason AS motivo, d.decision_scope AS alcance,
       r.link_class AS nivel, r.association_basis AS base, r.relation_reason AS fundamento, r.match_details AS detalle,
       pe.priority AS otro_prioridad,
       -- Elegibilidad: relación técnica Y el otro episodio es IDS/TI >= P2 (alineado con C2 de 035).
       (r.link_class IN ('technical_correlation', 'security_corroboration')
        AND coalesce(pe.level_num, 0) >= 2
        AND ('ids' = ANY (coalesce(pe.families, ARRAY[]::text[])) OR 'ti' = ANY (coalesce(pe.families, ARRAY[]::text[])))
        AND 'behavior' <> ALL (coalesce(pe.families, ARRAY[]::text[]))) AS corroboracion_posible,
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
    WHERE a.incident_relation_id = r.id ORDER BY a.decided_at DESC, a.id DESC LIMIT 1
) d ON true
LEFT JOIN LATERAL (
    -- última evaluación GUARDADA del otro episodio (lookup indexado, instantáneo)
    SELECT s.priority AS priority,
           CASE WHEN s.priority = 'INDETERMINADO' THEN NULL ELSE substring(s.priority FROM 2)::int END AS level_num,
           COALESCE((SELECT array_agg(DISTINCT e ->> 'family')
                     FROM jsonb_array_elements(s.reasons) AS e
                     WHERE e ? 'family'), ARRAY[]::text[]) AS families
    FROM public.priority_assessment s
    WHERE s.incident_id = (CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END)
      AND s.policy_version = 'v1'
    ORDER BY s.assessed_at DESC, s.id DESC
    LIMIT 1
) pe ON true;

COMMENT ON VIEW portal.episodio_relaciones IS
    'Relaciones por episodio con nivel, base, fundamento, límites, alcance de la última decisión y prioridad del otro episodio. 049: la prioridad del otro episodio se toma de la evaluación GUARDADA (priority_assessment v1), no de la vista viva, para evitar recomputar toda la política por cada ficha (rendimiento) y quedar consistente con el resto del portal.';

GRANT SELECT ON portal.episodio_relaciones TO pegaso_portal;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_reader') THEN
        GRANT SELECT ON portal.episodio_relaciones TO pegaso_reader;
    END IF;
END $$;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('049', 'Portal: la prioridad del otro episodio en episodio_relaciones se lee del snapshot guardado (priority_assessment v1) en vez de la vista viva, para evitar el statement_timeout al abrir la ficha.')
ON CONFLICT (version) DO NOTHING;

COMMIT;
