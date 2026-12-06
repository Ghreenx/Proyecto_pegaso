-- =====================================================================
-- PEGASO 049 — Reversión. Restaura portal.episodio_relaciones a la
-- definición de 037 (la prioridad del otro episodio vuelve a la vista VIVA
-- public.priority_v1_episode). Idempotente.
-- Nota: con esto vuelve el riesgo de statement_timeout al abrir la ficha.
-- =====================================================================
BEGIN;

CREATE OR REPLACE VIEW portal.episodio_relaciones AS
SELECT x.episodio,
       r.id AS relacion,
       (CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END) AS otro_episodio,
       r.relation_type AS tipo, r.relation_status AS estado_sistema,
       COALESCE(d.decision, r.relation_status) AS estado, r.method AS metodo,
       d.analyst AS decidido_por, d.decided_at AS decidido_en, d.reason AS motivo, d.decision_scope AS alcance,
       r.link_class AS nivel, r.association_basis AS base, r.relation_reason AS fundamento, r.match_details AS detalle,
       pe.priority AS otro_prioridad,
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
LEFT JOIN public.priority_v1_episode pe
    ON pe.incident_id = (CASE WHEN x.episodio = r.incident_id_a THEN r.incident_id_b ELSE r.incident_id_a END);

GRANT SELECT ON portal.episodio_relaciones TO pegaso_portal;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pegaso_reader') THEN
        GRANT SELECT ON portal.episodio_relaciones TO pegaso_reader;
    END IF;
END $$;

DELETE FROM public.pegaso_schema_migrations WHERE version = '049';

COMMIT;
