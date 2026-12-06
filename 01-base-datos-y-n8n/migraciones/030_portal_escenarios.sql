-- =====================================================================
-- PEGASO 030 — Informes de escenarios de prueba en el portal (Fase 5)
--
-- Requiere 028 (eval_scenario_windows) y 029 (esquema eval). Aditiva: crea vistas
-- nuevas en el esquema portal y da permisos de LECTURA; no cambia datos, ni la
-- política de prioridad, ni el pipeline. Es capa de presentación (manifiesto §6).
--
--   portal.escenarios           una fila por EJECUCIÓN de escenario (ventanas con el
--                               mismo escenario y la misma ventana = una ejecución, con
--                               una o varias estaciones). Métricas idénticas al extractor
--                               deploy/eval/escenarios/extraer.sql: eventos por fuente,
--                               detectada, completitud, pureza, fragmentación, episodio
--                               principal y su prioridad; más tiempos (primer evento,
--                               primer episodio creado, análisis de IA terminado).
--   portal.escenario_episodios  episodios que contienen como evidencia base eventos de
--                               cada ejecución.
--   portal.analisis_anon        análisis de la IA sin identidad del modelo y con las IP
--                               internas sustituidas por su seudónimo.
--
-- SIN IP INTERNAS: las estaciones y los equipos salen seudonimizados (eval.seudo) y los
-- textos pasan por eval.anonimizar. El informe se puede usar en la tesis.
--
-- Idempotente. Reversión: 030_rollback.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '028') THEN
        RAISE EXCEPTION '030 requiere la migración 028 (eval_scenario_windows)';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '029') THEN
        RAISE EXCEPTION '030 requiere la migración 029 (esquema eval)';
    END IF;
END $$;

-- ---------------------------------------------------------------------
-- 1. Anonimizar IP internas dentro de textos (misma definición que
--    deploy/eval/exportar/anonimizar.sql; CREATE OR REPLACE, así no importa si
--    ya se aplicó aquel archivo).
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION eval.anonimizar(t text) RETURNS text
LANGUAGE plpgsql STABLE AS $$
DECLARE
    m text;
    r text := t;
BEGIN
    IF t IS NULL THEN
        RETURN NULL;
    END IF;
    FOR m IN
        SELECT DISTINCT x[1]
        FROM regexp_matches(t, '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', 'g') AS x
    LOOP
        BEGIN
            IF eval.es_interna(m::inet) THEN
                r := regexp_replace(r,
                                    '(?<![0-9.])' || replace(m, '.', '\.') || '(?![0-9])',
                                    eval.seudo(m::inet), 'g');
            END IF;
        EXCEPTION WHEN others THEN
            NULL;  -- no es una IP válida: se deja como está
        END;
    END LOOP;
    RETURN r;
END $$;
COMMENT ON FUNCTION eval.anonimizar(text) IS
    'Sustituye cada IP interna (RFC1918) de un texto por su seudónimo (o "interna"); deja las públicas.';

CREATE OR REPLACE VIEW eval.v_analisis_anon AS
SELECT episodio,
       eval.anonimizar(resumen)                             AS resumen,
       eval.anonimizar(por_que_esta_prioridad)              AS por_que_esta_prioridad,
       eval.anonimizar(cronologia::text)::jsonb             AS cronologia,
       eval.anonimizar(hipotesis::text)::jsonb              AS hipotesis,
       eval.anonimizar(que_revisar::text)::jsonb            AS que_revisar,
       eval.anonimizar(acciones_recomendadas::text)::jsonb  AS acciones_recomendadas,
       eval.anonimizar(tecnica_attack::text)::jsonb         AS tecnica_attack,
       eval.anonimizar(falta_informacion::text)::jsonb      AS falta_informacion,
       confianza,
       casos_citados
FROM eval.v_analisis;

-- ---------------------------------------------------------------------
-- 2. Ejecuciones de escenario con sus métricas (lógica del extractor)
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW portal.escenarios AS
WITH ejecuciones AS (
    SELECT min(w.id)                         AS escenario_id,
           w.scenario                        AS escenario,
           w.from_ts, w.to_ts,
           array_agg(DISTINCT w.station_ip)  AS origenes,
           string_agg(DISTINCT w.note, ' / ') AS nota
    FROM public.eval_scenario_windows w
    GROUP BY w.scenario, w.from_ts, w.to_ts
)
SELECT x.escenario_id, x.escenario, x.nota,
       x.from_ts AS desde, x.to_ts AS hasta,
       (SELECT string_agg(eval.seudo(o), ', ' ORDER BY eval.seudo(o)) FROM unnest(x.origenes) o) AS estaciones,
       m.eventos_ejecucion, m.fortigate, m.suricata, m.zeek, m.isolation_forest, m.otras,
       m.primer_evento, m.ultimo_evento,
       (m.fragmentacion > 0)                                   AS detectada,
       CASE WHEN m.eventos_ejecucion > 0
            THEN round(m.eventos_en_episodios::numeric / m.eventos_ejecucion, 3) END AS completitud,
       CASE WHEN m.total_base_principal > 0
            THEN round(m.eventos_principal::numeric / m.total_base_principal, 3) END AS pureza,
       m.fragmentacion, m.eventos_en_episodios,
       m.episodio_principal, pc.priority AS nivel_principal,
       m.origenes_detectados, m.origenes_total,
       CASE WHEN m.origenes_total > 0
            THEN round(m.origenes_detectados::numeric / m.origenes_total, 3) END AS proporcion_origenes_detectados,
       m.primer_episodio_creado, m.analisis_ia_terminado
FROM ejecuciones x
LEFT JOIN LATERAL (
    WITH ej AS (
        SELECT se.id, se.source_product, se.src_ip, se.event_time
        FROM public.security_events se
        WHERE se.src_ip = ANY (x.origenes)
          AND se.event_time >= x.from_ts AND se.event_time <= x.to_ts
    ), ej_base AS (
        SELECT DISTINCT e.id, e.src_ip, ie.incident_id
        FROM ej e
        JOIN public.incident_events ie ON ie.security_event_id = e.id
         AND coalesce(ie.evidence_role,
                      CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) = 'base'
    ), principal AS (
        SELECT incident_id, count(*) AS n
        FROM ej_base GROUP BY incident_id ORDER BY n DESC, incident_id LIMIT 1
    ), tot AS (
        SELECT count(*) AS n
        FROM public.incident_events ie
        JOIN principal p ON p.incident_id = ie.incident_id
        WHERE coalesce(ie.evidence_role,
                       CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) = 'base'
    )
    SELECT
        (SELECT count(*) FROM ej)                                          AS eventos_ejecucion,
        (SELECT count(*) FROM ej WHERE source_product = 'FortiGate')        AS fortigate,
        (SELECT count(*) FROM ej WHERE source_product = 'Suricata')         AS suricata,
        (SELECT count(*) FROM ej WHERE source_product = 'Zeek')             AS zeek,
        (SELECT count(*) FROM ej WHERE source_product = 'Isolation Forest') AS isolation_forest,
        (SELECT count(*) FROM ej
          WHERE coalesce(source_product, '') NOT IN ('FortiGate', 'Suricata', 'Zeek', 'Isolation Forest')) AS otras,
        (SELECT min(event_time) FROM ej)                                    AS primer_evento,
        (SELECT max(event_time) FROM ej)                                    AS ultimo_evento,
        (SELECT count(DISTINCT id) FROM ej_base)                           AS eventos_en_episodios,
        (SELECT count(DISTINCT incident_id) FROM ej_base)                  AS fragmentacion,
        (SELECT incident_id FROM principal)                                AS episodio_principal,
        (SELECT n FROM principal)                                          AS eventos_principal,
        (SELECT n FROM tot)                                                AS total_base_principal,
        (SELECT count(DISTINCT src_ip) FROM ej_base)                       AS origenes_detectados,
        coalesce(array_length(x.origenes, 1), 0)                           AS origenes_total,
        (SELECT min(i.created_at) FROM public.incidents i
          WHERE i.id IN (SELECT incident_id FROM ej_base))                 AS primer_episodio_creado,
        (SELECT min(j.finished_at) FROM public.pegaso_ai_jobs j
          WHERE j.incident_id = (SELECT incident_id FROM principal)
            AND j.status = 'completed')                                    AS analisis_ia_terminado
) m ON true
LEFT JOIN public.priority_current_v1 pc ON pc.incident_id = m.episodio_principal;
COMMENT ON VIEW portal.escenarios IS
    'Una fila por ejecución de escenario de prueba, con las métricas del extractor (detectada, completitud, pureza, fragmentación) y tiempos. Estaciones seudonimizadas.';

-- ---------------------------------------------------------------------
-- 3. Episodios de cada ejecución
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW portal.escenario_episodios AS
WITH ejecuciones AS (
    SELECT min(w.id) AS escenario_id, w.from_ts, w.to_ts,
           array_agg(DISTINCT w.station_ip) AS origenes
    FROM public.eval_scenario_windows w
    GROUP BY w.scenario, w.from_ts, w.to_ts
), por_episodio AS (
    SELECT x.escenario_id, ie.incident_id, count(DISTINCT se.id) AS eventos_ejecucion
    FROM ejecuciones x
    JOIN public.security_events se
      ON se.src_ip = ANY (x.origenes)
     AND se.event_time >= x.from_ts AND se.event_time <= x.to_ts
    JOIN public.incident_events ie
      ON ie.security_event_id = se.id
     AND coalesce(ie.evidence_role,
                  CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) = 'base'
    GROUP BY x.escenario_id, ie.incident_id
)
SELECT p.escenario_id, p.incident_id AS episodio, p.eventos_ejecucion,
       eval.seudo(i.primary_src_ip)                AS equipo,
       eval.anonimizar(i.summary)                  AS resumen,
       i.first_seen AS primero, i.last_seen AS ultimo, i.created_at AS creado,
       pc.priority                                 AS prioridad,
       (SELECT string_agg(DISTINCT r ->> 'rule', ',' ORDER BY r ->> 'rule')
          FROM jsonb_array_elements(pc.reasons) r)  AS reglas,
       e.n_base                                    AS evidencias_base,
       e.familias                                  AS fuentes,
       eval.anonimizar(e.firmas)                   AS firmas,
       e.puertos_destino
FROM por_episodio p
JOIN public.incidents i ON i.id = p.incident_id
LEFT JOIN public.priority_current_v1 pc ON pc.incident_id = p.incident_id
LEFT JOIN eval.v_episodios e ON e.episodio = p.incident_id;
COMMENT ON VIEW portal.escenario_episodios IS
    'Episodios con evidencia base de cada ejecución de escenario; equipo seudonimizado y textos sin IP internas.';

-- ---------------------------------------------------------------------
-- 4. Análisis de la IA sin identidad del modelo y sin IP internas
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW portal.analisis_anon AS
SELECT * FROM eval.v_analisis_anon;
COMMENT ON VIEW portal.analisis_anon IS
    'Último análisis de la IA de cada episodio, sin identidad del modelo y con IP internas seudonimizadas (para informes).';

-- ---------------------------------------------------------------------
-- 5. Permisos de LECTURA. Las funciones de las vistas se ejecutan con los permisos
--    de quien consulta, por eso el portal necesita usar eval.seudo/anonimizar.
-- ---------------------------------------------------------------------
GRANT USAGE ON SCHEMA eval TO pegaso_portal;
GRANT SELECT ON eval.pseudonimos TO pegaso_portal;
GRANT EXECUTE ON FUNCTION eval.es_interna(inet), eval.seudo(inet), eval.anonimizar(text) TO pegaso_portal, pegaso_reader;
GRANT SELECT ON portal.escenarios, portal.escenario_episodios, portal.analisis_anon TO pegaso_portal, pegaso_reader;
GRANT SELECT ON eval.v_analisis_anon TO pegaso_reader;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('030', 'Portal: informes de escenarios de prueba (vistas portal.escenarios, escenario_episodios, analisis_anon; sin IP internas)')
ON CONFLICT (version) DO NOTHING;

COMMIT;
