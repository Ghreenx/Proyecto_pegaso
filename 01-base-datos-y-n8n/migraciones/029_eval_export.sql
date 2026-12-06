-- =====================================================================
-- PEGASO 029 — Exportación de la evaluación (Fase 5, punto 3 del tutor)
--
-- Requiere 028 (eval_scenario_windows). Aditiva: crea un esquema nuevo
-- `eval` y objetos nuevos; NO modifica ni reemplaza nada de producción.
--
-- Prepara las exportaciones para los expertos y para el seguimiento diario:
--   * eval.es_interna / eval.seudo / eval.pseudonimos: seudónimos estables
--     para las DIRECCIONES INTERNAS (RFC1918). Las direcciones públicas se
--     muestran tal cual (son observables, no datos internos).
--   * eval.poblar_pseudonimos(): asigna un seudónimo estable a cada IP interna
--     conocida (episodios + inventario). Reutilizable (solo añade los nuevos).
--   * eval.v_episodios: una fila por episodio con el equipo SEUDONIMIZADO, el
--     TIPO y la CRITICIDAD del activo, un resumen de la evidencia, si cae en
--     una ventana de escenario y si tiene análisis. NO expone IP internas.
--   * eval.v_analisis: el análisis del modelo SIN IDENTIDAD DEL MODELO
--     (sin model_name ni analysis_version; solo el contenido del análisis).
--   * eval.muestra_estratificada: registro de las muestras (semilla + episodios).
--
-- El muestreo estratificado y las exportaciones a CSV las hace el kit
-- deploy/eval/exportar/ (lee estas vistas). Idempotente. Reversión: 029_rollback.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '028') THEN
        RAISE EXCEPTION '029 requiere la migración 028 (eval_scenario_windows)';
    END IF;
END $$;

CREATE SCHEMA IF NOT EXISTS eval;
COMMENT ON SCHEMA eval IS 'PEGASO: objetos de la evaluación de Fase 5 (exportaciones y muestreo). Separado de producción y del portal.';

-- ---------------------------------------------------------------------
-- 1. Direcciones internas y seudónimos estables
-- ---------------------------------------------------------------------
CREATE OR REPLACE FUNCTION eval.es_interna(p_ip inet) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
    SELECT p_ip IS NOT NULL AND (
        p_ip << inet '10.0.0.0/8'     OR
        p_ip << inet '172.16.0.0/12'  OR
        p_ip << inet '192.168.0.0/16'
    );
$$;
COMMENT ON FUNCTION eval.es_interna(inet) IS 'Verdadero si la IP es de un rango privado (RFC1918): se considera interna.';

CREATE TABLE IF NOT EXISTS eval.pseudonimos (
    ip          inet PRIMARY KEY,
    clase       text NOT NULL,                 -- prefijo: SRV / EQ / INT
    seudonimo   text NOT NULL UNIQUE,          -- p. ej. SRV-01, EQ-03, INT-07
    asignado_en timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE eval.pseudonimos IS
    'Seudónimo estable de cada dirección INTERNA. El mapa queda aquí (no en los CSV): los expertos ven solo el seudónimo.';

-- Asigna un seudónimo estable a cada IP interna conocida que aún no lo tenga.
-- La clase (prefijo) sale del tipo de activo del inventario; sin inventario -> INT.
-- La numeración continúa a partir del máximo existente por prefijo, así que es
-- estable entre ejecuciones y entre días.
CREATE OR REPLACE FUNCTION eval.poblar_pseudonimos() RETURNS integer
LANGUAGE plpgsql AS $$
DECLARE n integer;
BEGIN
    WITH ips AS (
        SELECT i.primary_src_ip AS ip FROM public.incidents i WHERE i.primary_src_ip IS NOT NULL
        UNION
        SELECT a.ip_address FROM public.asset_inventory a WHERE a.active
    ), internas AS (
        SELECT DISTINCT ip FROM ips WHERE eval.es_interna(ip)
    ), con_clase AS (
        SELECT x.ip,
               CASE
                   WHEN a.asset_type ILIKE 'serv%'   OR a.asset_type ILIKE '%server%'       THEN 'SRV'
                   WHEN a.asset_type ILIKE '%estaci%' OR a.asset_type ILIKE '%workstation%'
                     OR a.asset_type ILIKE '%laptop%' OR a.asset_type ILIKE '%escritorio%'
                     OR a.asset_type ILIKE '%pc%'                                            THEN 'EQ'
                   ELSE 'INT'
               END AS prefijo
        FROM internas x
        LEFT JOIN public.asset_inventory a ON a.ip_address = x.ip AND a.active
    ), nuevas AS (
        SELECT c.ip, c.prefijo
        FROM con_clase c
        LEFT JOIN eval.pseudonimos p ON p.ip = c.ip
        WHERE p.ip IS NULL
    ), base AS (
        SELECT split_part(seudonimo, '-', 1) AS prefijo,
               max(split_part(seudonimo, '-', 2)::int) AS maxn
        FROM eval.pseudonimos GROUP BY 1
    ), asignadas AS (
        SELECT n.ip, n.prefijo,
               n.prefijo || '-' || lpad(
                   (coalesce(b.maxn, 0)
                    + row_number() OVER (PARTITION BY n.prefijo ORDER BY n.ip))::text, 2, '0') AS seudonimo
        FROM nuevas n LEFT JOIN base b ON b.prefijo = n.prefijo
    )
    INSERT INTO eval.pseudonimos (ip, clase, seudonimo)
    SELECT ip, prefijo, seudonimo FROM asignadas
    ON CONFLICT (ip) DO NOTHING;
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;
COMMENT ON FUNCTION eval.poblar_pseudonimos() IS
    'Asigna seudónimo estable a cada IP interna conocida sin seudónimo. Devuelve cuántas añadió. Reutilizable.';

-- Seudónimo de una IP: interna con seudónimo -> su seudónimo; interna sin
-- seudónimo todavía -> "interna" (no se filtra ninguna IP interna); pública -> tal cual.
CREATE OR REPLACE FUNCTION eval.seudo(p_ip inet) RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT CASE
        WHEN p_ip IS NULL THEN NULL
        WHEN eval.es_interna(p_ip) THEN coalesce(
            (SELECT s.seudonimo FROM eval.pseudonimos s WHERE s.ip = p_ip), 'interna')
        ELSE host(p_ip)
    END;
$$;
COMMENT ON FUNCTION eval.seudo(inet) IS
    'Seudónimo de una dirección: interna -> seudónimo estable (o "interna"); pública -> se muestra tal cual.';

-- ---------------------------------------------------------------------
-- 2. Episodios para exportar (seudonimizados, con tipo y criticidad de activo)
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW eval.v_episodios AS
SELECT i.id                                   AS episodio,
       eval.seudo(i.primary_src_ip)           AS equipo,
       a.asset_type                           AS tipo_activo,
       coalesce(a.criticality, 'desconocida') AS criticidad_activo,
       c.priority                             AS prioridad,
       CASE c.priority WHEN 'P4' THEN 4 WHEN 'P3' THEN 3 WHEN 'P2' THEN 2
                       WHEN 'P1' THEN 1 WHEN 'P0' THEN 0 ELSE -1 END AS nivel,
       c.evaluation_status                    AS estado_evaluacion,
       c.disposition                          AS disposicion,
       i.first_seen                           AS primero,
       i.last_seen                            AS ultimo,
       (i.last_seen AT TIME ZONE 'America/Guayaquil')::date AS dia_local,
       EXISTS (
           SELECT 1 FROM public.eval_scenario_windows w
           WHERE w.station_ip = i.primary_src_ip
             AND i.first_seen IS NOT NULL AND i.last_seen IS NOT NULL
             AND i.first_seen <= w.to_ts AND i.last_seen >= w.from_ts
       )                                      AS es_escenario,
       ev.n_eventos, ev.n_base, ev.familias, ev.firmas, ev.categorias, ev.puertos_destino,
       EXISTS (SELECT 1 FROM public.pegaso_ai_jobs j
               WHERE j.incident_id = i.id AND j.status = 'completed') AS tiene_analisis
FROM public.incidents i
LEFT JOIN public.priority_current_v1 c ON c.incident_id = i.id
LEFT JOIN LATERAL (
    SELECT x.asset_type, x.criticality
    FROM public.asset_inventory x
    WHERE x.ip_address = i.primary_src_ip AND x.active
    ORDER BY x.updated_at DESC, x.id DESC LIMIT 1
) a ON true
LEFT JOIN LATERAL (
    SELECT count(*)                                   AS n_eventos,
           count(*) FILTER (WHERE papel = 'base')     AS n_base,
           string_agg(DISTINCT CASE WHEN papel = 'base' THEN famcat    END, ',')   AS familias,
           string_agg(DISTINCT CASE WHEN papel = 'base' THEN firma     END, ' | ') AS firmas,
           string_agg(DISTINCT CASE WHEN papel = 'base' THEN categoria END, ',')   AS categorias,
           string_agg(DISTINCT CASE WHEN papel = 'base' THEN puerto    END, ',')   AS puertos_destino
    FROM (
        SELECT coalesce(ie.evidence_role,
                        CASE WHEN ie.relation_type = 'candidate' THEN 'base' ELSE 'context' END) AS papel,
               CASE WHEN se.event_class = 'behavioral_anomaly'     THEN 'behavior'
                    WHEN se.source_product = 'Suricata'            THEN 'ids'
                    WHEN se.source_product = 'Destination Discovery' THEN 'ti'
                    ELSE 'otra' END                                AS famcat,
               se.detection_signature                             AS firma,
               se.detection_category                              AS categoria,
               se.dst_port::text                                  AS puerto
        FROM public.incident_events ie
        JOIN public.security_events se ON se.id = ie.security_event_id
        WHERE ie.incident_id = i.id
    ) z
) ev ON true;
COMMENT ON VIEW eval.v_episodios IS
    'Un episodio por fila para exportar: equipo seudonimizado, tipo y criticidad del activo, resumen de evidencia (familias, firmas, categorías, puertos), si es de escenario y si tiene análisis. No expone IP internas.';

-- ---------------------------------------------------------------------
-- 3. Análisis del modelo SIN IDENTIDAD DEL MODELO
-- ---------------------------------------------------------------------
CREATE OR REPLACE VIEW eval.v_analisis AS
SELECT DISTINCT ON (j.incident_id)
       j.incident_id                                       AS episodio,
       j.analysis_result #>> '{analysis,resumen}'                AS resumen,
       j.analysis_result #>> '{analysis,por_que_esta_prioridad}' AS por_que_esta_prioridad,
       j.analysis_result #>  '{analysis,cronologia}'            AS cronologia,
       j.analysis_result #>  '{analysis,hipotesis}'             AS hipotesis,
       j.analysis_result #>  '{analysis,que_revisar}'           AS que_revisar,
       j.analysis_result #>  '{analysis,acciones_recomendadas}' AS acciones_recomendadas,
       j.analysis_result #>  '{analysis,tecnica_attack}'        AS tecnica_attack,
       j.analysis_result #>  '{analysis,falta_informacion}'     AS falta_informacion,
       j.analysis_result #>> '{analysis,confianza}'             AS confianza,
       j.analysis_result #>  '{analysis,casos_citados}'         AS casos_citados
FROM public.pegaso_ai_jobs j
WHERE j.status = 'completed'
  AND j.analysis_result #> '{analysis}' IS NOT NULL
ORDER BY j.incident_id, j.finished_at DESC NULLS LAST, j.id DESC;
COMMENT ON VIEW eval.v_analisis IS
    'Último análisis completado de cada episodio, SIN identidad del modelo (sin model_name ni analysis_version): solo el contenido del análisis.';

-- ---------------------------------------------------------------------
-- 4. Registro de las muestras estratificadas (semilla + episodios)
-- ---------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS eval.muestra_estratificada (
    corrida    text NOT NULL,                 -- etiqueta de la ejecución (fecha/hora)
    semilla    double precision NOT NULL,     -- semilla registrada (setseed)
    nivel      text NOT NULL,                 -- P0..P4 / INDETERMINADO
    episodio   bigint NOT NULL REFERENCES public.incidents (id) ON DELETE CASCADE,
    orden      integer NOT NULL,              -- orden dentro del nivel (1..8)
    creada_en  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (corrida, episodio)
);
COMMENT ON TABLE eval.muestra_estratificada IS
    'Registro reproducible de cada muestra estratificada: semilla, nivel, episodios elegidos y su orden. Hasta 8 por nivel.';

-- ---------------------------------------------------------------------
-- 5. Permisos (solo lectura para el lector; el kit de exportación corre como superusuario)
-- ---------------------------------------------------------------------
GRANT USAGE ON SCHEMA eval TO pegaso_reader;
GRANT SELECT ON eval.pseudonimos, eval.v_episodios, eval.v_analisis, eval.muestra_estratificada TO pegaso_reader;
GRANT EXECUTE ON FUNCTION eval.es_interna(inet), eval.seudo(inet) TO pegaso_reader;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('029', 'Exportación de la evaluación: esquema eval, seudónimos de IP internas, vistas de episodios y de análisis sin identidad del modelo, registro de muestras')
ON CONFLICT (version) DO NOTHING;

COMMIT;
