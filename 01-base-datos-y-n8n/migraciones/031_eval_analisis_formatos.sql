-- =====================================================================
-- PEGASO 031 — El análisis de la IA en las exportaciones de la evaluación: los dos formatos y solo texto
--
-- PROBLEMA (encontrado el 2026-11-13): eval.v_analisis (029) leía solo el formato pegaso-ai-0.6 de Groq
-- (claves en español). Los episodios P0/P1 los analiza el modelo local con el formato pegaso-ai-0.5
-- (summary, assessment, priority_explanation, verification, recommended_actions, limitations, confidence),
-- así que en las exportaciones su análisis salía VACÍO (p. ej. 12 de 18 en analisis_muestra.csv y 266 de 270
-- en J1_triaje_con_analisis.csv del 12-nov). Además, en el formato 0.6 «hipotesis», «que_revisar» y
-- «cronologia» son listas de objetos y salían como JSON crudo.
--
-- ARREGLO (aditivo; mismas columnas, mismos tipos y mismo orden, así que las exportaciones no cambian):
--   * eval.texto_lista(): lista de objetos -> lista de textos legibles («Maliciosa: ...»,
--     «Portal · este episodio: ...», «10:01 · ...»).
--   * eval.v_analisis: lee los dos formatos. Para el formato local, el resumen junta summary y assessment;
--     verification -> que_revisar, recommended_actions -> acciones, limitations -> falta_informacion, y la
--     confianza low/medium/high -> baja/media/alta. Sigue sin identidad del modelo.
--   * eval.anonimizar y eval.v_analisis_anon: se (re)crean igual que en anonimizar.sql / 030, para que las
--     exportaciones funcionen aunque no se hubieran aplicado.
--
-- No toca datos ni nada de producción (solo vistas y funciones del esquema eval). Idempotente.
-- Reversión: 031_rollback.sql
-- =====================================================================

BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '029') THEN
        RAISE EXCEPTION '031 requiere la migración 029 (esquema eval)';
    END IF;
END $$;

-- Lista JSON (de objetos o de textos) -> lista JSON de textos legibles. NULL si no es una lista.
CREATE OR REPLACE FUNCTION eval.texto_lista(v jsonb, tipo text) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
    SELECT CASE WHEN v IS NULL OR jsonb_typeof(v) <> 'array' THEN NULL ELSE (
        SELECT coalesce(jsonb_agg(to_jsonb(t) ORDER BY ord), '[]'::jsonb)
        FROM (
            SELECT e.ord, CASE
                WHEN jsonb_typeof(e.x) = 'string' THEN e.x #>> '{}'
                WHEN jsonb_typeof(e.x) <> 'object' THEN e.x::text
                WHEN tipo = 'hipotesis' THEN
                    CASE e.x ->> 'tipo' WHEN 'maliciosa' THEN 'Maliciosa' WHEN 'benigna' THEN 'Benigna'
                         ELSE coalesce(initcap(e.x ->> 'tipo'), 'Hipótesis') END
                    || ': ' || coalesce(e.x ->> 'explicacion', '')
                WHEN tipo = 'que_revisar' THEN
                    coalesce(CASE e.x ->> 'donde'
                                 WHEN 'portal_descubrir' THEN 'Portal · Descubrir eventos'
                                 WHEN 'portal_episodio' THEN 'Portal · este episodio'
                                 WHEN 'fortigate' THEN 'FortiGate'
                                 WHEN 'equipo' THEN 'Equipo afectado'
                                 WHEN 'wazuh' THEN 'Wazuh'
                                 WHEN 'inteligencia_amenazas' THEN 'Inteligencia de amenazas'
                                 WHEN 'otro' THEN 'Otro'
                                 ELSE e.x ->> 'donde' END || ': ', '')
                    || coalesce(e.x ->> 'que', '')
                WHEN tipo = 'cronologia' THEN concat_ws(' · ', e.x ->> 'hora', e.x ->> 'hecho')
                ELSE e.x::text
            END AS t
            FROM jsonb_array_elements(v) WITH ORDINALITY AS e(x, ord)
        ) s
        WHERE t IS NOT NULL AND btrim(t) <> '')
    END
$$;
COMMENT ON FUNCTION eval.texto_lista(jsonb, text) IS
    'Convierte una lista JSON de objetos del análisis de la IA (hipotesis, que_revisar, cronologia) en una lista de textos legibles.';

-- Último análisis completado de cada episodio, en los DOS formatos, sin identidad del modelo.
CREATE OR REPLACE VIEW eval.v_analisis AS
SELECT DISTINCT ON (j.incident_id)
       j.incident_id                                                          AS episodio,
       coalesce(x.a ->> 'resumen',
                nullif(concat_ws(' ', x.a ->> 'summary', x.a ->> 'assessment'), ''))      AS resumen,
       coalesce(x.a ->> 'por_que_esta_prioridad', x.a ->> 'priority_explanation')        AS por_que_esta_prioridad,
       eval.texto_lista(x.a -> 'cronologia', 'cronologia')                               AS cronologia,
       eval.texto_lista(x.a -> 'hipotesis', 'hipotesis')                                 AS hipotesis,
       coalesce(eval.texto_lista(x.a -> 'que_revisar', 'que_revisar'),
                eval.texto_lista(x.a -> 'verification', 'verification'))                 AS que_revisar,
       coalesce(eval.texto_lista(x.a -> 'acciones_recomendadas', 'acciones'),
                eval.texto_lista(x.a -> 'recommended_actions', 'acciones'))              AS acciones_recomendadas,
       x.a -> 'tecnica_attack'                                                           AS tecnica_attack,
       coalesce(eval.texto_lista(x.a -> 'falta_informacion', 'falta'),
                eval.texto_lista(x.a -> 'limitations', 'falta'))                         AS falta_informacion,
       CASE coalesce(x.a ->> 'confianza', x.a ->> 'confidence')
            WHEN 'low' THEN 'baja' WHEN 'medium' THEN 'media' WHEN 'high' THEN 'alta'
            ELSE coalesce(x.a ->> 'confianza', x.a ->> 'confidence') END                 AS confianza,
       x.a -> 'casos_citados'                                                            AS casos_citados
FROM public.pegaso_ai_jobs j
CROSS JOIN LATERAL (SELECT j.analysis_result -> 'analysis' AS a) x
WHERE j.status = 'completed'
  AND j.analysis_result #> '{analysis}' IS NOT NULL
ORDER BY j.incident_id, j.finished_at DESC NULLS LAST, j.id DESC;
COMMENT ON VIEW eval.v_analisis IS
    'Último análisis completado de cada episodio, en los dos formatos (0.6 Groq y 0.5 local), solo texto y SIN identidad del modelo.';

-- Anonimizador (igual que en deploy/eval/exportar/anonimizar.sql y en la 030).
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
            NULL;
        END;
    END LOOP;
    RETURN r;
END $$;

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

GRANT EXECUTE ON FUNCTION eval.texto_lista(jsonb, text), eval.anonimizar(text) TO pegaso_reader;
GRANT SELECT ON eval.v_analisis, eval.v_analisis_anon TO pegaso_reader;

INSERT INTO public.pegaso_schema_migrations (version, description)
VALUES ('031', 'Exportaciones de la evaluación: análisis de la IA en los dos formatos (0.6 Groq y 0.5 local) y solo texto')
ON CONFLICT (version) DO NOTHING;

COMMIT;

-- Comprobación: cuántos análisis quedan con el resumen vacío (debe ser 0 o casi 0).
SELECT count(*) AS analisis, count(*) FILTER (WHERE resumen IS NULL OR btrim(resumen) = '') AS resumen_vacio
FROM eval.v_analisis;
