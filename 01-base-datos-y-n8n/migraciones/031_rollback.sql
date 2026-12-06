-- Reversión de 031: vuelve eval.v_analisis a la definición de la 029 (solo formato 0.6 de Groq).
-- Deja eval.anonimizar y eval.v_analisis_anon (los usa el kit de exportación).
BEGIN;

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

DROP FUNCTION IF EXISTS eval.texto_lista(jsonb, text);
DELETE FROM public.pegaso_schema_migrations WHERE version = '031';

COMMIT;
