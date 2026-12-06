-- Estado de la caja fuerte (solo lectura). Una línea por dato: clave|valor...
BEGIN READ ONLY;
SELECT 'migracion_008|' || count(*) FROM public.pegaso_schema_migrations WHERE version = '008';
SELECT 'originales|' || retrieval_method || '|' || count(*) FROM public.evidence_original GROUP BY retrieval_method ORDER BY 1;
SELECT 'originales_total|' || count(*) || '|eventos=' || count(DISTINCT security_event_id) FROM public.evidence_original;
SELECT 'vinculados_total|' || count(DISTINCT security_event_id) FROM public.incident_events;
SELECT 'pendientes|' || retrieval_kind || '|' || count(*) || '|con_fallos=' || count(*) FILTER (WHERE failed_attempts > 0)
FROM public.evidence_pending_v1 GROUP BY retrieval_kind ORDER BY 1;
SELECT 'intentos|' || status || '|' || count(*) || '|eventos=' || count(DISTINCT security_event_id)
FROM public.evidence_retrieval_attempt GROUP BY status ORDER BY 1;
SELECT 'ultimo_original|' || coalesce(max(retrieved_at)::text, '-') || '|insertado=' || coalesce(max(id)::text, '-') FROM public.evidence_original;
ROLLBACK;
