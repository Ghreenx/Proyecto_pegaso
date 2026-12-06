-- PEGASO — Ventanas de pruebas conocidas a EXCLUIR del reentrenamiento congelado del Isolation Forest.
-- SOLO LECTURA. Exporta, por cada episodio marcado como prueba (disposición actividad_autorizada) o
-- sintético (etiqueta synthetic), el host de origen y su rango de tiempo en UTC. El entrenamiento descarta
-- las ventanas de 5 minutos de ese host dentro de ese rango (regla de exclusión documentada en metadata.json).
-- Formato de salida (psql -At): una línea de cabecera y luego src_ip,start,end (UTC ISO).
SELECT 'src_ip,start,end';
SELECT host(i.primary_src_ip)
       || ',' || to_char(i.first_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS+00:00')
       || ',' || to_char(i.last_seen  AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS+00:00')
FROM public.incidents i
LEFT JOIN public.priority_current_v1 c ON c.incident_id = i.id
LEFT JOIN public.incident_dataset_labels l ON l.incident_id = i.id
WHERE c.disposition = 'actividad_autorizada' OR l.dataset_label = 'synthetic'
ORDER BY 1;
