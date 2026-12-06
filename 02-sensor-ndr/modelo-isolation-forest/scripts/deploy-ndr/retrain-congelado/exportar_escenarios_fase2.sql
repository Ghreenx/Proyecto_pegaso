-- PEGASO — Ventanas de los ESCENARIOS de la 2.ª fase (ataques inyectados), para el análisis de sensibilidad.
-- SOLO LECTURA. Exporta, por cada episodio inyectado (etiqueta synthetic), el host de origen y su rango de
-- tiempo en UTC. El análisis de sensibilidad (sensibilidad_iforest.py --scenarios) comprueba si esas ventanas
-- siguen marcadas como anómalas en cada combinación de parámetros.
-- Formato de salida (psql -At): una línea de cabecera y luego src_ip,start,end (UTC ISO). Mismo formato que
-- exportar_ventanas_prueba.sql, para que lo lea el mismo cargador del script.
SELECT 'src_ip,start,end';
SELECT host(i.primary_src_ip)
       || ',' || to_char(i.first_seen AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS+00:00')
       || ',' || to_char(i.last_seen  AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS+00:00')
FROM public.incidents i
JOIN public.incident_dataset_labels l ON l.incident_id = i.id
WHERE l.dataset_label = 'synthetic'
ORDER BY 1;
