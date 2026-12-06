-- Foto de los nodos PUBLICADOS de Destination Discovery (base n8n). Solo lectura.
-- Una línea por nodo: workflow|nodo|md5(parámetros)|sha256(código normalizado)
-- código = jsCode o query; normalizado = sin \r y sin espacios/saltos finales.
SELECT w.id || '|' || (n ->> 'name') || '|' || md5((n -> 'parameters')::jsonb::text) || '|'
       || coalesce(encode(sha256(convert_to(
              rtrim(replace(coalesce(n -> 'parameters' ->> 'jsCode', n -> 'parameters' ->> 'query'),
                            E'\r\n', E'\n'), E' \n\t'), 'UTF8')), 'hex'), '-')
FROM workflow_entity w
JOIN workflow_history h ON h."versionId" = w."activeVersionId"
CROSS JOIN LATERAL json_array_elements(h.nodes) AS n
WHERE w.id = 'Nb6crWSJnhUQQ4g8'
ORDER BY 1;

SELECT w.id || '|__conexiones__|' || md5(h.connections::jsonb::text) || '|-'
FROM workflow_entity w
JOIN workflow_history h ON h."versionId" = w."activeVersionId"
WHERE w.id = 'Nb6crWSJnhUQQ4g8';
