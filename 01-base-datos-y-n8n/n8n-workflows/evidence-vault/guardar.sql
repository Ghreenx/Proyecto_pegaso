-- PEGASO - Evidence Vault - "Store Originals"
-- $1 = cuerpo JSON enviado por el copiador de Wazuh:
--   {"retriever": "...", "items": [{"security_event_id": n, "status": "ok"|"not_found"|"ambiguous"|"error",
--     "origin_ref": "<id de alerta>", "source_location": "<índice>/_doc/<_id>", "document_text": "<_source exacto>",
--     "retrieved_at": "<ISO>", "detail": {...}}]}
-- Solo se acepta un original si:
--   * el evento sigue pendiente y es una alerta de Wazuh;
--   * origin_ref es exactamente su wazuh_alert_id;
--   * el texto es JSON válido y su campo "id" es ese mismo id de alerta.
-- El sha256 lo calcula el trigger de evidence_original sobre el texto exacto.
WITH p AS (
    SELECT $1::jsonb AS b
), items AS (
    SELECT (x->>'security_event_id')::bigint AS security_event_id, x->>'status' AS status, x
    FROM p, jsonb_array_elements(coalesce(p.b->'items', '[]'::jsonb)) AS x
    WHERE x->>'security_event_id' ~ '^[0-9]+$'
), who AS (
    SELECT left(coalesce(nullif(b->>'retriever', ''), 'desconocido'), 100) AS retriever FROM p
), valid AS (
    SELECT i.*
    FROM items i
    JOIN public.evidence_pending_v1 v ON v.security_event_id = i.security_event_id
    WHERE v.retrieval_kind = 'wazuh_alert'
      AND (i.status IN ('not_found', 'ambiguous', 'error', 'unsupported')
           OR (i.status = 'ok'
               AND i.x->>'origin_ref' = v.wazuh_alert_id
               AND CASE WHEN pg_input_is_valid(i.x->>'document_text', 'jsonb')
                        THEN (i.x->>'document_text')::jsonb ->> 'id' = v.wazuh_alert_id
                        ELSE false END))
), stored AS (
    INSERT INTO public.evidence_original
        (security_event_id, origin_kind, origin_ref, source_location,
         document_text, document, document_sha256, retrieved_at, retrieved_by, retrieval_method)
    SELECT v.security_event_id, 'wazuh_alert', v.x->>'origin_ref', v.x->>'source_location',
           v.x->>'document_text', (v.x->>'document_text')::jsonb,
           encode(sha256(convert_to(v.x->>'document_text', 'UTF8')), 'hex'),
           CASE WHEN pg_input_is_valid(v.x->>'retrieved_at', 'timestamptz')
                THEN (v.x->>'retrieved_at')::timestamptz ELSE now() END,
           w.retriever, 'indexer_source_v1'
    FROM valid v, who w
    WHERE v.status = 'ok'
    ON CONFLICT (security_event_id, document_sha256) DO NOTHING
    RETURNING security_event_id
), failed AS (
    INSERT INTO public.evidence_retrieval_attempt (security_event_id, status, detail, attempted_by)
    SELECT v.security_event_id, v.status,
           CASE WHEN jsonb_typeof(v.x->'detail') = 'object' THEN v.x->'detail' ELSE '{}'::jsonb END,
           w.retriever
    FROM valid v, who w
    WHERE v.status IN ('not_found', 'ambiguous', 'error', 'unsupported')
    RETURNING security_event_id
)
SELECT (SELECT count(*) FROM items)   AS received,
       (SELECT count(*) FROM valid)   AS accepted,
       (SELECT count(*) FROM stored)  AS stored,
       (SELECT count(*) FROM failed)  AS failures_logged;
