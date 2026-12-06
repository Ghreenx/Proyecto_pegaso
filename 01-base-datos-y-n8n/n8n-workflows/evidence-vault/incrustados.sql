-- PEGASO - Evidence Vault - "Store Embedded Discovery Records" (cada 5 min)
-- Discovery TI positivos (candidate) que llegan con el registro de archives.json
-- incrustado (provenance.archive_record, paso 2): se copia a la caja fuerte solo si
-- el sha256 del texto es exactamente provenance.archive_sha256, calculado en Wazuh
-- sobre los bytes de la línea. Si no coincide, se registra el fallo una sola vez.
WITH cand AS (
    SELECT v.security_event_id, se.ingested_at, se.raw_event->'provenance' AS p
    FROM public.evidence_pending_v1 v
    JOIN public.security_events se ON se.id = v.security_event_id
    WHERE v.retrieval_kind = 'embedded_archive'
), ok AS (
    SELECT *
    FROM cand
    WHERE pg_input_is_valid(p->>'archive_record', 'jsonb')
      AND encode(sha256(convert_to(p->>'archive_record', 'UTF8')), 'hex') = p->>'archive_sha256'
), stored AS (
    INSERT INTO public.evidence_original
        (security_event_id, origin_kind, origin_ref, source_location,
         document_text, document, document_sha256, retrieved_at, retrieved_by, retrieval_method)
    SELECT security_event_id, 'wazuh_archive', coalesce(p->>'archive_id', '-'),
           coalesce(p->>'archive_file', '-') || '#offset=' || coalesce(p->>'archive_offset', '-'),
           p->>'archive_record', (p->>'archive_record')::jsonb, p->>'archive_sha256',
           ingested_at, 'pegaso_destination_discovery@wazuh', 'discovery_embedded_v1'
    FROM ok
    ON CONFLICT (security_event_id, document_sha256) DO NOTHING
    RETURNING security_event_id
), mismatched AS (
    INSERT INTO public.evidence_retrieval_attempt (security_event_id, status, detail, attempted_by)
    SELECT c.security_event_id, 'error',
           jsonb_build_object('motivo', 'el registro incrustado no es JSON válido o su sha256 no es archive_sha256'),
           'pegaso_evidence_vault@n8n'
    FROM cand c
    WHERE NOT EXISTS (SELECT 1 FROM ok WHERE ok.security_event_id = c.security_event_id)
      AND NOT EXISTS (SELECT 1 FROM public.evidence_retrieval_attempt a WHERE a.security_event_id = c.security_event_id)
    RETURNING security_event_id
)
SELECT (SELECT count(*) FROM cand)       AS pending_embedded,
       (SELECT count(*) FROM stored)     AS stored,
       (SELECT count(*) FROM mismatched) AS mismatches_logged;
