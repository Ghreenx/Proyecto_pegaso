-- Rescate Discovery, paso 3: validación e inserción en evidence_original.
-- Solo se insertan los candidatos en estado "ok" que, comprobado aquí otra vez:
--   * son Destination Discovery candidate en security_events;
--   * el sha256 del texto recibido es el calculado en Wazuh sobre los bytes de la línea;
--   * el registro tiene la misma hora exacta (event.time) y la misma sesión del FortiGate.
-- La inserción se hace con el rol pegaso_evidence_writer (solo INSERT en evidence_original).

SELECT 'recibidos|' || count(*) FILTER (WHERE doc->>'tipo' = 'candidato')
       || '|ok=' || count(*) FILTER (WHERE doc->>'estado' = 'ok')
       || '|archivos=' || count(*) FILTER (WHERE doc->>'tipo' = 'archivo')
       || '|archivos_igual_sum=' || count(*) FILTER (WHERE doc->>'tipo' = 'archivo' AND (doc->>'matches_sum')::boolean)
FROM rescate;

CREATE TEMP TABLE rescate_ok ON COMMIT DROP AS
SELECT (r.doc->>'security_event_id')::bigint      AS security_event_id,
       r.doc->>'record_text'                       AS record_text,
       r.doc->>'archive_sha256'                    AS sha,
       r.doc->>'archive_file'                      AS archive_file,
       (r.doc->>'archive_offset')::bigint          AS archive_offset,
       r.doc->>'archive_id'                        AS archive_id,
       (r.doc->>'escaneado_en')::timestamptz       AS escaneado_en
FROM rescate r
JOIN public.security_events se ON se.id = (r.doc->>'security_event_id')::bigint
WHERE r.doc->>'tipo' = 'candidato'
  AND r.doc->>'estado' = 'ok'
  AND se.route = 'candidate'
  AND se.raw_event #>> '{provenance,source_module}' = 'pegaso_destination_discovery'
  AND encode(sha256(convert_to(r.doc->>'record_text', 'UTF8')), 'hex') = r.doc->>'archive_sha256'
  AND (r.doc->>'record_text')::jsonb ->> 'timestamp' = se.raw_event #>> '{event,time}'
  AND (r.doc->>'record_text')::jsonb #>> '{data,sessionid}' = se.raw_event #>> '{extensions,firewall,session_id}';

SELECT 'validados|' || count(*) FROM rescate_ok;
SELECT 'ya_tenian_copia|' || count(*) FROM rescate_ok r
WHERE EXISTS (SELECT 1 FROM public.evidence_original eo WHERE eo.security_event_id = r.security_event_id);

GRANT SELECT ON rescate_ok TO pegaso_evidence_writer;
SET LOCAL ROLE pegaso_evidence_writer;

INSERT INTO public.evidence_original
    (security_event_id, origin_kind, origin_ref, source_location,
     document_text, document, document_sha256, retrieved_at, retrieved_by, retrieval_method)
SELECT security_event_id, 'wazuh_archive', coalesce(archive_id, '-'),
       archive_file || '#offset=' || archive_offset,
       record_text, record_text::jsonb, sha, escaneado_en,
       'pegaso_rescate_discovery_v1', 'archives_gz_scan_v1'
FROM rescate_ok
ON CONFLICT (security_event_id, document_sha256) DO NOTHING;

RESET ROLE;

SELECT 'en_caja_fuerte|' || count(*) FROM public.evidence_original eo
JOIN rescate_ok r ON r.security_event_id = eo.security_event_id AND eo.document_sha256 = r.sha;

DO $$
DECLARE v int; c int;
BEGIN
    SELECT count(*) INTO v FROM rescate_ok;
    SELECT count(*) INTO c FROM public.evidence_original eo
    JOIN rescate_ok r ON r.security_event_id = eo.security_event_id AND eo.document_sha256 = r.sha;
    IF v = 0 THEN RAISE EXCEPTION 'no hay ningún candidato validado'; END IF;
    IF c <> v THEN RAISE EXCEPTION 'en la caja fuerte % de % validados', c, v; END IF;
    RAISE NOTICE 'OK: % originales en la caja fuerte con sha256 igual al calculado en Wazuh', c;
END $$;
