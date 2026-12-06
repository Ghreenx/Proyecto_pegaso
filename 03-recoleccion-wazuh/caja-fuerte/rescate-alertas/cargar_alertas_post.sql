-- Rescate de alertas no indexadas, paso 3: validación e inserción en evidence_original.
-- Solo se insertan las alertas en estado "ok" que, comprobado aquí otra vez:
--   * siguen pendientes (sin original) y son alertas de Wazuh;
--   * el "id" del registro es exactamente su wazuh_alert_id;
--   * el sha256 del texto recibido es el calculado en Wazuh sobre los bytes de la línea.
-- La inserción se hace con el rol pegaso_evidence_writer (solo INSERT en evidence_original).

SELECT 'recibidos|' || count(*) FILTER (WHERE doc->>'tipo' = 'alerta')
       || '|ok=' || count(*) FILTER (WHERE doc->>'estado' = 'ok')
       || '|archivos=' || count(*) FILTER (WHERE doc->>'tipo' = 'archivo')
       || '|archivos_igual_sum=' || count(*) FILTER (WHERE doc->>'tipo' = 'archivo' AND (doc->>'matches_sum')::boolean)
FROM rescate;

CREATE TEMP TABLE rescate_ok ON COMMIT DROP AS
SELECT (r.doc->>'security_event_id')::bigint      AS security_event_id,
       r.doc->>'wazuh_alert_id'                    AS alert_id,
       r.doc->>'record_text'                       AS record_text,
       r.doc->>'archive_sha256'                    AS sha,
       r.doc->>'archive_file'                      AS archive_file,
       (r.doc->>'archive_offset')::bigint          AS archive_offset,
       (r.doc->>'escaneado_en')::timestamptz       AS escaneado_en
FROM rescate r
JOIN public.evidence_pending_v1 v ON v.security_event_id = (r.doc->>'security_event_id')::bigint
WHERE r.doc->>'tipo' = 'alerta'
  AND r.doc->>'estado' = 'ok'
  AND v.retrieval_kind = 'wazuh_alert'
  AND v.wazuh_alert_id = r.doc->>'wazuh_alert_id'
  AND encode(sha256(convert_to(r.doc->>'record_text', 'UTF8')), 'hex') = r.doc->>'archive_sha256'
  AND CASE WHEN pg_input_is_valid(r.doc->>'record_text', 'jsonb')
           THEN (r.doc->>'record_text')::jsonb ->> 'id' = v.wazuh_alert_id ELSE false END;

SELECT 'validados|' || count(*) FROM rescate_ok;

GRANT SELECT ON rescate_ok TO pegaso_evidence_writer;
SET LOCAL ROLE pegaso_evidence_writer;

INSERT INTO public.evidence_original
    (security_event_id, origin_kind, origin_ref, source_location,
     document_text, document, document_sha256, retrieved_at, retrieved_by, retrieval_method)
SELECT security_event_id, 'wazuh_alert', alert_id,
       archive_file || '#offset=' || archive_offset,
       record_text, record_text::jsonb, sha, escaneado_en,
       'pegaso_rescate_alertas_v1', 'alerts_gz_scan_v1'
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
    IF v = 0 THEN RAISE EXCEPTION 'no hay ninguna alerta validada'; END IF;
    IF c <> v THEN RAISE EXCEPTION 'en la caja fuerte % de % validadas', c, v; END IF;
    RAISE NOTICE 'OK: % originales en la caja fuerte con sha256 igual al calculado en Wazuh', c;
END $$;
