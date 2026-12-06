-- PEGASO - Evidence Vault - "Pending Originals"
-- $1 = límite pedido por el copiador (texto; por defecto 200, entre 1 y 1000).
-- Devuelve alertas de Wazuh vinculadas a episodios y sin original en la caja fuerte.
-- Reintentos: tras k fallos se espera 2^k horas; como máximo 5 intentos.
SELECT security_event_id,
       retrieval_kind,
       wazuh_alert_id,
       wazuh_index_hint,
       failed_attempts
FROM public.evidence_pending_v1
WHERE retrieval_kind = 'wazuh_alert'
  AND failed_attempts < 5
  AND (last_attempt_at IS NULL
       OR last_attempt_at < now() - make_interval(hours => power(2, failed_attempts)::int))
ORDER BY first_linked_at, security_event_id
LIMIT least(greatest(coalesce(NULLIF(regexp_replace($1, '[^0-9]', '', 'g'), '')::int, 200), 1), 1000);
