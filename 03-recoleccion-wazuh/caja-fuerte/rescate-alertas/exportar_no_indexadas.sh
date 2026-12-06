#!/usr/bin/env bash
# =====================================================================
# Rescate de alertas vinculadas que NO están en el Wazuh Indexer.
# PASO 1 de 3, SOLO LECTURA. Ejecutar como root en el servidor n8n,
# cuando el copiador haya terminado el relleno:   bash exportar_no_indexadas.sh
# Exporta las alertas pendientes cuyo último intento fue "not_found":
# id del evento e id de alerta de Wazuh.
# Resultado: /tmp/pegaso-no-indexadas.tsv (llevarlo al servidor Wazuh)
# =====================================================================
set -euo pipefail
OUT=/tmp/pegaso-no-indexadas.tsv
TAB="$(printf '\t')"
docker exec -i pegaso-postgres sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql -At -F "$TAB" > "$OUT" <<'SQL'
BEGIN READ ONLY;
SELECT security_event_id, wazuh_alert_id
FROM public.evidence_pending_v1
WHERE retrieval_kind = 'wazuh_alert' AND last_status = 'not_found'
ORDER BY security_event_id;
ROLLBACK;
SQL
chmod 644 "$OUT"
echo "Alertas no indexadas a rescatar: $(wc -l < "$OUT")"
echo "Pendientes de tipo alerta que aún no se han intentado (si no es 0, el relleno no ha terminado):"
docker exec -i pegaso-postgres sh -c 'exec psql -X -q -At -U "$POSTGRES_USER" -d pegaso "$@"' psql \
    -c "SELECT count(*) FROM public.evidence_pending_v1 WHERE retrieval_kind = 'wazuh_alert' AND failed_attempts = 0" | sed 's/^/   /'
echo "Archivo: $OUT"
