#!/usr/bin/env bash
# =====================================================================
# Rescate de los Discovery candidate antiguos (sin referencia al original).
# PASO 1 de 3, SOLO LECTURA. Ejecutar como root en el servidor n8n:
#     bash exportar_claves.sh
# Exporta, por cada candidato vinculado sin referencia ni copia en
# evidence_original: id del evento, clave de Discovery, hora exacta del
# registro de archives y sesión del FortiGate.
# Resultado: /tmp/pegaso-rescate-claves.tsv (llevarlo al servidor Wazuh)
# =====================================================================
set -euo pipefail
OUT=/tmp/pegaso-rescate-claves.tsv
TAB="$(printf '\t')"
docker exec -i pegaso-postgres sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql -At -F "$TAB" > "$OUT" <<'SQL'
BEGIN READ ONLY;
SELECT se.id,
       se.raw_event #>> '{provenance,original_event_id}',
       se.raw_event #>> '{event,time}',
       se.raw_event #>> '{extensions,firewall,session_id}'
FROM public.security_events se
WHERE se.raw_event #>> '{provenance,source_module}' = 'pegaso_destination_discovery'
  AND se.route = 'candidate'
  AND se.raw_event #>> '{provenance,archive_id}' IS NULL
  AND EXISTS (SELECT 1 FROM public.incident_events ie WHERE ie.security_event_id = se.id)
  AND NOT EXISTS (SELECT 1 FROM public.evidence_original eo WHERE eo.security_event_id = se.id)
ORDER BY se.id;
ROLLBACK;
SQL
chmod 644 "$OUT"
echo "Candidatos a rescatar: $(wc -l < "$OUT")"
cut -f3 "$OUT" | cut -c1-10 | sort | uniq -c | sed 's/^/   por día: /'
echo "Archivo: $OUT"
