#!/usr/bin/env bash
# =====================================================================
# ANTES de editar Destination Discovery en n8n (solo lectura).
# Ejecutar como root en el servidor n8n:  bash antes_discovery.sh
#
# 1. Los 3 nodos "Build" publicados tienen exactamente el código contra el
#    que se probó el cambio (si no, NO hay que editar: avisar).
# 2. Prueba del código actual frente al nuevo con el Node.js del contenedor
#    de n8n (sin red ni base de datos).
# 3. Copia importable de la versión publicada en /root/pegaso-backups/.
# 4. Foto de todos los nodos para comparar después, y datos de referencia:
#    si la parte de Wazuh ya envía la referencia, eventos de Discovery
#    recientes y tamaño del historial de ejecuciones de n8n.
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
N8N=pegaso-n8n
WF=Nb6crWSJnhUQQ4g8
STATE=/root/pegaso-backups/discovery-origen
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$STATE" && chmod 700 /root/pegaso-backups "$STATE"

N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
fail() { echo "FALLO: $*"; exit 1; }

docker ps --format '{{.Names}}' | grep -qx "$PROD" || fail "no está en ejecución $PROD"
docker ps --format '{{.Names}}' | grep -qx "$N8N" || fail "no está en ejecución $N8N"

# Código publicado esperado (versión a58c04ce, contra la que se probó el cambio)
declare -A EXPECTED=(
    ["$WF|Build Candidate Event"]=9a11c3f1a708f2bbcc1c9049b899ac712a9f1bf3213496f4ef0af568b1eb6a0b
    ["$WF|Build Reputation Context Event"]=647941ae4475333d1015fd8edeb0385473ea41a77a9a57d7ba9b78c006e33c29
    ["$WF|Build Unclassified TI Context Event"]=3bd73b1796a2ed2288717025e0a2acbee49f729f4abb33a7cb54a0d6ba002e87
)

echo "== 1. Código publicado de los 3 nodos"
N -At < "$KIT/nodos.sql" > "$STATE/foto_antes.txt"
N -At -c "SELECT id || '|' || active || '|' || coalesce(\"activeVersionId\", '-') FROM workflow_entity WHERE id = '$WF'" \
    > "$STATE/version_antes.txt"
grep -q "^$WF|true|" "$STATE/version_antes.txt" || fail "Destination Discovery no está activo"
ok=1
for key in "${!EXPECTED[@]}"; do
    got="$(grep -F "$key|" "$STATE/foto_antes.txt" | cut -d'|' -f4)"
    if [ "$got" = "${EXPECTED[$key]}" ]; then
        echo "OK   publicado = versión probada: $key"
    else
        echo "DIFERENTE: $key (publicado ${got:-no encontrado})"; ok=0
    fi
done

echo "== 2. Prueba del código (Node.js del contenedor de n8n)"
docker exec -i "$N8N" node - < "$KIT/probar_nodos.js" > "$STATE/prueba_nodos.txt" 2>&1 || true
echo "     comprobaciones OK: $(grep -c '^OK' "$STATE/prueba_nodos.txt" || true)"
grep '^FALLO' "$STATE/prueba_nodos.txt" || true
grep -q '^RESULTADO NODOS: TODO OK' "$STATE/prueba_nodos.txt" || { cat "$STATE/prueba_nodos.txt"; ok=0; echo "La prueba del código no dio TODO OK"; }

echo "== 3. Respaldo de la versión publicada"
N -At -c "SELECT json_build_object('name', w.name, 'nodes', h.nodes, 'connections', h.connections, 'settings', w.settings)
          FROM workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\" WHERE w.id = '$WF'" \
    > "$STATE/respaldo_${WF}_antes_${TS}.json"
[ -s "$STATE/respaldo_${WF}_antes_${TS}.json" ] || fail "no se pudo respaldar $WF"
sha256sum "$STATE/respaldo_${WF}_antes_${TS}.json" > "$STATE/respaldo_${TS}.sha256"
echo "     $STATE/respaldo_${WF}_antes_${TS}.json"

echo "== 4. Datos de referencia"
N -At -c "SELECT count(*) || '|' || count(*) FILTER (WHERE d.data LIKE '%archive_sha256%')
          FROM execution_entity e JOIN execution_data d ON d.\"executionId\" = e.id
          WHERE e.\"workflowId\" = '$WF' AND e.\"startedAt\" > now() - interval '15 minutes'" > "$STATE/webhook_con_referencia.txt"     || echo "?|0" > "$STATE/webhook_con_referencia.txt"
IFS='|' read -r TOT REF < "$STATE/webhook_con_referencia.txt"
echo "     Ejecuciones de Discovery en 15 min: ${TOT}; con referencia al original (parte de Wazuh): ${REF}"
[ "${REF:-0}" -gt 0 ] || echo "     AVISO: no se ve la referencia en las ejecuciones recientes (¿parte de Wazuh sin instalar? se recomienda instalarla primero)"
P -At -c "SELECT route || '|24h=' || count(*) FILTER (WHERE ingested_at > now() - interval '24 hours') || '|7d=' || count(*)
          FROM security_events
          WHERE raw_event #>> '{provenance,source_module}' = 'pegaso_destination_discovery'
            AND ingested_at > now() - interval '7 days'
          GROUP BY route ORDER BY 1" > "$STATE/eventos_discovery.txt" || : > "$STATE/eventos_discovery.txt"
sed 's/^/     eventos de Discovery guardados: /' "$STATE/eventos_discovery.txt"
[ -s "$STATE/eventos_discovery.txt" ] || echo "     eventos de Discovery guardados en 7 días: 0"
N -At -c "SELECT 'historial n8n: ' || count(*) || ' ejecuciones, execution_data ' || pg_size_pretty(pg_total_relation_size('execution_data'))
          FROM execution_entity" > "$STATE/historial_antes.txt" || echo "historial n8n: no disponible" > "$STATE/historial_antes.txt"
sed 's/^/     /' "$STATE/historial_antes.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$STATE/hora_antes.txt"

echo
sed 's/^/Versión publicada: /' "$STATE/version_antes.txt"
if [ "$ok" = 1 ]; then
    echo "RESULTADO ANTES: LISTO PARA EDITAR (los 3 nodos coinciden con la versión probada y la prueba dio TODO OK)"
else
    echo "RESULTADO ANTES: NO EDITAR - enviar este resultado para revisarlo"
    exit 1
fi
