#!/usr/bin/env bash
# =====================================================================
# PASO 4 de la caja fuerte automática (después de importar y publicar el
# workflow en n8n). Ejecutar como root en el servidor n8n:
#     bash verificar_vault.sh
# Comprueba el workflow publicado "PEGASO - Evidence Vault" (consultas
# idénticas a las probadas, autenticación y credenciales puestas) y lo
# prueba en vivo sin escribir nada: pide la clave X-PEGASO-Token (no se
# muestra ni se guarda), llama a "pending" con y sin clave, y a "store"
# con una lista vacía.
# Resultados: /tmp/pegaso-vault-verificacion.tgz
# =====================================================================
set -uo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
BASE=http://127.0.0.1:5678/webhook/pegaso/evidence
OUT="/tmp/pegaso-vault-verificacion-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }
log() { echo "$*" | tee -a "$OUT/resumen.txt"; }
FAILS=0
bad() { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
finish() {
    tar czf /tmp/pegaso-vault-verificacion.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null
    chmod 644 /tmp/pegaso-vault-verificacion.tgz
    echo "Resultados: /tmp/pegaso-vault-verificacion.tgz"
}
trap finish EXIT

declare -A EXPECTED=(
    ["Pending Originals"]=d9ceb7fcf33ff78483ab7aed2778c18affbd3765339be614f7540ca3c7d3ffa3
    ["Store Originals"]=d376ab8b77028edbf2fceec885b4317fb6df069bb96d07ec4ca980adbd83d352
    ["Store Embedded Discovery Records"]=24aa51db7e6516cd48d9f1a14edf2cc10cef4416ce6aba22c651924554b96da9
)

log "== 1. Workflow publicado"
N -At -c "SELECT id || '|' || active || '|' || coalesce(\"activeVersionId\", '-') FROM workflow_entity
          WHERE name = 'PEGASO - Evidence Vault' AND NOT coalesce(\"isArchived\", false)" > "$OUT/workflow.txt"
[ "$(wc -l < "$OUT/workflow.txt")" = "1" ] || bad "debe haber exactamente 1 workflow 'PEGASO - Evidence Vault' sin archivar (hay $(wc -l < "$OUT/workflow.txt"))"
IFS='|' read -r WID ACTIVE VER < "$OUT/workflow.txt"
log "     id=$WID activo=$ACTIVE versión publicada=$VER"
[ "$ACTIVE" = "t" ] || [ "$ACTIVE" = "true" ] || bad "el workflow no está publicado/activo"

N -At -c "SELECT (n->>'name') || '|' || (n->>'type') || '|' || coalesce(n->'parameters'->>'authentication', '-') || '|'
                 || coalesce(n->'credentials'->'httpHeaderAuth'->>'id', n->'credentials'->'postgres'->>'id', '-') || '|'
                 || coalesce(n->'credentials'->'httpHeaderAuth'->>'name', n->'credentials'->'postgres'->>'name', '-') || '|'
                 || coalesce(encode(sha256(convert_to(rtrim(replace(n->'parameters'->>'query', E'\r\n', E'\n'), E' \n\t'), 'UTF8')), 'hex'), '-')
          FROM workflow_history h CROSS JOIN LATERAL json_array_elements(h.nodes) n
          WHERE h.\"versionId\" = '$VER' ORDER BY 1" > "$OUT/nodos.txt"
for key in "${!EXPECTED[@]}"; do
    got="$(grep -F "$key|" "$OUT/nodos.txt" | cut -d'|' -f6)"
    [ "$got" = "${EXPECTED[$key]}" ] && log "OK   $key = SQL probado" || bad "$key no coincide con el SQL probado (${got:-no encontrado})"
done
while IFS='|' read -r name type auth cid cname qsha; do
    case "$type" in
        n8n-nodes-base.webhook)
            [ "$auth" = "headerAuth" ] && [ "$cid" != "-" ] && log "OK   $name: Header Auth con credencial \"$cname\"" \
                || bad "$name: falta la autenticación Header Auth o su credencial";;
        n8n-nodes-base.postgres)
            [ "$cid" != "-" ] && log "OK   $name: credencial Postgres \"$cname\"" || bad "$name: sin credencial Postgres";;
    esac
done < "$OUT/nodos.txt"
OLD_PG="$(N -At -c "SELECT DISTINCT n->'credentials'->'postgres'->>'id' FROM workflow_entity w
                    JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\" CROSS JOIN LATERAL json_array_elements(h.nodes) n
                    WHERE w.id IN ('dm0Q6oqZT2sBudJ7','M9x5p4Ir1fpsip5c') AND n->'credentials'->'postgres' IS NOT NULL")"
for cid in $(grep '|n8n-nodes-base.postgres|' "$OUT/nodos.txt" | cut -d'|' -f4 | sort -u); do
    echo "$OLD_PG" | grep -qx "$cid" && bad "un nodo Postgres usa la misma credencial que los workflows de ingesta (pegaso_app); debe usar pegaso_evidence"
done

log "== 2. Prueba en vivo (no escribe nada)"
read -rsp "     Pega la clave X-PEGASO-Token (no se muestra): " TOKEN; echo
C0="$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$BASE/pending?limit=1")"
[ "$C0" = "403" ] || [ "$C0" = "401" ] && log "OK   sin clave: HTTP $C0 (rechazado)" || bad "sin clave la respuesta fue HTTP $C0 (debería rechazarse)"
C1="$(printf 'header = "X-PEGASO-Token: %s"\n' "$TOKEN" | curl -s -K - -o "$OUT/pending.json" -w '%{http_code}' --max-time 60 "$BASE/pending?limit=3")"
NP="$(grep -o '"security_event_id"' "$OUT/pending.json" | wc -l)"
[ "$C1" = "200" ] && [ "$NP" -ge 1 ] && log "OK   pending con clave: HTTP 200, $NP pendientes devueltos (límite 3)" \
    || bad "pending con clave: HTTP $C1, $NP pendientes (ver pending.json)"
C2="$(printf 'header = "X-PEGASO-Token: %s"\n' "$TOKEN" | curl -s -K - -o "$OUT/store.json" -w '%{http_code}' --max-time 60 \
      -H 'Content-Type: application/json' -d '{"retriever":"verificar_vault","items":[]}' "$BASE/store")"
grep -q '"received"' "$OUT/store.json" && [ "$C2" = "200" ] && log "OK   store con lista vacía: HTTP 200 $(tr -d '\n' < "$OUT/store.json")" \
    || bad "store: HTTP $C2 $(head -c 300 "$OUT/store.json")"
unset TOKEN
docker exec -i "$PROD" sh -c 'exec psql -X -q -At -U "$POSTGRES_USER" -d pegaso' < "$KIT/estado_vault.sql" | tee "$OUT/estado.txt" | sed 's/^/     /'

echo
if [ "$FAILS" = 0 ]; then
    log "RESULTADO: EVIDENCE VAULT VERIFICADO (listo para activar el copiador en Wazuh)"
else
    log "RESULTADO: $FAILS PROBLEMA(S)"
    exit 1
fi
