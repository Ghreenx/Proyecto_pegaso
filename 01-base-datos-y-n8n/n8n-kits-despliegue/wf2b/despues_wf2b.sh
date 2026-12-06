#!/usr/bin/env bash
# =====================================================================
# DESPUÉS de publicar en n8n (solo lectura). Ejecutar como root en el
# servidor n8n unos 10 minutos después de publicar:
#     bash despues_wf2b.sh
#
# Comprueba:
#   1. Los dos workflows siguen activos y tienen una versión publicada nueva.
#   2. Los 4 nodos publicados tienen EXACTAMENTE el SQL validado (wf-2b-v1).
#   3. Ningún otro nodo ni las conexiones cambiaron.
#   4. Desde la publicación: vínculos nuevos clasificados por el workflow y
#      ejecuciones sin errores.
# Resultados: /tmp/pegaso-wf2b-publicacion.tgz
# =====================================================================
set -uo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
STATE=/root/pegaso-backups/wf2b
OUT="/tmp/pegaso-wf2b-publicacion-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"

N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
log() { echo "$*" | tee -a "$OUT/resumen.txt"; }
FAILS=0
bad() { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
finish() {
    cp "$STATE"/foto_antes.txt "$STATE"/versiones_antes.txt "$OUT/" 2>/dev/null || true
    tar czf /tmp/pegaso-wf2b-publicacion.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null
    chmod 644 /tmp/pegaso-wf2b-publicacion.tgz
    echo "Resultados: /tmp/pegaso-wf2b-publicacion.tgz"
}
trap finish EXIT

[ -s "$STATE/foto_antes.txt" ] || { echo "Falta $STATE/foto_antes.txt: ejecutar antes_wf2b.sh antes de editar"; exit 1; }

declare -A EXPECTED=(
    ["dm0Q6oqZT2sBudJ7|Create or Update Incident"]=11df20b8ff60dd5d4a0feea514777a412b93901863296c8fb3412f0803edf938
    ["dm0Q6oqZT2sBudJ7|Correlate Existing Context"]=42fd62dda09044ca22bc263699c92692ea539423806d7004ffa86d921de25ecb
    ["dm0Q6oqZT2sBudJ7|Correlate Incoming Context"]=3c5eddb9c2a0be2146e92ae7b5fbde7df2458c5578c50dec0465c244dc0cb9e3
    ["M9x5p4Ir1fpsip5c|Correlate Context"]=da5ddb467ba9a223f620ddb6f2f2d7c026127433ec215c2ae9470f09d52ef523
)

N -At < "$KIT/nodos.sql" > "$OUT/foto_despues.txt"
N -At -c "SELECT id || '|' || active || '|' || coalesce(\"activeVersionId\", '-') FROM workflow_entity WHERE id IN ('dm0Q6oqZT2sBudJ7','M9x5p4Ir1fpsip5c') ORDER BY 1" \
    > "$OUT/versiones_despues.txt"

log "== 1. Workflows activos y versión publicada"
while IFS='|' read -r id active ver; do
    before="$(grep "^$id|" "$STATE/versiones_antes.txt" | cut -d'|' -f3)"
    [ "$active" = "true" ] || bad "$id no está activo"
    if [ "$ver" != "$before" ]; then log "OK   $id publicado: $before -> $ver"; else bad "$id sigue con la versión anterior ($ver): ¿se publicó?"; fi
done < "$OUT/versiones_despues.txt"

log "== 2. SQL de los 4 nodos"
for key in "${!EXPECTED[@]}"; do
    got="$(grep -F "$key|" "$OUT/foto_despues.txt" | cut -d'|' -f4)"
    if [ "$got" = "${EXPECTED[$key]}" ]; then
        log "OK   $key = SQL validado wf-2b-v1"
    else
        bad "$key no coincide con el SQL validado (sha ${got:-no encontrado})"
    fi
done

log "== 3. Resto de nodos y conexiones sin cambios"
PATTERN='^(dm0Q6oqZT2sBudJ7\|(Create or Update Incident|Correlate Existing Context|Correlate Incoming Context)|M9x5p4Ir1fpsip5c\|Correlate Context)\|'
grep -Ev "$PATTERN" "$STATE/foto_antes.txt" > "$OUT/resto_antes.txt"
grep -Ev "$PATTERN" "$OUT/foto_despues.txt" > "$OUT/resto_despues.txt"
if diff -u "$OUT/resto_antes.txt" "$OUT/resto_despues.txt" > "$OUT/resto_diff.txt"; then
    log "OK   $(wc -l < "$OUT/resto_antes.txt") nodos/conexiones idénticos a antes"
else
    bad "cambiaron otros nodos o conexiones (ver resto_diff.txt)"
fi

# Texto publicado de los 4 nodos, por si hay que revisarlo
N -At -c "SELECT w.id || ' :: ' || (n->>'name') || E'\n' || (n->'parameters'->>'query') || E'\n-----'
          FROM workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\"
          CROSS JOIN LATERAL json_array_elements(h.nodes) n
          WHERE w.id IN ('dm0Q6oqZT2sBudJ7','M9x5p4Ir1fpsip5c')
            AND n->>'name' IN ('Create or Update Incident','Correlate Existing Context','Correlate Incoming Context','Correlate Context')" \
    > "$OUT/sql_publicado_4_nodos.txt"

log "== 4. Funcionamiento desde la publicación"
PUB="$(N -At -c "SELECT \"updatedAt\" FROM workflow_published_version WHERE \"workflowId\" = 'dm0Q6oqZT2sBudJ7'")"
log "     Publicación de Ingest Candidate: $PUB"
N -At -c "SELECT \"workflowId\" || '|' || status || '|' || count(*) FROM execution_entity
          WHERE \"workflowId\" IN ('dm0Q6oqZT2sBudJ7','M9x5p4Ir1fpsip5c') AND \"startedAt\" > '$PUB'
          GROUP BY \"workflowId\", status ORDER BY 1" > "$OUT/ejecuciones.txt" \
    || bad "no se pudo consultar las ejecuciones"
sed 's/^/     ejecuciones: /' "$OUT/ejecuciones.txt" | tee -a "$OUT/resumen.txt"
ERRS="$(awk -F'|' '$2 == "error" {s += $3} END {print s + 0}' "$OUT/ejecuciones.txt")"
[ "$ERRS" = "0" ] && log "OK   0 ejecuciones con error" || bad "$ERRS ejecuciones con error desde la publicación"

P -At -c "SELECT coalesce(classification_source, '(sin clasificar)') || '|' || coalesce(association_basis, '-') || '|' || count(*)
          FROM incident_events WHERE added_at > '$PUB' GROUP BY classification_source, association_basis ORDER BY 1" > "$OUT/vinculos_nuevos.txt" \
    || bad "no se pudo consultar los vínculos nuevos"
sed 's/^/     vínculos nuevos: /' "$OUT/vinculos_nuevos.txt" | tee -a "$OUT/resumen.txt"
UNCLASS="$(grep -c '^(sin clasificar)' "$OUT/vinculos_nuevos.txt" || true)"
CLASS="$(awk -F'|' '$1 == "workflow" {s += $3} END {print s + 0}' "$OUT/vinculos_nuevos.txt")"
if [ "$CLASS" -gt 0 ] && [ "$UNCLASS" = "0" ]; then
    log "OK   $CLASS vínculos nuevos, todos clasificados por el workflow"
elif [ "$CLASS" = "0" ] && [ "$UNCLASS" = "0" ]; then
    log "AVISO: aún no hay vínculos nuevos desde la publicación; repetir en unos minutos"
else
    bad "hay vínculos nuevos sin clasificar (¿algún nodo sin actualizar?)"
fi
P -At -c "SELECT 'politica_activa|' || policy_version FROM episode_policy WHERE status = 'active'" | tee -a "$OUT/resumen.txt"

echo
if [ "$FAILS" = 0 ]; then
    log "RESULTADO DESPUÉS: PUBLICACIÓN VERIFICADA"
else
    log "RESULTADO DESPUÉS: $FAILS PROBLEMA(S) - ver detalle (y considerar restaurar la versión anterior en n8n)"
    exit 1
fi
