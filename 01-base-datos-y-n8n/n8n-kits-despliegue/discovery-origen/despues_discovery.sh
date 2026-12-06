#!/usr/bin/env bash
# =====================================================================
# DESPUÉS de publicar Destination Discovery en n8n (solo lectura).
# Ejecutar como root en el servidor n8n unos 10 minutos después:
#     bash despues_discovery.sh
#
# Comprueba:
#   1. El workflow sigue activo y tiene una versión publicada nueva.
#   2. Los 3 nodos "Build" tienen EXACTAMENTE el código probado.
#   3. Ningún otro nodo ni las conexiones cambiaron.
#   4. Desde la publicación: ejecuciones sin errores.
#   5. Eventos de Discovery guardados desde la publicación: llevan la
#      referencia al original, y en los TI positivos el registro completo
#      con sha256 correcto. Si aún no llegó ninguno, queda PENDIENTE.
# Resultados: /tmp/pegaso-discovery-origen-publicacion.tgz
# =====================================================================
set -uo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
WF=Nb6crWSJnhUQQ4g8
STATE=/root/pegaso-backups/discovery-origen
OUT="/tmp/pegaso-discovery-origen-publicacion-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"

N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
log() { echo "$*" | tee -a "$OUT/resumen.txt"; }
FAILS=0
bad() { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
finish() {
    cp "$STATE"/foto_antes.txt "$STATE"/version_antes.txt "$STATE"/historial_antes.txt "$STATE"/prueba_nodos.txt "$OUT/" 2>/dev/null || true
    tar czf /tmp/pegaso-discovery-origen-publicacion.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null
    chmod 644 /tmp/pegaso-discovery-origen-publicacion.tgz
    echo "Resultados: /tmp/pegaso-discovery-origen-publicacion.tgz"
}
trap finish EXIT

[ -s "$STATE/foto_antes.txt" ] || { echo "Falta $STATE/foto_antes.txt: ejecutar antes_discovery.sh antes de editar"; exit 1; }

declare -A EXPECTED=(
    ["$WF|Build Candidate Event"]=855dbc59f103bcf4d6a00ca71c0cab83021aa47e144a8ab34ee8204388f6af1e
    ["$WF|Build Reputation Context Event"]=b5f44134918667e6955f283cf710f11a14b739115f55ea64eb211309f4ffa712
    ["$WF|Build Unclassified TI Context Event"]=44e27f13a7ea30a7ad95c57d3954c9680ac8e3da3e55178032a89f92ecd7d3e2
)

N -At < "$KIT/nodos.sql" > "$OUT/foto_despues.txt"
N -At -c "SELECT id || '|' || active || '|' || coalesce(\"activeVersionId\", '-') FROM workflow_entity WHERE id = '$WF'" \
    > "$OUT/version_despues.txt"

log "== 1. Workflow activo y versión publicada"
IFS='|' read -r _ active ver < "$OUT/version_despues.txt"
before="$(cut -d'|' -f3 "$STATE/version_antes.txt")"
[ "$active" = "true" ] || bad "Destination Discovery no está activo"
if [ "$ver" != "$before" ]; then log "OK   publicado: $before -> $ver"; else bad "sigue con la versión anterior ($ver): ¿se publicó?"; fi

log "== 2. Código de los 3 nodos"
for key in "${!EXPECTED[@]}"; do
    got="$(grep -F "$key|" "$OUT/foto_despues.txt" | cut -d'|' -f4)"
    if [ "$got" = "${EXPECTED[$key]}" ]; then
        log "OK   $key = código probado"
    else
        bad "$key no coincide con el código probado (sha ${got:-no encontrado})"
    fi
done

log "== 3. Resto de nodos y conexiones sin cambios"
PATTERN="^$WF\|(Build Candidate Event|Build Reputation Context Event|Build Unclassified TI Context Event)\|"
grep -Ev "$PATTERN" "$STATE/foto_antes.txt" > "$OUT/resto_antes.txt"
grep -Ev "$PATTERN" "$OUT/foto_despues.txt" > "$OUT/resto_despues.txt"
if diff -u "$OUT/resto_antes.txt" "$OUT/resto_despues.txt" > "$OUT/resto_diff.txt"; then
    log "OK   $(wc -l < "$OUT/resto_antes.txt") nodos/conexiones idénticos a antes"
else
    bad "cambiaron otros nodos o conexiones (ver resto_diff.txt)"
fi
N -At -c "SELECT (n->>'name') || E'\n' || (n->'parameters'->>'jsCode') || E'\n-----'
          FROM workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\"
          CROSS JOIN LATERAL json_array_elements(h.nodes) n
          WHERE w.id = '$WF' AND n->>'name' LIKE 'Build %'" > "$OUT/codigo_publicado_build.txt"

log "== 4. Ejecuciones desde la publicación"
PUB="$(N -At -c "SELECT \"updatedAt\" FROM workflow_published_version WHERE \"workflowId\" = '$WF'")"
log "     Publicación: $PUB"
N -At -c "SELECT status || '|' || count(*) FROM execution_entity
          WHERE \"workflowId\" = '$WF' AND \"startedAt\" > '$PUB' GROUP BY status ORDER BY 1" > "$OUT/ejecuciones.txt" \
    || bad "no se pudo consultar las ejecuciones"
sed 's/^/     ejecuciones: /' "$OUT/ejecuciones.txt" | tee -a "$OUT/resumen.txt"
ERRS="$(awk -F'|' '$1 == "error" {s += $2} END {print s + 0}' "$OUT/ejecuciones.txt")"
OKS="$(awk -F'|' '$1 == "success" {s += $2} END {print s + 0}' "$OUT/ejecuciones.txt")"
[ "$ERRS" = "0" ] && log "OK   0 ejecuciones con error ($OKS correctas)" || bad "$ERRS ejecuciones con error desde la publicación"
N -At -c "SELECT count(*) FILTER (WHERE d.data LIKE '%archive_sha256%') FROM execution_entity e
          JOIN execution_data d ON d.\"executionId\" = e.id
          WHERE e.\"workflowId\" = '$WF' AND e.\"startedAt\" > '$PUB'" > "$OUT/webhook_con_referencia.txt" || true
log "     ejecuciones que recibieron la referencia desde Wazuh: $(cat "$OUT/webhook_con_referencia.txt")"
N -At -c "SELECT 'historial n8n: ' || count(*) || ' ejecuciones, execution_data ' || pg_size_pretty(pg_total_relation_size('execution_data'))
          FROM execution_entity" | sed 's/^/     /' | tee -a "$OUT/resumen.txt"

log "== 5. Eventos de Discovery guardados desde la publicación"
P -At -c "SELECT route
                 || '|total=' || count(*)
                 || '|con_referencia=' || count(*) FILTER (WHERE raw_event #>> '{provenance,archive_id}' IS NOT NULL)
                 || '|con_registro=' || count(*) FILTER (WHERE raw_event #>> '{provenance,archive_record}' IS NOT NULL)
                 || '|sha_ok=' || count(*) FILTER (WHERE encode(sha256(convert_to(raw_event #>> '{provenance,archive_record}', 'UTF8')), 'hex')
                                                        = raw_event #>> '{provenance,archive_sha256}')
          FROM security_events
          WHERE raw_event #>> '{provenance,source_module}' = 'pegaso_destination_discovery'
            AND ingested_at > '$PUB'
          GROUP BY route ORDER BY 1" > "$OUT/eventos_nuevos.txt" || bad "no se pudo consultar los eventos"
sed 's/^/     /' "$OUT/eventos_nuevos.txt" | tee -a "$OUT/resumen.txt"
TOTAL="$(grep -o 'total=[0-9]*' "$OUT/eventos_nuevos.txt" | cut -d= -f2 | awk '{s += $1} END {print s + 0}')"
CONREF="$(grep -o 'con_referencia=[0-9]*' "$OUT/eventos_nuevos.txt" | cut -d= -f2 | awk '{s += $1} END {print s + 0}')"
P -At -c "SELECT o.security_event_id || '|' || o.route || '|' || o.origin_kind || '|' || coalesce(o.archive_id, '-') || '|' || coalesce(o.archive_timestamp, '-')
          FROM event_origin_v1 o JOIN security_events se ON se.id = o.security_event_id
          WHERE se.raw_event #>> '{provenance,source_module}' = 'pegaso_destination_discovery' AND o.ingested_at > '$PUB'
          ORDER BY o.security_event_id DESC LIMIT 5" > "$OUT/origen_ejemplos.txt" 2>/dev/null || true
PENDING=0
if [ "$TOTAL" = "0" ]; then
    PENDING=1
    log "PENDIENTE: aún no llegó ningún evento de Discovery (normal si no hay TI vigente que coincida). Repetir más tarde"
else
    while IFS='|' read -r route tot ref rec shaok; do
        tot="${tot#total=}"; ref="${ref#con_referencia=}"; rec="${rec#con_registro=}"; shaok="${shaok#sha_ok=}"
        if [ "$route" = "candidate" ]; then
            [ "$rec" = "$ref" ] || bad "candidate: $ref con referencia pero solo $rec con registro completo"
            [ "$shaok" = "$rec" ] || bad "candidate: el sha256 del registro no coincide en $((rec - shaok)) evento(s)"
        else
            [ "$rec" = "0" ] || bad "$route: $rec evento(s) de contexto llevan el registro completo (solo debe ir en candidate)"
        fi
    done < "$OUT/eventos_nuevos.txt"
    if [ "$CONREF" = "0" ]; then
        bad "llegaron $TOTAL eventos sin referencia al original (¿parte de Wazuh sin instalar?)"
    elif [ "$CONREF" != "$TOTAL" ]; then
        log "AVISO: $((TOTAL - CONREF)) de $TOTAL eventos sin referencia (pudieron procesarse antes de instalar la parte de Wazuh)"
    else
        log "OK   $TOTAL eventos nuevos, todos con referencia al original"
    fi
    sed 's/^/     ejemplo: /' "$OUT/origen_ejemplos.txt" | tee -a "$OUT/resumen.txt"
fi

echo
if [ "$FAILS" != 0 ]; then
    log "RESULTADO DESPUÉS: $FAILS PROBLEMA(S) - ver detalle (y considerar restaurar la versión anterior en n8n)"
    exit 1
elif [ "$PENDING" = 1 ]; then
    log "RESULTADO DESPUÉS: PUBLICACIÓN CORRECTA; FALTA VER UN EVENTO REAL (repetir más tarde)"
else
    log "RESULTADO DESPUÉS: PUBLICACIÓN VERIFICADA CON EVENTOS REALES"
fi
