#!/usr/bin/env bash
# =====================================================================
# PASOS 3 y 5 de la IA v0.6 (Groq con respaldo local). SOLO LEE.
# Ejecutar como root en el servidor n8n:
#     bash verificar_v06.sh antes     # tras importar y elegir la credencial, ANTES de publicar
#     bash verificar_v06.sh despues   # unos 15 minutos después de publicar
# Comprueba que el workflow "PEGASO - Analizar cola IA - v0.6" (borrador en
# "antes", publicado en "despues") es exactamente el probado (huellas sha256),
# que usa la credencial de pegaso_app y una credencial Header Auth para Groq,
# y que la v0.5 y la v0.6 no están publicadas a la vez. En "despues" muestra
# qué analizó Groq, qué pasó al modelo local y por qué, y los errores.
# Resultados: /tmp/pegaso-verificar-v06-<modo>.tgz
# =====================================================================
set -uo pipefail

MODO="${1:-}"
[ "$MODO" = antes ] || [ "$MODO" = despues ] || { echo "Uso: bash verificar_v06.sh antes|despues"; exit 1; }
KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
WF="PEGASO - Analizar cola IA - v0.6"
OLD="PEGASO - Analizar cola IA - v0.5"
GROQ_URL=https://api.groq.com/openai/v1/chat/completions
OUT="/tmp/pegaso-verificar-v06-$MODO-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
log() { echo "$*" | tee -a "$OUT/resumen.txt"; }
FAILS=0; WARN=0
bad()  { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
warn() { log "AVISO: $*"; WARN=$((WARN + 1)); }
finish() {
    tar czf "/tmp/pegaso-verificar-v06-$MODO.tgz" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 "/tmp/pegaso-verificar-v06-$MODO.tgz" 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-verificar-v06-$MODO.tgz"
}
trap finish EXIT
N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
[ "$(id -u)" = 0 ] || { echo "ejecutar como root"; exit 1; }
for f in huellas.txt estado_v06.sql; do
    [ -f "$KIT/$f" ] || { echo "falta $f en $KIT"; exit 1; }
done

# workflow <nombre>: "id|publicado|versión publicada" del único workflow sin archivar con ese nombre
workflow() { N -At -c "SELECT id || '|' || active::text || '|' || coalesce(\"activeVersionId\", '-') FROM workflow_entity
                       WHERE name = '$1' AND NOT coalesce(\"isArchived\", false)"; }
# nodos <id> <borrador|publicado>: huellas de consultas/código/cuerpos, credenciales y nodos HTTP
nodos() {
    local from
    if [ "$2" = publicado ]; then
        from="workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\" CROSS JOIN LATERAL json_array_elements(h.nodes::json) n"
    else
        from="workflow_entity w CROSS JOIN LATERAL json_array_elements(w.nodes::json) n"
    fi
    N -At <<SQL
SELECT (n->>'name') || '|' || k.key || '|'
       || encode(sha256(convert_to(rtrim(replace(n->'parameters'->>k.key, E'\r\n', E'\n'), E' \n\t'), 'UTF8')), 'hex')
FROM $from CROSS JOIN (VALUES ('query'), ('jsCode'), ('jsonBody')) k(key)
WHERE w.id = '$1' AND n->'parameters'->>k.key IS NOT NULL;
SELECT (n->>'name') || '|cred|' || c.key || '|' || coalesce(c.value->>'id', '-') || '|' || coalesce(c.value->>'name', '-')
FROM $from CROSS JOIN LATERAL jsonb_each(coalesce((n->'credentials')::jsonb, '{}'::jsonb)) c
WHERE w.id = '$1';
SELECT (n->>'name') || '|http|' || coalesce(n->'parameters'->>'url', '-') || '|' || coalesce(n->'parameters'->>'authentication', '-')
       || '|' || coalesce(n->'parameters'->>'genericAuthType', '-')
FROM $from WHERE w.id = '$1' AND n->>'type' = 'n8n-nodes-base.httpRequest';
SQL
}

log "== $(TZ='<-05>5' date '+%Y-%m-%d %H:%M') (hora de Ecuador) · modo: $MODO"
log "== 1. Workflow v0.6"
ROWS="$(workflow "$WF")"
if [ "$(printf '%s' "$ROWS" | grep -c .)" != 1 ]; then
    bad "debe haber exactamente 1 workflow \"$WF\" sin archivar (hay $(printf '%s' "$ROWS" | grep -c .)). ¿Lo importaste?"
else
    IFS='|' read -r WID ACTIVE VER <<< "$ROWS"
    log "     id=$WID publicado=$ACTIVE"
    FUENTE=borrador
    if [ "$MODO" = despues ]; then
        FUENTE=publicado
        { [ "$ACTIVE" = true ] && [ "$VER" != "-" ]; } || bad "\"$WF\" no está publicado"
    fi
    NODES="$(nodos "$WID" "$FUENTE")"
    printf '%s\n' "$NODES" > "$OUT/nodos_$FUENTE.txt"
    OK=1; COUNT=0
    while IFS='|' read -r node key sha; do
        case "$node" in ''|'#'*) continue ;; esac
        COUNT=$((COUNT + 1))
        printf '%s\n' "$NODES" | grep -xF "$node|$key|$sha" > /dev/null || { bad "$node: $key distinto del probado"; OK=0; }
    done < "$KIT/huellas.txt"
    [ "$OK" = 1 ] && log "OK   consultas, código y cuerpos idénticos a los probados ($COUNT huellas, $FUENTE)"
    APP_CRED="$(N -At -c "SELECT n->'credentials'->'postgres'->>'id' FROM workflow_entity w CROSS JOIN LATERAL json_array_elements(w.nodes::json) n
                          WHERE w.name = '$OLD' AND NOT coalesce(w.\"isArchived\", false) AND n->>'name' = 'Tomar un trabajo' LIMIT 1")"
    [ -n "$APP_CRED" ] || bad "no se encontró la credencial \"Postgres account\" (pegaso_app) del analizador v0.5"
    for node in "Tomar un trabajo" "Guardar evaluación" "Guardar error"; do
        LINE="$(printf '%s\n' "$NODES" | grep -F "$node|cred|postgres|" | head -1)"
        IFS='|' read -r _ _ _ CID CNAME <<< "$LINE"
        if [ -n "$APP_CRED" ] && [ "${CID:-}" = "$APP_CRED" ]; then log "OK   $node: credencial \"$CNAME\" (pegaso_app)"
        else bad "$node debe usar la credencial \"Postgres account\" (pegaso_app); tiene \"${CNAME:-ninguna}\""; fi
    done
    LINE="$(printf '%s\n' "$NODES" | grep -F "Consultar Groq|cred|httpHeaderAuth|" | head -1)"
    IFS='|' read -r _ _ _ GID GNAME <<< "$LINE"
    if [ -n "${GID:-}" ] && [ "$GID" != "-" ]; then log "OK   Consultar Groq: credencial Header Auth \"$GNAME\""
    else bad "Consultar Groq sin credencial: elige la credencial \"Groq API\" (Header Auth) en ese nodo y guarda"; fi
    printf '%s\n' "$NODES" | grep -xF "Consultar Groq|http|$GROQ_URL|genericCredentialType|httpHeaderAuth" > /dev/null \
        && log "OK   Consultar Groq: $GROQ_URL con autenticación Header Auth" \
        || bad "Consultar Groq: dirección o tipo de autenticación cambiados (debe ser $GROQ_URL con Header Auth)"
fi

log "== 2. Analizador v0.5"
OLDROWS="$(workflow "$OLD")"
IFS='|' read -r OID OACTIVE _ <<< "$OLDROWS"
if [ -z "$OLDROWS" ]; then
    warn "no se encontró \"$OLD\""
elif [ "$MODO" = antes ]; then
    log "     \"$OLD\": publicado=$OACTIVE (se despublica, sin borrar, justo antes de publicar la v0.6)"
elif [ "$OACTIVE" = true ]; then
    bad "\"$OLD\" sigue publicado: despublícalo (sin borrarlo); v0.5 y v0.6 no deben estar publicados a la vez"
else
    log "OK   \"$OLD\" despublicado (se conserva para volver atrás)"
fi

if [ "$MODO" = despues ]; then
    log "== 3. Últimas 24 horas"
    if P -At < "$KIT/estado_v06.sql" > "$OUT/estado.txt" 2>&1; then
        sed 's/^/     /' "$OUT/estado.txt" | tee -a "$OUT/resumen.txt"
        GROQ_N="$(sed -n 's/^analizados_24h|groq|\([0-9]*\)$/\1/p' "$OUT/estado.txt")"
        RESP_N="$(sed -n 's/^analizados_24h|ollama-local-respaldo|\([0-9]*\)$/\1/p' "$OUT/estado.txt")"
        BAJA_N="$(sed -n 's/^analizados_24h|ollama-local-local_baja_prioridad|\([0-9]*\)$/\1/p' "$OUT/estado.txt")"
        log "     P2+ por Groq=${GROQ_N:-0}; respaldos locales=${RESP_N:-0}; P1/P0 locales (por diseño)=${BAJA_N:-0}"
        [ -n "$GROQ_N" ] || warn "todavía no hay análisis de Groq (¿hay trabajos P2+ pendientes? mira cola_ahora; si solo hay respaldos, mira motivo_respaldo)"
        [ "${RESP_N:-0}" -gt "${GROQ_N:-0}" ] && warn "más respaldos locales que análisis de Groq: revisa motivo_respaldo (clave, límites o rechazos). Los P1/P0 locales NO cuentan aquí (son la ruta prevista)"
    else
        cat "$OUT/estado.txt"
        bad "no se pudo leer el estado de la cola"
    fi
fi

if [ "$FAILS" = 0 ]; then
    if [ "$MODO" = antes ]; then log "RESULTADO: LISTO PARA PUBLICAR (despublica la v0.5 y publica la v0.6)"
    else log "RESULTADO: v0.6 PUBLICADA Y CORRECTA ($WARN aviso(s))"; fi
else
    log "RESULTADO: $FAILS FALLO(S), $WARN aviso(s)"
    exit 1
fi
