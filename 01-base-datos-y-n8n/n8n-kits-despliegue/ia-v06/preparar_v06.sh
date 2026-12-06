#!/usr/bin/env bash
# =====================================================================
# PASO 1 de la IA v0.6 (Groq con respaldo local). SOLO LEE: no cambia nada.
# Ejecutar como root en el servidor n8n:
#     bash preparar_v06.sh
#   1. Prueba los nodos de código v0.6 con el Node.js del contenedor de n8n
#      (probar_v06.js: cuerpo de Groq, validador, respaldo y errores).
#   2. Comprueba que el servidor y el contenedor de n8n llegan a la API de
#      Groq. Sin clave, Groq debe responder 401: eso significa que se llega.
#   3. Mide la cola (trabajos por día, tamaño de los contextos y tiempos del
#      modelo local) para compararla con los límites gratuitos de Groq.
# Resultados: /tmp/pegaso-preparar-v06.tgz
# =====================================================================
set -uo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
N8N=pegaso-n8n
GROQ=https://api.groq.com/openai/v1/models
OUT="/tmp/pegaso-preparar-v06-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
log() { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
FAILS=0
bad() { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
finish() {
    tar czf /tmp/pegaso-preparar-v06.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-preparar-v06.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-preparar-v06.tgz"
}
trap finish EXIT
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }

[ "$(id -u)" = 0 ] || { log "FALLO: ejecutar como root"; exit 1; }
for f in probar_v06.js medir_volumen.sql huellas.txt; do
    [ -f "$KIT/$f" ] || { log "FALLO: falta $f en $KIT"; exit 1; }
done
for c in "$PROD" "$N8N"; do
    docker ps --format '{{.Names}}' | grep -x "$c" > /dev/null || { log "FALLO: no está en ejecución $c"; exit 1; }
done

log "1/3 Nodos de código v0.6 con el Node.js de n8n ($(docker exec "$N8N" node --version 2>/dev/null))"
docker exec -i "$N8N" node - < "$KIT/probar_v06.js" > "$OUT/probar_v06.txt" 2>&1
if grep -q "RESULTADO V0.6: TODO OK" "$OUT/probar_v06.txt"; then
    log "    OK: $(grep -c '^OK' "$OUT/probar_v06.txt") comprobaciones"
else
    grep -E '^FALLO|Error' "$OUT/probar_v06.txt" | head -10 | tee -a "$OUT/resumen.txt"
    bad "las pruebas de los nodos v0.6 no pasan con el Node.js de n8n (ver probar_v06.txt)"
fi

log "2/3 Acceso a la API de Groq (sin clave: 401 = se llega)"
HOST_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 15 "$GROQ" 2>/dev/null || true)"
N8N_CODE="$(docker exec "$N8N" node -e "fetch('$GROQ', {signal: AbortSignal.timeout(15000)}).then(r => console.log(r.status)).catch(e => console.log('error: ' + (e.cause?.code || e.message)))" 2>&1 | tail -1)"
log "    desde el servidor: ${HOST_CODE:-sin respuesta}; desde el contenedor de n8n: ${N8N_CODE:-sin respuesta}"
[ "$N8N_CODE" = "401" ] && log "    OK: n8n llega a Groq" || bad "el contenedor de n8n no llega a api.groq.com (sin esto todo iría al modelo local)"

log "3/3 Volumen de la cola (últimos 14 días)"
if P -At < "$KIT/medir_volumen.sql" > "$OUT/volumen.txt" 2>&1; then
    sed 's/^/    /' "$OUT/volumen.txt" | tee -a "$OUT/resumen.txt"
    MAXDAY="$(sed -n 's/^trabajos_14_dias|.*maximo_en_un_dia=\([0-9]*\).*/\1/p' "$OUT/volumen.txt")"
    P90="$(sed -n 's/^contexto_caracteres|.*p90=\([0-9]*\).*/\1/p' "$OUT/volumen.txt")"
    MAXC="$(sed -n 's/^contexto_caracteres|.*maximo=\([0-9]*\).*/\1/p' "$OUT/volumen.txt")"
    # Estimación: unos 3,5 caracteres por token; prompt y esquema ~6 400 caracteres; salida hasta ~3 000 tokens
    est() { echo $(( ( ${1:-0} * 115 / 100 + 6400 ) * 10 / 35 + 1500 )); }
    log "    Estimación por análisis (entrada + salida típica): p90 ≈ $(est "$P90") tokens; el mayor ≈ $(est "$MAXC") tokens"
    log "    Máximo de trabajos en un día: ${MAXDAY:-0}. Compara con Settings → Limits de tu cuenta de Groq (peticiones y tokens por minuto y por día)."
else
    cat "$OUT/volumen.txt"
    bad "no se pudo medir la cola"
fi

if [ "$FAILS" = 0 ]; then
    log "RESULTADO: LISTO PARA IMPORTAR LA v0.6 (siguiente: credencial Groq API e importación en n8n)"
else
    log "RESULTADO: $FAILS FALLO(S): no sigas hasta revisarlos"
    exit 1
fi
