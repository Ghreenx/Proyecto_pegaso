#!/usr/bin/env bash
# =====================================================================
# PRUEBA DE MODELOS LOCALES (Fase 5). SOLO LEE la base: no cambia nada en PEGASO.
# Ejecutar como root en el servidor n8n:
#     bash probar_modelos.sh http://IP_DE_OLLAMA:11434
#   1. Comprueba que el contenedor de n8n llega a ese Ollama.
#   2. Toma la muestra: el último contexto congelado de hasta 30 episodios ya analizados (muestra.sql).
#   3. Pasa cada contexto por cada modelo con el nodo de contexto, el cuerpo y el validador de producción
#      (probar_modelos.js) y resume con la regla de decisión de docs/fase5/prueba-modelos-locales.md.
# Opcional (variables de entorno): MODELOS="base candidato..." (el primero es la base) y LIMITE=30.
# No descarga modelos: los que falten se bajan antes con "ollama pull". Dura alrededor de una hora: mejor dentro
# de tmux. Si se corta la sesión o se pulsa Ctrl+C, detiene también la prueba dentro del contenedor.
# Resultados: /tmp/pegaso-probar-modelos.tgz
# =====================================================================
set -uo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
N8N=pegaso-n8n
OLLAMA_PRODUCCION=RED-INT-C.14   # el de "Consultar Ollama local (respaldo)"
OLLAMA_URL="${1:-}"
OLLAMA_URL="${OLLAMA_URL%/}"
MODELOS="${MODELOS:-qwen3:4b-instruct qwen3.5:4b granite4.1:3b}"
LIMITE="${LIMITE:-30}"
MARCA="pegaso-probar-modelos-$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/$MARCA"
mkdir -p "$OUT"
log() { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
# La prueba corre DENTRO del contenedor de n8n como "node - <MARCA>". Si se corta la sesión (VPN) o se pulsa
# Ctrl+C, docker no siempre detiene ese proceso y seguiría cargando modelos en Ollama: se busca por su marca y se
# detiene al salir. La misma marca impide lanzar dos pruebas a la vez.
# Sin marca: "node -" a secas es una prueba suelta del kit anterior (2026-10-27), que no ponía marca.
pruebas() { docker top "$N8N" -eo pid,args 2>/dev/null | awk -v m="${1:-}" '$2 == "node" && $3 == "-" &&
    ((m == "" && (NF == 3 || $4 ~ /^pegaso-probar-modelos-/)) || (m != "" && $4 == m)) {print $1, (NF == 3 ? "sin-marca" : $4)}'; }
detener_prueba() { pruebas "$MARCA" | awk '{print $1}' | xargs -r kill 2>/dev/null; }
finish() {
    detener_prueba
    tar czf /tmp/pegaso-probar-modelos.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-probar-modelos.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-probar-modelos.tgz"
}
trap finish EXIT
trap 'echo "Interrumpida (Ctrl+C o sesión cortada): se detiene la prueba" >> "$OUT/resumen.txt"; exit 130' INT HUP TERM
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }

[ "$(id -u)" = 0 ] || { log "FALLO: ejecutar como root"; exit 1; }
[[ "$OLLAMA_URL" =~ ^https?://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] || {
    log "FALLO: indica la dirección de Ollama (recibí: '${OLLAMA_URL:-nada}'), por ejemplo: bash $0 http://RED-INT-C.14:11434"; exit 1; }
[[ "$MODELOS" =~ ^[A-Za-z0-9._:/\ -]+$ ]] || { log "FALLO: MODELOS solo admite nombres de modelo separados por espacios"; exit 1; }
[[ "$LIMITE" =~ ^[0-9]+$ ]] && [ "$LIMITE" -ge 1 ] && [ "$LIMITE" -le 100 ] || { log "FALLO: LIMITE debe ser un número de 1 a 100"; exit 1; }
for f in probar_modelos.js muestra.sql; do
    [ -f "$KIT/$f" ] || { log "FALLO: falta $f en $KIT"; exit 1; }
done
for c in "$PROD" "$N8N"; do
    docker ps --format '{{.Names}}' | grep -x "$c" > /dev/null || { log "FALLO: no está en ejecución $c"; exit 1; }
done
EN_CURSO="$(pruebas)"
if [ -n "$EN_CURSO" ]; then
    log "FALLO: ya hay una prueba corriendo en el contenedor de n8n (PID y marca: $(echo $EN_CURSO))."
    log "    Si es de una sesión cortada, detenla con: kill $(echo "$EN_CURSO" | awk '{print $1}' | xargs)"
    exit 1
fi

log "1/3 Acceso a Ollama desde el contenedor de n8n: $OLLAMA_URL"
VER="$(docker exec "$N8N" node -e "fetch('$OLLAMA_URL/api/version', {signal: AbortSignal.timeout(15000)}).then(r => r.json()).then(j => console.log(j.version)).catch(e => console.log('error: ' + (e.cause?.code || e.message)))" < /dev/null 2>&1 | tail -1)"
case "$VER" in
    error*|""|undefined) log "FALLO: n8n no llega a Ollama en $OLLAMA_URL (${VER:-sin respuesta})"; exit 1 ;;
esac
log "    OK: Ollama $VER"
if [[ "$OLLAMA_URL" =~ ^https?://$OLLAMA_PRODUCCION(:[0-9]+)?$ ]]; then
    COLA="$(P -At -c "SELECT string_agg(status || '=' || n, ', ' ORDER BY status) FROM (SELECT status, count(*) AS n FROM public.pegaso_ai_jobs WHERE status IN ('pending', 'running') GROUP BY status) s" < /dev/null 2>&1)"
    ACTIVA="$(P -At -c "SELECT count(*) FROM public.pegaso_ai_jobs WHERE status = 'running' OR finished_at > now() - interval '10 minutes'" < /dev/null 2>/dev/null)"
    log "    AVISO: es el Ollama de PRODUCCIÓN. Durante la prueba (alrededor de una hora) la cola de PEGASO espera su turno"
    log "    y cada cambio de modelo obliga a recargar. Cola ahora: ${COLA:-vacía}."
    if [ "${ACTIVA:-0}" != 0 ]; then
        log "    La cola SE ESTÁ PROCESANDO ($ACTIVA trabajos en curso o terminados en los últimos 10 min). Con 8 GB de RAM,"
        log "    los dos a la vez se estorban y pueden provocar otro OOM (2026-10-27). Mejor: en n8n despublica (sin borrar)"
        log "    \"PEGASO - Analizar cola IA - v0.6\", espera a que termine el trabajo en curso, prueba y vuelve a publicarlo."
    fi
    read -r -p "    Escribe PROBAR para seguir: " RESP
    [ "${RESP%$'\r'}" = PROBAR ] || { log "Cancelado: no se probó nada"; exit 1; }
fi

log "2/3 Muestra: el último contexto de hasta $LIMITE episodios ya analizados (solo lee)"
if ! P -At -v limite="$LIMITE" < "$KIT/muestra.sql" > "$OUT/muestra.json" 2> "$OUT/muestra_error.txt"; then
    tee -a "$OUT/resumen.txt" < "$OUT/muestra_error.txt"
    log "FALLO: no se pudo leer la muestra"; exit 1
fi
N="$(grep -o '"context_payload"' "$OUT/muestra.json" | wc -l)"
[ "$N" -ge 1 ] || { log "FALLO: la muestra está vacía"; exit 1; }
log "    $N trabajos"

log "3/3 Modelos: $MODELOS (el primero es la base). Alrededor de un minuto por caso y modelo."
# stdout del script (una línea JSON por resultado) -> resultados.jsonl; stderr (avance y resumen) -> pantalla y resumen.txt
{ printf 'const MUESTRA = '; cat "$OUT/muestra.json"; printf ';\n'; cat "$KIT/probar_modelos.js"; } \
    | docker exec -i -e OLLAMA_URL="$OLLAMA_URL" -e MODELOS="$MODELOS" "$N8N" node - "$MARCA" 2>&1 > "$OUT/resultados.jsonl" \
    | tee -a "$OUT/resumen.txt"
if grep -q "RESULTADO PRUEBA DE MODELOS: TERMINADA" "$OUT/resumen.txt"; then
    log "RESULTADO: PRUEBA TERMINADA (siguiente: copiar los resultados al PC y armar la hoja ciega)"
else
    log "RESULTADO: LA PRUEBA NO TERMINÓ: revisa los mensajes de arriba"
    exit 1
fi
