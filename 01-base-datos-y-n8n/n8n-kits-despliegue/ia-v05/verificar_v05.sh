#!/usr/bin/env bash
# =====================================================================
# PASO 4 de la cola IA v0.5 (unos 15 minutos después de publicar los 2
# workflows nuevos). Ejecutar como root en el servidor n8n:
#     bash verificar_v05.sh
# Solo lee. Comprueba que lo PUBLICADO es exactamente lo probado (huellas
# sha256) con sus credenciales, que nada publicado usa la cola v0.4 y que
# la cola v0.5 trabaja: encola P2+, analiza, guarda y reintenta. Muestra
# las 3 últimas evaluaciones para revisarlas a mano.
# Resultados: /tmp/pegaso-verificar-v05.tgz
# =====================================================================
set -uo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
OUT="/tmp/pegaso-verificar-v05-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
log() { echo "$*" | tee -a "$OUT/resumen.txt"; }
FAILS=0; WARN=0
bad()  { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
warn() { log "AVISO: $*"; WARN=$((WARN + 1)); }
finish() {
    tar czf /tmp/pegaso-verificar-v05.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null
    chmod 644 /tmp/pegaso-verificar-v05.tgz
    echo "Resultados: /tmp/pegaso-verificar-v05.tgz"
}
trap finish EXIT
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
for f in workflows.sh huellas.txt estado_cola.sql; do
    [ -f "$KIT/$f" ] || { echo "falta $f en $KIT"; exit 1; }
done
# shellcheck source=workflows.sh
source "$KIT/workflows.sh"

log "== $(TZ='<-05>5' date '+%Y-%m-%d %H:%M') (hora de Ecuador)"
log "== 1. Workflows publicados"
comprobar_workflows publicado

log "== 2. Cola"
P -At < "$KIT/estado_cola.sql" > "$OUT/estado.txt" 2>&1 || bad "no se pudo leer el estado de la cola"
sed 's/^/     /' "$OUT/estado.txt"
cnt() { P -At -c "$1"; }
V05="$(cnt "SELECT count(*) FROM public.pegaso_ai_jobs WHERE analysis_version = 'correlated-ai-0.5'")"
DONE="$(cnt "SELECT count(*) FROM public.pegaso_ai_jobs WHERE analysis_version = 'correlated-ai-0.5' AND status IN ('completed', 'failed')")"
STALE="$(cnt "SELECT count(*) FROM public.pegaso_ai_jobs WHERE status = 'running' AND started_at < now() - interval '20 minutes'")"
V04="$(cnt "SELECT count(*) FROM public.pegaso_ai_jobs WHERE analysis_version = 'correlated-ai-0.4' AND status IN ('pending', 'running')")"
P2UP="$(cnt "SELECT count(*) FROM public.priority_current_v1 WHERE priority IN ('P2', 'P3', 'P4') AND disposition = 'ninguna'")"
[ "$V04" = "0" ] && log "OK   cola v0.4 cerrada (sin pendientes ni en curso)" || bad "quedan $V04 trabajos v0.4 pendientes o en curso (paso 3: activar_v05.sh)"
if [ "$P2UP" = "0" ]; then
    log "OK   no hay episodios P2+ sin disposición autorizada: nada que encolar"
elif [ "$V05" -gt 0 ]; then
    log "OK   la cola v0.5 encoló $V05 trabajo(s) ($P2UP episodios P2+ vigentes)"
else
    bad "hay $P2UP episodios P2+ y ningún trabajo v0.5: ¿está publicado \"$WF_Q\"? (o ejecútalo con Execute workflow)"
fi
if [ "$V05" -gt 0 ]; then
    [ "$DONE" -gt 0 ] && log "OK   el analizador v0.5 ya procesó $DONE trabajo(s)" \
        || warn "aún no hay trabajos v0.5 procesados: ¿está publicado \"$WF_A\"? Repite en 10 minutos"
fi
[ "$STALE" = "0" ] && log "OK   ningún trabajo lleva más de 20 minutos en curso" \
    || bad "hay un trabajo en curso desde hace más de 20 minutos (n8n se interrumpió?): revisar la ejecución en n8n"

echo
if [ "$FAILS" = 0 ] && [ "$WARN" = 0 ]; then
    log "RESULTADO: COLA IA v0.5 VERIFICADA (revisa a mano las evaluaciones mostradas: la IA explica, no decide)"
elif [ "$FAILS" = 0 ]; then
    log "RESULTADO: SIN FALLOS, $WARN AVISO(S): repetir más tarde"
else
    log "RESULTADO: $FAILS PROBLEMA(S)"
    exit 1
fi
