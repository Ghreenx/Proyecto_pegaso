#!/usr/bin/env bash
# =====================================================================
# Rescate de alertas que no están en el Indexer. PASO 3 de 3.
# Ejecutar como root en el servidor n8n, en una sesión interactiva:
#     bash cargar_alertas.sh /tmp/pegaso-alertas-resultado.tgz
#   1. Ensayo: carga y verificación dentro de una transacción que se deshace.
#   2. Confirmación APLICAR.
#   3. Carga real en evidence_original (append-only: no se puede borrar).
# Resultados: /tmp/pegaso-alertas-carga.tgz
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
TGZ="${1:-/tmp/pegaso-alertas-resultado.tgz}"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-alertas-carga-$TS"
mkdir -p "$OUT/entrada"
log()  { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-alertas-carga.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-alertas-carga.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-alertas-carga.tgz"
}
trap finish EXIT
P() { docker exec -i pegaso-postgres sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }

[ -s "$TGZ" ] || fail "no existe $TGZ (copiarlo desde el servidor Wazuh)"
tar xzf "$TGZ" -C "$OUT/entrada"
JSONL="$(find "$OUT/entrada" -name rescate.jsonl | head -n 1)"
[ -s "$JSONL" ] || fail "el resultado no contiene rescate.jsonl"
grep '"tipo": "alerta"' "$JSONL" | grep -o '"estado": "[a-z_]*"' | sort | uniq -c | sed 's/^/    /' | tee -a "$OUT/resumen.txt"

stream() {  # $1 = COMMIT o ROLLBACK
    echo "BEGIN;"
    cat "$KIT/cargar_pre.sql"
    grep -E '"(tipo)": "(alerta|archivo)"' "$JSONL"
    printf '%s\n' '\.'
    cat "$KIT/cargar_alertas_post.sql"
    echo "$1;"
}

log "1/3 Ensayo (se deshace)"
stream ROLLBACK | P -At > "$OUT/ensayo.log" 2>&1 || { cat "$OUT/ensayo.log"; fail "el ensayo falló; producción sin cambios"; }
sed 's/^/    /' "$OUT/ensayo.log" | tee -a "$OUT/resumen.txt"
grep -q 'OK: .* originales en la caja fuerte' "$OUT/ensayo.log" || fail "ensayo sin confirmación OK"

log "2/3 Confirmación del operador"
printf "  Los originales validados se guardarán en evidence_original (no se pueden borrar). Escriba APLICAR: "
ANSWER=""
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"

log "3/3 Carga"
stream COMMIT | P -At > "$OUT/carga.log" 2>&1 || { cat "$OUT/carga.log"; fail "la carga falló y se revirtió; producción sin cambios"; }
sed 's/^/    /' "$OUT/carga.log" | tee -a "$OUT/resumen.txt"
log "    evidence_original ahora: $(P -At -c 'SELECT count(*) FROM public.evidence_original') filas"
log "RESULTADO: ALERTAS RESCATADAS Y CARGADAS"
