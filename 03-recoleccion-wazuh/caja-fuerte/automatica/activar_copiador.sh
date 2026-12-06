#!/usr/bin/env bash
# =====================================================================
# PASO 5 de la caja fuerte automática. Ejecutar como root en el servidor
# Wazuh, en una sesión SSH interactiva:   bash activar_copiador.sh
#   1. Ensayo con 20 pendientes (--dry-run): copia del Indexer pero no envía nada.
#   2. Confirmación APLICAR.
#   3. Primer lote real de 50 y comprobación de que se guardaron.
#   4. Enciende el temporizador (cada 5 min, lotes de 500).
# Apagar en cualquier momento:  systemctl disable --now pegaso-evidence-retriever.timer
# =====================================================================
set -euo pipefail

RETR=/opt/pegaso/wazuh/pipeline/pegaso_evidence_retriever.py
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-copiador-activacion-$TS"
mkdir -p "$OUT"
log()  { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-copiador-activacion.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-copiador-activacion.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-copiador-activacion.tgz"
}
trap finish EXIT
stat_of() { grep '^STATS' "$1" | tail -n 1 | tr ' ' '\n' | grep "^$2=" | cut -d= -f2; }

[ "$(id -u)" = 0 ] || fail "ejecutar como root"
[ -f /etc/pegaso/evidence.env ] && [ -f "$RETR" ] && [ -f /etc/systemd/system/pegaso-evidence-retriever.timer ] \
    || fail "falta la instalación (ejecutar antes instalar_copiador.sh)"

log "1/4 Ensayo con 20 pendientes (no envía nada)"
python3 "$RETR" --dry-run --limit 20 > "$OUT/ensayo.txt" 2>&1 || { cat "$OUT/ensayo.txt"; fail "el ensayo falló; nada activado"; }
sed 's/^/    /' "$OUT/ensayo.txt" | tee -a "$OUT/resumen.txt"
[ "$(stat_of "$OUT/ensayo.txt" pending)" -gt 0 ] || fail "n8n no devolvió pendientes (¿workflow publicado? ¿clave correcta?)"
[ "$(stat_of "$OUT/ensayo.txt" ok)" -gt 0 ] || fail "ningún original encontrado en el Indexer en el ensayo"

log "2/4 Confirmación del operador"
printf "  Se copiará un primer lote de 50 originales a la caja fuerte (no se pueden borrar) y se encenderá el temporizador. Escriba APLICAR: "
ANSWER=""
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; nada activado"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; nada activado"

log "3/4 Primer lote real (50)"
python3 "$RETR" --limit 50 > "$OUT/lote1.txt" 2>&1 || { cat "$OUT/lote1.txt"; fail "el primer lote falló; temporizador apagado"; }
sed 's/^/    /' "$OUT/lote1.txt" | tee -a "$OUT/resumen.txt"
[ "$(stat_of "$OUT/lote1.txt" stored)" -gt 0 ] || fail "n8n no guardó ningún original; temporizador apagado"

log "4/4 Encendiendo el temporizador"
systemctl enable --now pegaso-evidence-retriever.timer
systemctl list-timers pegaso-evidence-retriever.timer --no-pager | tee -a "$OUT/resumen.txt" | sed 's/^/    /'
log "RESULTADO: COPIADOR ACTIVO (cada 5 min, lotes de 500)"
log "Seguimiento:  journalctl -u pegaso-evidence-retriever.service -o cat | grep STATS | tail"
