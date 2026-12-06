#!/usr/bin/env bash
# =====================================================================
# Instalar la versión de pegaso_destination_discovery.py que envía a n8n
# la referencia al registro original de archives.json.
# Ejecutar como root en el servidor Wazuh, en una sesión SSH interactiva:
#     bash instalar_discovery.sh
#
#   0. Comprobaciones: la versión instalada es la esperada (d9c1208a…),
#      el servicio ejecuta ese archivo y el timer está activo.
#   1. Prueba sintética: versión instalada frente a la nueva (sin red).
#   2. Prueba con datos reales: últimos 50 MB de archives.json, solo lectura.
#   3. Respaldo del archivo instalado en /root/pegaso-backups/discovery-origen/.
#   4. Confirmación APLICAR.
#   5. Sustitución atómica del archivo (no se reinicia nada: el timer lo
#      ejecuta cada minuto y la siguiente ejecución usa la versión nueva).
#   6. Revisión de las primeras ejecuciones. Si el script nuevo falla
#      (Traceback), se restaura automáticamente la versión anterior.
# Vuelta atrás manual: bash revertir_discovery.sh
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
TARGET=/opt/pegaso/wazuh/pipeline/pegaso_destination_discovery.py
UNIT=pegaso-destination-discovery
OLD_SHA=d9c1208a305bf16d6ee5301765765f324bb4b757be39672ab184972af83dd825
NEW_SHA=a86215db6f523accb900b566e7e33005b590d0ece80561bb1f8257730fee8e3a
BK=/root/pegaso-backups/discovery-origen
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-discovery-origen-$TS"
mkdir -p "$OUT"

log()  { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-discovery-origen-instalacion.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-discovery-origen-instalacion.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-discovery-origen-instalacion.tgz"
}
trap finish EXIT
trap 'log "FALLO inesperado en la línea $LINENO (ver resumen)"' ERR
sha() { sha256sum < "$1" | cut -d' ' -f1; }
wait_idle() {
    for _ in $(seq 1 60); do
        [ "$(systemctl is-active "$UNIT.service" 2>/dev/null || true)" != "activating" ] && return 0
        sleep 1
    done
    return 1
}
replace_with() {  # $1 = archivo fuente, $2 = sha256 esperado
    local tmp
    tmp="$(dirname "$TARGET")/.pegaso_destination_discovery.py.tmp"
    cp -p "$TARGET" "$tmp"          # mismo dueño y permisos
    cat "$1" > "$tmp"
    [ "$(sha "$tmp")" = "$2" ] || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$TARGET"
}

log "0/6 Comprobaciones"
[ "$(id -u)" = 0 ] || fail "ejecutar como root"
[ -f "$TARGET" ] || fail "no existe $TARGET"
[ "$(sha "$KIT/pegaso_destination_discovery.py")" = "$NEW_SHA" ] || fail "el archivo del kit no es la versión revisada"
CUR="$(sha "$TARGET")"
if [ "$CUR" = "$NEW_SHA" ]; then log "La versión nueva ya está instalada: no se hace nada"; exit 0; fi
[ "$CUR" = "$OLD_SHA" ] || fail "la versión instalada ($CUR) no es la esperada; no se toca nada"
log "    OK: versión instalada = d9c1208a… (la registrada en Git)"
systemctl cat "$UNIT.service" > "$OUT/unidad.txt" 2>&1 || fail "no existe el servicio $UNIT"
grep -q "^ExecStart=.*$TARGET" "$OUT/unidad.txt" || fail "el servicio $UNIT no ejecuta $TARGET"
systemctl is-active --quiet "$UNIT.timer" || fail "el timer $UNIT.timer no está activo"
log "    OK: $UNIT.timer activo y ejecuta $TARGET"
journalctl -u "$UNIT.service" --since "24 hours ago" -o cat 2>/dev/null | grep '^STATS' > "$OUT/stats_24h.txt" || true
SENT24="$(awk '{for (i = 1; i <= NF; i++) if ($i ~ /^sent=/) {split($i, a, "="); s += a[2]}} END {print s + 0}' "$OUT/stats_24h.txt")"
log "    Envíos a n8n en las últimas 24 h: $SENT24 (ejecuciones: $(wc -l < "$OUT/stats_24h.txt"))"
tail -n 2 "$OUT/stats_24h.txt" | sed 's/^/    última: /' | tee -a "$OUT/resumen.txt"
df -h /var/ossec /root > "$OUT/disco.txt" 2>&1 || true
sed 's/^/    /' "$OUT/disco.txt"

log "1/6 Prueba sintética (versión instalada frente a la nueva, sin red)"
python3 "$KIT/test_script.py" "$TARGET" "$KIT/pegaso_destination_discovery.py" > "$OUT/prueba_sintetica.txt" 2>&1 \
    || { tail -n 15 "$OUT/prueba_sintetica.txt"; fail "la prueba sintética falló; producción sin cambios"; }
grep -q '^RESULTADO: TODO OK' "$OUT/prueba_sintetica.txt" || fail "prueba sintética sin resultado OK"
log "    OK: $(grep -c '^OK' "$OUT/prueba_sintetica.txt") comprobaciones"

log "2/6 Prueba con datos reales (últimos 50 MB de archives.json, solo lectura)"
python3 "$KIT/probar_en_wazuh.py" "$TARGET" "$KIT/pegaso_destination_discovery.py" 50 > "$OUT/prueba_datos_reales.txt" 2>&1 \
    || { cat "$OUT/prueba_datos_reales.txt"; fail "la prueba con datos reales falló; producción sin cambios"; }
sed 's/^/    /' "$OUT/prueba_datos_reales.txt" | tee -a "$OUT/resumen.txt"

log "3/6 Respaldo"
mkdir -p "$BK" && chmod 700 /root/pegaso-backups "$BK"
BACKUP="$BK/pegaso_destination_discovery.py.$TS"
cp -p "$TARGET" "$BACKUP"
[ "$(sha "$BACKUP")" = "$OLD_SHA" ] || fail "el respaldo no coincide; producción sin cambios"
log "    OK: $BACKUP"

log "4/6 Confirmación del operador"
echo
echo "  Se sustituirá $TARGET"
echo "  por la versión que envía a n8n la referencia al registro original."
echo "  No se reinicia ningún servicio. Vuelta atrás: bash $KIT/revertir_discovery.sh"
printf "  Escriba APLICAR para continuar: "
ANSWER=""
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
log "    Confirmado por el operador"

log "5/6 Instalación"
wait_idle || fail "hay una ejecución de $UNIT en curso desde hace más de 60 s; producción sin cambios"
SINCE="$(date '+%Y-%m-%d %H:%M:%S')"
replace_with "$KIT/pegaso_destination_discovery.py" "$NEW_SHA" || fail "no se pudo copiar el archivo nuevo; producción sin cambios"
log "    OK: instalada la versión nueva ($NEW_SHA)"

log "6/6 Primeras ejecuciones con la versión nueva (hasta 4 min)"
for _ in $(seq 1 48); do
    sleep 5
    journalctl -u "$UNIT.service" --since "$SINCE" -o cat > "$OUT/journal_despues.txt" 2>/dev/null || true
    grep -q 'Traceback' "$OUT/journal_despues.txt" && break
    [ "$(grep -c '^STATS' "$OUT/journal_despues.txt" || true)" -ge 2 ] && break
done
grep -v '^SENT \|^HTTP ' "$OUT/journal_despues.txt" | tail -n 20 > "$OUT/journal_resumen.txt" || true

if grep -q 'Traceback' "$OUT/journal_despues.txt"; then
    wait_idle || true
    replace_with "$BACKUP" "$OLD_SHA" && log "    Se restauró la versión anterior" || log "    ¡NO se pudo restaurar! Ejecutar revertir_discovery.sh"
    cat "$OUT/journal_resumen.txt"
    fail "el script nuevo dio un error (Traceback)"
fi

NSTATS="$(grep -c '^STATS' "$OUT/journal_despues.txt" || true)"
SENT="$(awk '/^STATS/ {for (i = 1; i <= NF; i++) if ($i ~ /^sent=/) {split($i, a, "="); s += a[2]}} END {print s + 0}' "$OUT/journal_despues.txt")"
ERRS="$(awk '/^STATS/ {for (i = 1; i <= NF; i++) if ($i ~ /^send_errors=/) {split($i, a, "="); s += a[2]}} END {print s + 0}' "$OUT/journal_despues.txt")"
REFS="$(grep '^SENT ' "$OUT/journal_despues.txt" | grep -c '"archive_sha256"' || true)"
LEAK="$(grep '^SENT ' "$OUT/journal_despues.txt" | grep -c '"archive_record"' || true)"
grep '^STATS' "$OUT/journal_despues.txt" | sed 's/^/    /' | tee -a "$OUT/resumen.txt"
log "    Ejecuciones: $NSTATS; enviados: $SENT; con referencia al original: $REFS; errores de envío: $ERRS"
[ "$LEAK" = "0" ] || log "AVISO: el registro original aparece en el journal ($LEAK líneas)"

if [ "$NSTATS" -lt 1 ]; then
    log "AVISO: aún no hubo ejecuciones; revisar con: journalctl -u $UNIT.service -n 20"
elif [ "$ERRS" != "0" ]; then
    grep '^POST_ERROR' "$OUT/journal_despues.txt" | tail -n 3 | tee -a "$OUT/resumen.txt"
    log "AVISO: hubo errores de envío a n8n. El script los reintenta solo; si persisten, revisar n8n o revertir"
elif [ "$SENT" -gt 0 ] && [ "$REFS" = "0" ]; then
    log "AVISO: se enviaron eventos sin referencia (probablemente de una ejecución iniciada antes del cambio); repetir la revisión con: journalctl -u $UNIT.service -n 20"
else
    log "RESULTADO: DISCOVERY NUEVO INSTALADO Y FUNCIONANDO"
fi
