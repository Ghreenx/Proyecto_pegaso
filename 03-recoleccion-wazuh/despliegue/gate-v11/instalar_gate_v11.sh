#!/usr/bin/env bash
# =====================================================================
# Prioridad v1.1 en Wazuh: gate y normalizador (aprobado por Leonardo el 2026-10-16,
# docs/fase3/utm-v1.1-diagnostico-y-diseno.md). Ejecutar como root en el servidor
# Wazuh, en una sesión SSH interactiva:   bash instalar_gate_v11.sh
#
#   0. Comprobaciones: los instalados son los registrados en Git; el servicio
#      pegaso-pipeline está activo y usa esos archivos.
#   1. Prueba sintética: instalados frente a nuevos (sin red).
#   2. Prueba con datos reales: últimos 50 MB de alerts.json, solo lectura.
#   3. Respaldo de los dos archivos en /root/pegaso-backups/gate-v11/.
#   4. Confirmación APLICAR (avisa de que reinicia pegaso-pipeline).
#   5. Sustitución de los dos archivos y reinicio de pegaso-pipeline (unos
#      segundos; retoma alerts.json donde iba y no reenvía lo ya enviado).
#   6. Revisión de 60 s: si hay un error (Traceback) o el servicio se para,
#      se restauran solos los archivos anteriores y se reinicia otra vez.
#   7. Comprobación en vivo: los errores de FortiGuard llegan a salud del sensor.
# Qué cambia: el antivirus de FortiGate (UTM virus/infected) pasa a evidencia base
# y los errores de clasificación de FortiGuard (ftgd_err) a salud del sensor; el
# normalizador guarda el nombre del virus. Vuelta atrás: bash revertir_gate_v11.sh
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
TARGET_DIR=/opt/pegaso/wazuh/normalizer
PIPELINE=/opt/pegaso/wazuh/pipeline/pegaso_pipeline.py
UNIT=pegaso-pipeline
BK=/root/pegaso-backups/gate-v11
LIVE_HEALTH=/tmp/pegaso-health-live.jsonl
LIVE_CONTEXT=/tmp/pegaso-context-live.jsonl
WATCH_SECONDS=60
HEALTH_WAIT=300
declare -A OLD_SHA=([pegaso_gate.py]=7f81449cab4c84e32406ae4106878cea893a58dceff28fd6d53d515d4461cf0f
                    [pegaso_normalizer.py]=8dda3ec384ea8cc51d377b85024a59ac64abf89352c25a0d2845bf37f7fcc2d9)
declare -A NEW_SHA=([pegaso_gate.py]=b8f5c202e616327d00a17814d5afd0f5ad3e8f1e2644af422675020eff6ddc9a
                    [pegaso_normalizer.py]=8df1b11a2614ea28f4a4c51ab08730d047fa4de4055c88f48064183ff4c6bf60)
FILES=(pegaso_gate.py pegaso_normalizer.py)
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-gate-v11-$TS"
mkdir -p "$OUT"

log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-gate-v11-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-gate-v11-resultado.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-gate-v11-resultado.tgz"
}
trap finish EXIT
trap 'log "FALLO inesperado en la línea $LINENO (ver resumen)"' ERR
sha() { sha256sum < "$1" | cut -d' ' -f1; }
install_set() {  # $1 = carpeta fuente; $2 = nombre del array de sha256 esperados
    local f tmp src want
    for f in "${FILES[@]}"; do
        src="$1/$f"
        if [ "$2" = NEW_SHA ]; then want="${NEW_SHA[$f]}"; else want="${OLD_SHA[$f]}"; fi
        tmp="$TARGET_DIR/.$f.tmp"
        cp -p "$TARGET_DIR/$f" "$tmp"          # mismo dueño y permisos
        cat "$src" > "$tmp"
        [ "$(sha "$tmp")" = "$want" ] || { rm -f "$tmp"; return 1; }
        mv -f "$tmp" "$TARGET_DIR/$f"
    done
}
restart_ok() {
    systemctl restart "$UNIT.service" || return 1
    sleep 3
    systemctl is-active --quiet "$UNIT.service"
}

log "0/7 Comprobaciones"
[ "$(id -u)" = 0 ] || fail "ejecutar como root"
for f in "${FILES[@]}"; do
    [ -f "$TARGET_DIR/$f" ] || fail "no existe $TARGET_DIR/$f"
    [ "$(sha "$KIT/nuevo/$f")" = "${NEW_SHA[$f]}" ] || fail "el $f del kit no es la versión revisada"
done
CUR_NEW=0; CUR_OLD=0
for f in "${FILES[@]}"; do
    cur="$(sha "$TARGET_DIR/$f")"
    echo "$f $cur" >> "$OUT/instalados.sha256"
    [ "$cur" = "${NEW_SHA[$f]}" ] && CUR_NEW=$((CUR_NEW + 1))
    [ "$cur" = "${OLD_SHA[$f]}" ] && CUR_OLD=$((CUR_OLD + 1))
done
if [ "$CUR_NEW" = 2 ]; then log "La versión v1.1 ya está instalada: no se hace nada"; exit 0; fi
if [ "$CUR_OLD" != 2 ]; then
    mkdir -p "$OUT/instalados"
    for f in "${FILES[@]}"; do cp -p "$TARGET_DIR/$f" "$OUT/instalados/"; done
    fail "los archivos instalados no son los registrados en Git (copiados en el resultado para revisarlos); no se toca nada"
fi
log "    OK: instalados = los registrados en Git (gate 1.0)"
systemctl cat "$UNIT.service" > "$OUT/unidad.txt" 2>&1 || fail "no existe el servicio $UNIT"
grep -q "^ExecStart=.*$PIPELINE" "$OUT/unidad.txt" || fail "el servicio $UNIT no ejecuta $PIPELINE"
grep -q '"normalizer"' "$PIPELINE" || fail "$PIPELINE no carga los módulos de $TARGET_DIR"
systemctl is-active --quiet "$UNIT.service" || fail "el servicio $UNIT no está activo; no se toca nada"
log "    OK: $UNIT activo y usa $TARGET_DIR"
journalctl -u "$UNIT.service" -n 20 -o cat > "$OUT/journal_antes.txt" 2>/dev/null || true
df -h /tmp /root > "$OUT/disco.txt" 2>&1 || true

log "1/7 Prueba sintética (instalados frente a nuevos, sin red)"
python3 "$KIT/test_gate_v11.py" "$TARGET_DIR" "$KIT/nuevo" > "$OUT/prueba_sintetica.txt" 2>&1 \
    || { tail -n 15 "$OUT/prueba_sintetica.txt"; fail "la prueba sintética falló; producción sin cambios"; }
grep -q '^RESULTADO: TODO OK' "$OUT/prueba_sintetica.txt" || fail "prueba sintética sin resultado OK"
log "    OK: $(grep -c '^OK' "$OUT/prueba_sintetica.txt") comprobaciones"

log "2/7 Prueba con datos reales (últimos 50 MB de alerts.json, solo lectura)"
python3 "$KIT/probar_en_wazuh.py" "$TARGET_DIR" "$KIT/nuevo" 50 > "$OUT/prueba_datos_reales.txt" 2>&1 \
    || { cat "$OUT/prueba_datos_reales.txt"; fail "la prueba con datos reales no salió OK; producción sin cambios"; }
sed 's/^/    /' "$OUT/prueba_datos_reales.txt" | tee -a "$OUT/resumen.txt"

log "3/7 Respaldo"
mkdir -p "$BK" && chmod 700 /root/pegaso-backups "$BK"
for f in "${FILES[@]}"; do
    cp -p "$TARGET_DIR/$f" "$BK/$f.$TS"
    [ "$(sha "$BK/$f.$TS")" = "${OLD_SHA[$f]}" ] || fail "el respaldo de $f no coincide; producción sin cambios"
done
mkdir -p "$BK/anterior-$TS" && for f in "${FILES[@]}"; do cp -p "$BK/$f.$TS" "$BK/anterior-$TS/$f"; done
log "    OK: $BK/*.$TS"

log "4/7 Confirmación del operador"
echo
echo "  Se sustituirán $TARGET_DIR/pegaso_gate.py y pegaso_normalizer.py (v1.1) y se"
echo "  REINICIARÁ el servicio $UNIT (unos segundos; retoma alerts.json donde iba y no"
echo "  reenvía lo ya enviado). Vuelta atrás: bash $KIT/revertir_gate_v11.sh"
printf "  Escriba APLICAR para continuar: "
ANSWER=""
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
log "    Confirmado por el operador"

log "5/7 Instalación y reinicio de $UNIT"
HEALTH_SIZE="$(stat -c %s "$LIVE_HEALTH" 2>/dev/null || echo 0)"
CONTEXT_SIZE="$(stat -c %s "$LIVE_CONTEXT" 2>/dev/null || echo 0)"
install_set "$KIT/nuevo" NEW_SHA || fail "no se pudieron copiar los archivos nuevos; revisar con revertir_gate_v11.sh"
python3 -m py_compile "$TARGET_DIR/pegaso_gate.py" "$TARGET_DIR/pegaso_normalizer.py" \
    || { install_set "$BK/anterior-$TS" OLD_SHA; fail "los archivos nuevos no compilan: se restauraron los anteriores (sin reiniciar)"; }
SINCE="$(date '+%Y-%m-%d %H:%M:%S')"
if ! restart_ok; then
    install_set "$BK/anterior-$TS" OLD_SHA && restart_ok && log "    Se restauró la versión anterior y $UNIT volvió a arrancar" \
        || log "    ¡NO se pudo restaurar! Ejecutar revertir_gate_v11.sh"
    fail "$UNIT no arrancó con la versión nueva"
fi
log "    OK: v1.1 instalada y $UNIT activo"

log "6/7 Revisión de $WATCH_SECONDS s"
for _ in $(seq 1 $((WATCH_SECONDS / 5))); do
    sleep 5
    journalctl -u "$UNIT.service" --since "$SINCE" -o cat > "$OUT/journal_despues.txt" 2>/dev/null || true
    grep -q 'Traceback' "$OUT/journal_despues.txt" && break
    systemctl is-active --quiet "$UNIT.service" || break
done
if grep -q 'Traceback' "$OUT/journal_despues.txt" || ! systemctl is-active --quiet "$UNIT.service"; then
    tail -n 20 "$OUT/journal_despues.txt" | tee -a "$OUT/resumen.txt"
    install_set "$BK/anterior-$TS" OLD_SHA && restart_ok && log "    Se restauró la versión anterior y $UNIT volvió a arrancar" \
        || log "    ¡NO se pudo restaurar! Ejecutar revertir_gate_v11.sh"
    fail "la versión nueva dio un error o $UNIT se paró"
fi
log "    OK: sin errores y $UNIT activo"

log "7/7 Comprobación en vivo (hasta $((HEALTH_WAIT / 60)) min): errores de FortiGuard en salud del sensor"
NEW_HEALTH=0
for _ in $(seq 1 $((HEALTH_WAIT / 10))); do
    NEW_HEALTH="$(tail -c +$((HEALTH_SIZE + 1)) "$LIVE_HEALTH" 2>/dev/null | grep -c 'fortigate_rating_error_health' || true)"
    [ "$NEW_HEALTH" -ge 1 ] && break
    sleep 10
done
OLD_CONTEXT="$(tail -c +$((CONTEXT_SIZE + 1)) "$LIVE_CONTEXT" 2>/dev/null | grep -c 'fortigate_rating_error_context' || true)"
AV_NEW="$(tail -c +$((CONTEXT_SIZE + 1)) "$LIVE_CONTEXT" 2>/dev/null | grep 'fortigate_high_risk_blocked_context' | grep -c '"subtype": "virus"' || true)"
log "    Desde el reinicio: $NEW_HEALTH en salud del sensor (fortigate_rating_error_health); $OLD_CONTEXT todavía como contexto"
journalctl -u "$UNIT.service" --since "$SINCE" -o cat > "$OUT/journal_despues.txt" 2>/dev/null || true
if [ "$NEW_HEALTH" -ge 1 ] && [ "$OLD_CONTEXT" = 0 ] && [ "$AV_NEW" = 0 ]; then
    log "RESULTADO: GATE v1.1 INSTALADO Y FUNCIONANDO"
elif [ "$NEW_HEALTH" = 0 ]; then
    log "AVISO: en $((HEALTH_WAIT / 60)) min no llegó ningún error de FortiGuard (puede no haber navegación); revisar más tarde con:"
    log "       grep -c fortigate_rating_error_health $LIVE_HEALTH"
else
    log "AVISO: siguen llegando eventos con la ruta antigua; revisar journalctl -u $UNIT.service -n 50"
fi
