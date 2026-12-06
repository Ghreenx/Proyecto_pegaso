#!/usr/bin/env bash
# =====================================================================
# Normalizador: pasar los destinos y puertos de la anomalía a extensions.behavioral (Parte 2).
# Sustituye /opt/pegaso/wazuh/normalizer/pegaso_normalizer.py (sobre la versión v1.1) y
# REINICIA pegaso-pipeline. Con respaldo y restauración automática si falla.
# Ejecutar como root en el servidor de Wazuh/pipeline, en una sesión interactiva:
#     bash instalar_normalizador.sh
#   0. Comprobaciones (kit = versión revisada; instalado = v1.1; servicio activo y usa el módulo).
#   1. Respaldo del archivo actual.
#   2. py_compile del nuevo.
#   3. Confirmación APLICAR (avisa de que reinicia pegaso-pipeline).
#   4. Sustitución + reinicio.
#   5. Revisión de 60 s: si hay Traceback o el servicio se para, restaura y reinicia.
# Solo añade dos campos (destinos, puertos) al bloque behavioral; no cambia nada más del
# normalizador. Requiere la migración 020 en la base y la NDR nueva en el sensor.
# =====================================================================
set -uo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
TARGET_DIR=/opt/pegaso/wazuh/normalizer
PIPELINE=/opt/pegaso/wazuh/pipeline/pegaso_pipeline.py
UNIT=pegaso-pipeline
F=pegaso_normalizer.py
OLD_SHA=8df1b11a2614ea28f4a4c51ab08730d047fa4de4055c88f48064183ff4c6bf60
NEW_SHA=d4e97686959460c36df3f7c73409ede38c39eaaa23085a94b69a61c62dd803be
WATCH_SECONDS=60
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BK="/root/pegaso-backups/normalizador-$TS"
OUT="/tmp/pegaso-normalizador-anomalia-$TS"
mkdir -p "$OUT"
log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-normalizador-anomalia-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-normalizador-anomalia-resultado.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-normalizador-anomalia-resultado.tgz"
}
trap finish EXIT
sha() { sha256sum < "$1" | cut -d' ' -f1; }
instalar() { cat "$1" > "$TARGET_DIR/$F"; }   # conserva dueño y permisos del archivo existente
restart_ok() { systemctl restart "$UNIT.service" || return 1; sleep 3; systemctl is-active --quiet "$UNIT.service"; }

[ "$(id -u)" = 0 ] || fail "ejecutar como root"

log "0/5 Comprobaciones"
[ -f "$TARGET_DIR/$F" ] || fail "no existe $TARGET_DIR/$F"
[ -f "$KIT/$F" ] || fail "falta $F en el kit"
[ "$(sha "$KIT/$F")" = "$NEW_SHA" ] || fail "el $F del kit no es la versión revisada"
CUR="$(sha "$TARGET_DIR/$F")"; echo "$F $CUR" > "$OUT/instalado.sha256"
[ "$CUR" = "$NEW_SHA" ] && { log "La versión nueva ya está instalada: no se hace nada"; exit 0; }
if [ "$CUR" != "$OLD_SHA" ]; then
    cp -p "$TARGET_DIR/$F" "$OUT/$F.instalado"
    fail "el $F instalado no es la versión v1.1 esperada (copiado en el resultado para revisarlo); no se toca nada"
fi
systemctl cat "$UNIT.service" > "$OUT/unidad.txt" 2>&1 || fail "no existe el servicio $UNIT"
grep -q "^ExecStart=.*$PIPELINE" "$OUT/unidad.txt" || fail "el servicio $UNIT no ejecuta $PIPELINE"
grep -q '"normalizer"' "$PIPELINE" || fail "$PIPELINE no carga los módulos de $TARGET_DIR"
systemctl is-active --quiet "$UNIT.service" || fail "el servicio $UNIT no está activo; no se toca nada"
log "    OK: instalado = v1.1; $UNIT activo y usa $TARGET_DIR"

log "1/5 Respaldo"
mkdir -p "$BK" && chmod 700 /root/pegaso-backups "$BK"
cp -p "$TARGET_DIR/$F" "$BK/$F"
[ "$(sha "$BK/$F")" = "$OLD_SHA" ] || fail "el respaldo no coincide; producción sin cambios"
log "    OK: $BK/$F"

log "2/5 py_compile del nuevo"
python3 -m py_compile "$KIT/$F" || fail "el archivo nuevo no compila; producción sin cambios"

log "3/5 Confirmación del operador"
echo
echo "  Se sustituye $TARGET_DIR/$F (añade destinos y puertos al bloque behavioral) y se"
echo "  REINICIA $UNIT (unos segundos; retoma alerts.json donde iba). Respaldo: $BK/$F"
printf "  Escriba APLICAR para continuar: "
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
log "    Confirmado por el operador"

log "4/5 Instalación y reinicio de $UNIT"
instalar "$KIT/$F"
[ "$(sha "$TARGET_DIR/$F")" = "$NEW_SHA" ] || { cp -p "$BK/$F" "$TARGET_DIR/$F"; fail "la copia no coincide; se restauró el respaldo"; }
python3 -m py_compile "$TARGET_DIR/$F" || { cp -p "$BK/$F" "$TARGET_DIR/$F"; fail "no compila tras copiar; se restauró el respaldo (sin reiniciar)"; }
SINCE="$(date '+%Y-%m-%d %H:%M:%S')"
if ! restart_ok; then
    cp -p "$BK/$F" "$TARGET_DIR/$F" && restart_ok && log "    Se restauró la versión anterior y $UNIT volvió a arrancar" || log "    ¡NO se pudo restaurar! Revisar a mano"
    fail "$UNIT no arrancó con la versión nueva"
fi
log "    OK: instalado y $UNIT activo"

log "5/5 Revisión de $WATCH_SECONDS s"
for _ in $(seq 1 $((WATCH_SECONDS / 5))); do
    sleep 5
    journalctl -u "$UNIT.service" --since "$SINCE" -o cat > "$OUT/journal.txt" 2>/dev/null || true
    grep -q 'Traceback' "$OUT/journal.txt" && break
    systemctl is-active --quiet "$UNIT.service" || break
done
if grep -q 'Traceback' "$OUT/journal.txt" || ! systemctl is-active --quiet "$UNIT.service"; then
    tail -n 20 "$OUT/journal.txt" | tee -a "$OUT/resumen.txt"
    cp -p "$BK/$F" "$TARGET_DIR/$F" && restart_ok && log "    Se restauró la versión anterior y $UNIT volvió a arrancar" || log "    ¡NO se pudo restaurar! Revisar a mano"
    fail "la versión nueva dio un error o $UNIT se paró"
fi
log "    OK: sin errores y $UNIT activo"
log "RESULTADO: NORMALIZADOR ACTUALIZADO (destinos y puertos en extensions.behavioral)"
