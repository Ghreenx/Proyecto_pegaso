#!/usr/bin/env bash
# =====================================================================
# NDR: capturar los destinos y puertos de la anomalía (Parte 2). SOLO el sensor (sensor).
# Sustituye build_features.py, score_iforest.py y build_behavioral_evidence.py en /opt/ndr,
# con respaldo y verificación, y vuelve a ejecutar la NDR una vez. Si algo falla, restaura solo.
# Ejecutar como root en el sensor, en una sesión interactiva:   bash instalar_ndr.sh
#   0. Comprobaciones (archivos del kit = versión revisada; existe /opt/ndr y el servicio).
#   1. Respaldo de los 3 archivos actuales.
#   2. py_compile de los nuevos.
#   3. Confirmación APLICAR.
#   4. Sustitución + ejecución de pegaso-ndr.service (una vez).
#   5. Verificación: el features_5m.csv trae las columnas nuevas y no hubo error. Si no, restaura.
# No entra al modelo: el Isolation Forest sigue con sus 16 características. Solo se añaden
# columnas informativas (cuáles destinos y puertos). Solo afecta a las anomalías nuevas.
# =====================================================================
set -uo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
TARGET=/opt/ndr
UNIT=pegaso-ndr
BK="/root/pegaso-backups/ndr-$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-ndr-anomalia-$(date -u +%Y%m%dT%H%M%SZ)"
FILES=(build_features.py score_iforest.py build_behavioral_evidence.py)
declare -A NEW_SHA=([build_features.py]=6754def49f1b880bdaf5b2e353b3e247aed09f344cf33004b8b828d6e949455f
                    [score_iforest.py]=694cf062d585c3d85972da715a09f0abd18f0875040a052e2a76e41b431445b4
                    [build_behavioral_evidence.py]=71733a19fbddc1e7a0cb251d64b874aab7a57ac10f0b34869c6124921fd0d5fd)
mkdir -p "$OUT"
log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-ndr-anomalia-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-ndr-anomalia-resultado.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-ndr-anomalia-resultado.tgz"
}
trap finish EXIT
sha() { sha256sum < "$1" | cut -d' ' -f1; }
restore() { local f; for f in "${FILES[@]}"; do cp -p "$BK/$f" "$TARGET/$f"; done; }

[ "$(id -u)" = 0 ] || fail "ejecutar como root"

log "0/5 Comprobaciones"
for f in "${FILES[@]}"; do
    [ -f "$TARGET/$f" ] || fail "no existe $TARGET/$f"
    [ -f "$KIT/$f" ] || fail "falta $f en el kit"
    [ "$(sha "$KIT/$f")" = "${NEW_SHA[$f]}" ] || fail "el $f del kit no es la versión revisada"
done
systemctl cat "$UNIT.service" > "$OUT/unidad.txt" 2>&1 || fail "no existe el servicio $UNIT"
YA=0
for f in "${FILES[@]}"; do
    cur="$(sha "$TARGET/$f")"; echo "$f $cur" >> "$OUT/instalados.sha256"
    [ "$cur" = "${NEW_SHA[$f]}" ] && YA=$((YA + 1))
done
[ "$YA" = 3 ] && { log "La versión nueva ya está instalada: no se hace nada"; exit 0; }
log "    OK: servicio $UNIT presente; archivos del kit verificados"

log "1/5 Respaldo"
mkdir -p "$BK" && chmod 700 /root/pegaso-backups "$BK"
for f in "${FILES[@]}"; do cp -p "$TARGET/$f" "$BK/$f"; done
log "    OK: $BK"

log "2/5 py_compile de los nuevos"
python3 -m py_compile "${FILES[@]/#/$KIT/}" || fail "los archivos nuevos no compilan; producción sin cambios"

log "3/5 Confirmación del operador"
echo
echo "  Se sustituyen en $TARGET: ${FILES[*]}"
echo "  y se ejecuta $UNIT una vez. Solo añaden los destinos y puertos de la anomalía (no cambian el modelo)."
echo "  Vuelta atrás automática si falla; respaldo en $BK."
printf "  Escriba APLICAR para continuar: "
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
log "    Confirmado por el operador"

log "4/5 Sustitución y ejecución de $UNIT"
for f in "${FILES[@]}"; do
    cp -p "$TARGET/$f" "$TARGET/.$f.bak-run"      # por si acaso
    cat "$KIT/$f" > "$TARGET/$f"
    rm -f "$TARGET/.$f.bak-run"
done
python3 -m py_compile "${FILES[@]/#/$TARGET/}" || { restore; fail "no compilan tras copiar; se restauró el respaldo"; }
SINCE="$(date '+%Y-%m-%d %H:%M:%S')"
if ! systemctl start "$UNIT.service"; then
    journalctl -u "$UNIT.service" --since "$SINCE" -o cat > "$OUT/journal.txt" 2>/dev/null || true
    tail -n 20 "$OUT/journal.txt" | tee -a "$OUT/resumen.txt"
    restore && systemctl start "$UNIT.service" >/dev/null 2>&1 || true
    fail "la NDR nueva dio error al ejecutarse: se restauró el respaldo"
fi
log "    OK: archivos instalados y $UNIT ejecutado"

log "5/5 Verificación"
journalctl -u "$UNIT.service" --since "$SINCE" -o cat > "$OUT/journal.txt" 2>/dev/null || true
head -1 "$TARGET/features_5m.csv" > "$OUT/cabecera_features.txt" 2>/dev/null || true
OKCOLS=0
grep -q 'destinos_top' "$TARGET/features_5m.csv" 2>/dev/null && grep -q 'puertos' "$TARGET/iforest_p5_results.csv" 2>/dev/null && OKCOLS=1
if grep -q 'Traceback' "$OUT/journal.txt" || [ "$OKCOLS" != 1 ]; then
    tail -n 20 "$OUT/journal.txt" | tee -a "$OUT/resumen.txt"
    restore && systemctl start "$UNIT.service" >/dev/null 2>&1 || true
    fail "no aparecen las columnas nuevas o hubo un error: se restauró el respaldo"
fi
log "    OK: features_5m.csv e iforest_p5_results.csv traen los destinos y puertos; sin errores"
log "RESULTADO: NDR ACTUALIZADA (destinos y puertos; solo en anomalías nuevas)"
