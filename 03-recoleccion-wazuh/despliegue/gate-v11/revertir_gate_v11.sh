#!/usr/bin/env bash
# =====================================================================
# Vuelta atrás del gate v1.1: restaura pegaso_gate.py y pegaso_normalizer.py
# desde el último respaldo de instalar_gate_v11.sh y reinicia pegaso-pipeline.
# Ejecutar como root en el servidor Wazuh:   bash revertir_gate_v11.sh
# =====================================================================
set -euo pipefail

TARGET_DIR=/opt/pegaso/wazuh/normalizer
UNIT=pegaso-pipeline
BK=/root/pegaso-backups/gate-v11
declare -A OLD_SHA=([pegaso_gate.py]=7f81449cab4c84e32406ae4106878cea893a58dceff28fd6d53d515d4461cf0f
                    [pegaso_normalizer.py]=8dda3ec384ea8cc51d377b85024a59ac64abf89352c25a0d2845bf37f7fcc2d9)
FILES=(pegaso_gate.py pegaso_normalizer.py)
sha() { sha256sum < "$1" | cut -d' ' -f1; }
log() { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*"; }

[ "$(id -u)" = 0 ] || { log "FALLO: ejecutar como root"; exit 1; }
SRC="$(ls -d "$BK"/anterior-* 2>/dev/null | sort | tail -n 1 || true)"
[ -n "$SRC" ] || { log "FALLO: no hay respaldo en $BK"; exit 1; }
SAME=0
for f in "${FILES[@]}"; do
    [ "$(sha "$SRC/$f")" = "${OLD_SHA[$f]}" ] || { log "FALLO: el respaldo $SRC/$f no es la versión anterior"; exit 1; }
    [ "$(sha "$TARGET_DIR/$f")" = "${OLD_SHA[$f]}" ] && SAME=$((SAME + 1))
done
if [ "$SAME" = 2 ]; then log "La versión anterior ya está instalada: no se hace nada"; exit 0; fi
for f in "${FILES[@]}"; do
    tmp="$TARGET_DIR/.$f.tmp"
    cp -p "$TARGET_DIR/$f" "$tmp" && cat "$SRC/$f" > "$tmp"
    [ "$(sha "$tmp")" = "${OLD_SHA[$f]}" ] || { rm -f "$tmp"; log "FALLO: copia de $f incorrecta"; exit 1; }
    mv -f "$tmp" "$TARGET_DIR/$f"
done
systemctl restart "$UNIT.service"
sleep 3
systemctl is-active --quiet "$UNIT.service" && log "RESULTADO: VERSIÓN ANTERIOR RESTAURADA ($SRC) Y $UNIT ACTIVO" \
    || { log "FALLO: $UNIT no arrancó; revisar journalctl -u $UNIT.service -n 50"; exit 1; }
