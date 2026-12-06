#!/usr/bin/env bash
# =====================================================================
# Volver a la versión anterior de pegaso_destination_discovery.py
# (d9c1208a…) desde el respaldo que dejó instalar_discovery.sh.
# Ejecutar como root en el servidor Wazuh:  bash revertir_discovery.sh
# No reinicia nada: la siguiente ejecución del timer usa la versión anterior.
# Los eventos ya enviados con referencia no se modifican.
# =====================================================================
set -euo pipefail

TARGET=/opt/pegaso/wazuh/pipeline/pegaso_destination_discovery.py
UNIT=pegaso-destination-discovery
OLD_SHA=d9c1208a305bf16d6ee5301765765f324bb4b757be39672ab184972af83dd825
NEW_SHA=a86215db6f523accb900b566e7e33005b590d0ece80561bb1f8257730fee8e3a
BK=/root/pegaso-backups/discovery-origen
sha() { sha256sum < "$1" | cut -d' ' -f1; }
fail() { echo "FALLO: $*"; exit 1; }

CUR="$(sha "$TARGET")"
[ "$CUR" = "$OLD_SHA" ] && { echo "Ya está instalada la versión anterior: no se hace nada"; exit 0; }
[ "$CUR" = "$NEW_SHA" ] || fail "la versión instalada ($CUR) no es la nueva; no se toca nada"

BACKUP=""
for f in $(ls -1t "$BK"/pegaso_destination_discovery.py.* 2>/dev/null); do
    [ "$(sha "$f")" = "$OLD_SHA" ] && { BACKUP="$f"; break; }
done
[ -n "$BACKUP" ] || fail "no hay respaldo válido en $BK"

for _ in $(seq 1 60); do
    [ "$(systemctl is-active "$UNIT.service" 2>/dev/null || true)" != "activating" ] && break
    sleep 1
done
TMP="$(dirname "$TARGET")/.pegaso_destination_discovery.py.tmp"
cp -p "$TARGET" "$TMP"
cat "$BACKUP" > "$TMP"
[ "$(sha "$TMP")" = "$OLD_SHA" ] || { rm -f "$TMP"; fail "la copia no coincide; no se cambió nada"; }
mv -f "$TMP" "$TARGET"
echo "OK: restaurada la versión anterior desde $BACKUP"
echo "Comprobar en 2 minutos:  journalctl -u $UNIT.service -n 5 -o cat"
