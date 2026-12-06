#!/bin/bash
# Apunta el pipeline de 5 min al modelo CONGELADO (o restaura el operativo). Reversible.
# El scorer (score_iforest.py) carga el modelo de /opt/ndr/isolation_forest_p5.joblib en cada
# corrida, así que sustituir ese archivo basta: la siguiente corrida ya usa el nuevo modelo.
# Uso (en el sensor, como root):  bash apuntar_congelado.sh apuntar     # al congelado
#                                 bash apuntar_congelado.sh restaurar   # al operativo
set -euo pipefail

MODEL=/opt/ndr/isolation_forest_p5.joblib
BACKUP=/opt/ndr/isolation_forest_p5.operativo.joblib
FROZEN="${FROZEN:-/opt/ndr/congelado/isolation_forest_p5_frozen_2026-10-05_2026-10-30.joblib}"

sha() { sha256sum "$1" | cut -d' ' -f1; }

case "${1:-}" in
  apuntar)
    [ -f "$MODEL" ]  || { echo "ERROR: no existe $MODEL"; exit 1; }
    [ -f "$FROZEN" ] || { echo "ERROR: no existe el modelo congelado $FROZEN"; exit 1; }
    if [ ! -f "$BACKUP" ]; then cp -a "$MODEL" "$BACKUP"; echo "respaldo del operativo -> $BACKUP"; fi
    echo "operativo (respaldo) sha256 : $(sha "$BACKUP")"
    cp -a "$FROZEN" "$MODEL"
    echo "ahora en $MODEL      sha256 : $(sha "$MODEL")   <- debe ser el del congelado"
    echo "La próxima corrida de 5 min usará el modelo congelado. Apunta ambos sha256 en el manifiesto."
    ;;
  restaurar)
    [ -f "$BACKUP" ] || { echo "ERROR: no hay respaldo del operativo en $BACKUP"; exit 1; }
    cp -a "$BACKUP" "$MODEL"
    echo "restaurado el operativo en $MODEL sha256 : $(sha "$MODEL")"
    echo "La próxima corrida de 5 min vuelve al modelo operativo. Apunta el sha256 en el manifiesto."
    ;;
  *)
    echo "uso: $0 apuntar|restaurar"; exit 2;;
esac
