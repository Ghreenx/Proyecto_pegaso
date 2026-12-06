#!/usr/bin/env bash
# =====================================================================
# Vuelta atrás del portal en su servidor. Ejecutar como root:
#     bash revertir_portal.sh              # para y quita los contenedores del portal
#     bash revertir_portal.sh --sensores   # además vuelve a habilitar Suricata y Zeek
# Se conservan las cuentas (/var/lib/pegaso-portal) y la configuración (/etc/pegaso-portal).
# El cortafuegos se deja como está (para quitarlo: ufw disable).
# =====================================================================
set -uo pipefail
log() { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*"; }
[ "$(id -u)" = 0 ] || { log "FALLO: ejecutar como root"; exit 1; }
if command -v docker > /dev/null; then
    docker rm -f pegaso-portal pegaso-portal-caddy > /dev/null 2>&1 && log "Contenedores del portal quitados" || log "No había contenedores del portal"
fi
if [ "${1:-}" = "--sensores" ]; then
    for s in suricata zeek; do
        systemctl list-unit-files "$s.service" --no-legend 2>/dev/null | grep . > /dev/null && systemctl enable --now "$s" > /dev/null 2>&1 && log "$s habilitado y en marcha"
    done
fi
log "RESULTADO: PORTAL PARADO (cuentas y configuración conservadas; cortafuegos sin cambios)"
