#!/usr/bin/env bash
# =====================================================================
# Vuelta atrás de la carga programada de IOC. Ejecutar como root en el servidor n8n:
#     bash revertir_ti.sh
# Desactiva y quita el temporizador y el servicio pegaso-ti-feed. Los IOC ya
# cargados se conservan y vencen solos (ThreatFox 48 h, URLhaus 24 h). La copia
# del gestor de feeds en /opt/pegaso-ti se conserva.
# =====================================================================
set -uo pipefail
UNIT=pegaso-ti-feed
log() { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*"; }
[ "$(id -u)" = 0 ] || { log "FALLO: ejecutar como root"; exit 1; }
systemctl disable --now "$UNIT.timer" > /dev/null 2>&1 && log "Temporizador $UNIT desactivado" || log "El temporizador no estaba activo"
systemctl stop "$UNIT.service" > /dev/null 2>&1 || true
rm -f "/etc/systemd/system/$UNIT.service" "/etc/systemd/system/$UNIT.timer"
systemctl daemon-reload
log "RESULTADO: CARGA PROGRAMADA QUITADA (los IOC cargados vencen solos; /opt/pegaso-ti se conserva)"
