#!/usr/bin/env bash
# =====================================================================
# Vuelta atrás de la parte n8n del portal. Ejecutar como root en el servidor n8n:
#     bash revertir_portal_n8n.sh            # quita el proxy y las reglas de pg_hba
#     bash revertir_portal_n8n.sh --sin-tls  # además desactiva TLS (por recarga)
# La migración 013 NO se toca aquí (se revierte con 013_rollback.sql, que se niega
# si ya hay revisiones de la IA). La cuenta pegaso_portal pierde su contraseña.
# =====================================================================
set -euo pipefail
PROD=pegaso-postgres
PROXY=pegaso-pg-portal
HBA_MARK="# PEGASO portal (Fase 5)"
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
log() { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*"; }

[ "$(id -u)" = 0 ] || { log "FALLO: ejecutar como root"; exit 1; }
if docker ps -a --format '{{.Names}}' | grep -x "$PROXY" > /dev/null; then
    docker rm -f "$PROXY" > /dev/null && log "Proxy $PROXY quitado (el puerto 5432 deja de estar publicado)"
else
    log "El proxy no existía"
fi
HBA="$(P -At -c "SHOW hba_file")"
if docker exec "$PROD" grep -q "^$HBA_MARK" "$HBA"; then
    docker exec "$PROD" cp -p "$HBA" "$HBA.pegaso-antes-revertir-$(date -u +%Y%m%dT%H%M%SZ)"
    # quita la marca, las 3 reglas y la línea en blanco que añadió aplicar_portal_n8n.sh
    docker exec "$PROD" sh -c "awk -v m='$HBA_MARK' 'index(\$0, m) == 1 {skip = 4; blank = 1} skip > 0 {skip--; next} blank && \$0 == \"\" {blank = 0; next} {blank = 0; print}' '$HBA' > '$HBA.tmp' && cat '$HBA.tmp' > '$HBA' && rm -f '$HBA.tmp'"
    P -c "SELECT pg_reload_conf()" > /dev/null
    [ "$(P -At -c "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL")" = "0" ] && log "Reglas de pegaso_portal quitadas de pg_hba" \
        || log "AVISO: pg_hba tiene errores tras quitar las reglas; revisar $HBA (hay copia)"
fi
P -c "ALTER ROLE pegaso_portal PASSWORD NULL" > /dev/null 2>&1 && log "pegaso_portal sin contraseña (no puede entrar)" || true
if [ "${1:-}" = "--sin-tls" ]; then
    P -c "ALTER SYSTEM RESET ssl" -c "SELECT pg_reload_conf()" > /dev/null && log "TLS desactivado (ssl=$(P -At -c 'SHOW ssl'))"
fi
log "RESULTADO: PARTE n8n DEL PORTAL REVERTIDA (013 sigue aplicada)"
