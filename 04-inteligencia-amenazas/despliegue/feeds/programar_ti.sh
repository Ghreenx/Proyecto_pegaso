#!/usr/bin/env bash
# =====================================================================
# Carga programada de IOC (ThreatFox y URLhaus) en el servidor n8n.
# Ejecutar como root, en una sesión interactiva:
#     bash programar_ti.sh
#   0. Comprobaciones: contenedor pegaso-postgres, python3, flock, systemd y
#      la clave ABUSECH_AUTH_KEY (solo si está; nunca se muestra).
#   1. Descarga de prueba (--dry-run --days 7), sin escribir en la base.
#   2. Respaldo de la tabla threat_intelligence (pg_dump, con sha256).
#   3. Confirmación APLICAR.
#   4. Instala el gestor de feeds en /opt/pegaso-ti y el servicio y el
#      temporizador de systemd (pegaso-ti-feed), validados con systemd-analyze.
#   5. Primera carga ahora (por el servicio, con su bloqueo) y comprobación
#      de que vuelve a haber IOC vigentes.
#   6. Activa el temporizador: carga cada 6 horas.
# El gestor solo añade o actualiza IOC (UPSERT); nunca borra.
# Si se vuelve a ejecutar, reinstala lo mismo y hace otra carga.
# Vuelta atrás: bash revertir_ti.sh
# Resultados: /tmp/pegaso-programar-ti.tgz
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
ENV_FILE=/opt/pegaso-n8n/.env
DEST=/opt/pegaso-ti
UNIT_DIR=/etc/systemd/system
UNIT=pegaso-ti-feed
BACKUP_DIR=/root/pegaso-backups
SERVER_COPY=/opt/pegaso/n8n/ti/pegaso_ti_feed_manager.py
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-programar-ti-$TS"
mkdir -p "$OUT"
log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-programar-ti.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-programar-ti.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-programar-ti.tgz"
}
trap finish EXIT
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
KEY=""
[ -f "$ENV_FILE" ] && KEY="$(sed -n 's/^[[:space:]]*ABUSECH_AUTH_KEY[[:space:]]*=[[:space:]]*//p' "$ENV_FILE" | tail -1 | tr -d '"'"'"'\r')"
# oculta la clave de abuse.ch y cualquier asignación de clave, token o contraseña
hide() {
    if [ -n "$KEY" ]; then sed -E "s#$(printf '%s' "$KEY" | sed 's/[][\/.^$*#]/\\&/g')#****#g"; else cat; fi \
        | sed -E 's/((KEY|TOKEN|SECRET|PASS|PASSWORD)[A-Za-z0-9_]*[[:space:]]*[=:][[:space:]]*)[^[:space:]"'"'"']+/\1****/Ig'
}
# resumen de una ejecución del gestor: sin la muestra de IOC
brief() { hide | grep -E '^(THREATFOX|URLHAUS|TOTAL|POSTGRES|DRY_RUN|ERROR)|^  (ThreatFox|URLhaus)|Error|error|Traceback' || true; }

log "0/6 Comprobaciones"
[ "$(id -u)" = 0 ] || fail "ejecutar como root"
for f in pegaso_ti_feed_manager.py "$UNIT.service" "$UNIT.timer" estado_ti.sql; do
    [ -f "$KIT/$f" ] || fail "falta $f en $KIT"
done
docker ps --format '{{.Names}}' | grep -x "$PROD" > /dev/null || fail "no está en ejecución $PROD"
for c in python3 flock systemctl systemd-analyze; do
    command -v "$c" > /dev/null || fail "falta $c"
done
[ -n "$KEY" ] || fail "ABUSECH_AUTH_KEY no está en $ENV_FILE; nada cambiado"
log "    ABUSECH_AUTH_KEY: presente (${#KEY} caracteres; no se muestra)"
P -At < "$KIT/estado_ti.sql" > "$OUT/antes.txt" 2>&1 || fail "no se pudo leer threat_intelligence"
sed 's/^/    antes: /' "$OUT/antes.txt" | tee -a "$OUT/resumen.txt"
TSTATE="$(systemctl is-enabled "$UNIT.timer" 2>/dev/null || true)"
case "$TSTATE" in ''|not-found) TSTATE="no instalado" ;; esac
log "    temporizador $UNIT: $TSTATE"
KIT_SHA="$(sha256sum "$KIT/pegaso_ti_feed_manager.py" | cut -c1-64)"
if [ -f "$SERVER_COPY" ]; then
    [ "$(sha256sum "$SERVER_COPY" | cut -c1-64)" = "$KIT_SHA" ] && log "    La copia de $SERVER_COPY es idéntica a la del kit" \
        || log "    La copia de $SERVER_COPY es distinta de la del kit: se programa la del kit (sha256 ${KIT_SHA:0:16}…)"
fi

log "1/6 Descarga de prueba (--dry-run --days 7, sin escribir en la base)"
if ! timeout 300 python3 "$KIT/pegaso_ti_feed_manager.py" --env "$ENV_FILE" --dry-run --days 7 > "$OUT/dry_run_completo.txt" 2>&1; then
    brief < "$OUT/dry_run_completo.txt" | tee "$OUT/dry_run.txt"; rm -f "$OUT/dry_run_completo.txt"
    fail "la descarga de prueba falló (¿clave caducada o sin red?); nada cambiado"
fi
brief < "$OUT/dry_run_completo.txt" > "$OUT/dry_run.txt"; rm -f "$OUT/dry_run_completo.txt"
sed 's/^/    /' "$OUT/dry_run.txt" | tee -a "$OUT/resumen.txt"
TF="$(sed -n 's/^THREATFOX normalized=\([0-9]*\)$/\1/p' "$OUT/dry_run.txt")"
UH="$(sed -n 's/^URLHAUS normalized=\([0-9]*\)$/\1/p' "$OUT/dry_run.txt")"
[ "${TF:-0}" -gt 0 ] && [ "${UH:-0}" -gt 0 ] || fail "la descarga de prueba no trajo IOC de las dos fuentes; nada cambiado"

log "2/6 Respaldo de la tabla threat_intelligence"
mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
BACKUP="$BACKUP_DIR/pegaso-ti-antes-programar-$TS.dump"
docker exec "$PROD" sh -c 'pg_dump -U "$POSTGRES_USER" -d pegaso -t public.threat_intelligence -Fc' > "$BACKUP" || fail "pg_dump falló; nada cambiado"
chmod 600 "$BACKUP"
sha256sum "$BACKUP" | tee "$BACKUP.sha256" > "$OUT/respaldo.sha256"
docker exec -i "$PROD" pg_restore --list < "$BACKUP" > /dev/null || fail "índice del respaldo ilegible; nada cambiado"
log "    $BACKUP ($(du -h "$BACKUP" | cut -f1), sha256 $(cut -c1-16 "$OUT/respaldo.sha256")…)"

log "3/6 Confirmación del operador"
echo
echo "  Se hará:"
echo "   - instalar el gestor de feeds en $DEST y el servicio y el temporizador $UNIT;"
echo "   - una carga ahora (ThreatFox de los últimos 7 días y URLhaus), solo añade o actualiza;"
echo "   - activar la carga automática cada 6 horas."
printf "  Escriba APLICAR para continuar: "
ANSWER=""
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; nada cambiado"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; nada cambiado"
log "    Confirmado por el operador"

log "4/6 Instalación"
install -d -m 755 "$DEST"
install -m 755 "$KIT/pegaso_ti_feed_manager.py" "$DEST/pegaso_ti_feed_manager.py"
install -m 644 "$KIT/$UNIT.service" "$UNIT_DIR/$UNIT.service"
install -m 644 "$KIT/$UNIT.timer" "$UNIT_DIR/$UNIT.timer"
cp "$KIT/$UNIT.service" "$KIT/$UNIT.timer" "$OUT/"
if ! systemd-analyze verify "$UNIT_DIR/$UNIT.service" "$UNIT_DIR/$UNIT.timer" > "$OUT/systemd_verify.txt" 2>&1; then
    if grep -q "$UNIT" "$OUT/systemd_verify.txt"; then
        cat "$OUT/systemd_verify.txt"
        rm -f "$UNIT_DIR/$UNIT.service" "$UNIT_DIR/$UNIT.timer"
        fail "systemd rechaza el servicio o el temporizador; se quitaron (nada activado)"
    fi
    log "    AVISO: systemd-analyze avisó de otras unidades del sistema (ver systemd_verify.txt); las de PEGASO están bien"
fi
systemctl daemon-reload
log "    OK: $DEST/pegaso_ti_feed_manager.py (sha256 ${KIT_SHA:0:16}…), $UNIT.service y $UNIT.timer"

log "5/6 Primera carga (por el servicio)"
START="$(date '+%Y-%m-%d %H:%M:%S')"
RC=0
systemctl start "$UNIT.service" || RC=$?
journalctl -u "$UNIT.service" --since "$START" --no-pager -o cat 2>/dev/null | brief > "$OUT/primera_carga.txt" || true
sed 's/^/    /' "$OUT/primera_carga.txt" | tee -a "$OUT/resumen.txt"
[ "$RC" = 0 ] || fail "la primera carga falló (código $RC); el temporizador NO se activó. Ver: journalctl -u $UNIT.service"
P -At < "$KIT/estado_ti.sql" > "$OUT/despues.txt" 2>&1 || fail "no se pudo leer threat_intelligence tras la carga"
sed 's/^/    después: /' "$OUT/despues.txt" | tee -a "$OUT/resumen.txt"
for prov in ThreatFox URLhaus; do
    LINE="$(grep "^ti|$prov|" "$OUT/despues.txt" || true)"
    V="$(printf '%s' "$LINE" | sed -n 's/.*|vigentes=\([0-9]*\)|.*/\1/p')"
    M="$(printf '%s' "$LINE" | sed -n 's/.*|minutos_desde=\([0-9]*\)$/\1/p')"
    { [ "${V:-0}" -gt 0 ] && [ -n "$M" ] && [ "$M" -le 30 ]; } \
        || fail "$prov sin IOC vigentes recién cargados tras la carga; el temporizador NO se activó"
done
log "    OK: ThreatFox y URLhaus vuelven a tener IOC vigentes"

log "6/6 Carga automática cada 6 horas"
systemctl enable --now "$UNIT.timer" > /dev/null 2>&1 || fail "no se pudo activar $UNIT.timer"
systemctl list-timers "$UNIT.timer" --no-pager > "$OUT/temporizador.txt" 2>&1 || true
log "    $(sed -n '2p' "$OUT/temporizador.txt" | awk '{print "próxima carga:", $1, $2, $3, $4}')"
log "RESULTADO: CARGA DE IOC PROGRAMADA (cada 6 horas; registro: journalctl -u $UNIT.service)"
