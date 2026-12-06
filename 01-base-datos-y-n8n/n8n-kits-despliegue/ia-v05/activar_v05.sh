#!/usr/bin/env bash
# =====================================================================
# PASO 3 de la cola IA v0.5 (después de importar los 2 workflows nuevos y
# de DESPUBLICAR, sin borrar, "PEGASO - Analizar cola IA - v0.4" y
# "PEGASO - Encolar episodios ampliados - v0.5").
# Ejecutar como root en el servidor n8n, en una sesión interactiva:
#     bash activar_v05.sh
#   0. Comprobaciones: 011 aplicada; los workflows importados son
#      exactamente los probados (huellas sha256) y tienen sus credenciales;
#      ya no hay nada publicado de la cola v0.4 ni un trabajo v0.4 en curso.
#   1. Respaldo completo.
#   2. Ensayo del cierre (se deshace).
#   3. Confirmación APLICAR.
#   4. Cierre: los pendientes v0.4 pasan a superseded con su motivo
#      (aprobado por Leonardo el 2026-10-16). No se borra nada.
# Después: publicar los 2 workflows nuevos (lo indica al final).
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
BACKUP_DIR=/root/pegaso-backups
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-activar-v05-$TS"
mkdir -p "$OUT"

log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
FAILS=0
bad()  { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
finish() {
    tar czf /tmp/pegaso-activar-v05-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-activar-v05-resultado.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-activar-v05-resultado.tgz"
}
trap finish EXIT
P() { docker exec -i "$PROD" sh -c 'PGOPTIONS="-c lock_timeout=5s" exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
for f in workflows.sh huellas.txt cerrar_v04.sql estado_cola.sql; do
    [ -f "$KIT/$f" ] || fail "falta $f en $KIT"
done
# shellcheck source=workflows.sh
source "$KIT/workflows.sh"

log "0/4 Comprobaciones"
docker ps --format '{{.Names}}' | grep -qx "$PROD" || fail "no está en ejecución $PROD"
[ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '011'")" = "1" ] || fail "011 no está aplicada (paso 1: aplicar_011.sh)"
[ "$(P -At -c "SELECT rolpassword IS NOT NULL FROM pg_authid WHERE rolname = 'pegaso_priority'")" = "t" ] || fail "pegaso_priority no tiene contraseña (paso 1)"
comprobar_workflows draft
RUN_OK="$(P -At -c "SELECT count(*) FROM public.pegaso_ai_jobs WHERE status = 'running' AND analysis_version = 'correlated-ai-0.4' AND lease_until > now()")"
[ "$RUN_OK" = "0" ] || bad "hay un trabajo v0.4 en curso: espera 5 minutos (el analizador v0.4 ya despublicado lo termina) y repite"
P -At -c "SELECT 'antes|' || analysis_version || '|' || status || '|' || count(*) FROM public.pegaso_ai_jobs GROUP BY analysis_version, status ORDER BY analysis_version, status" \
    | tee "$OUT/cola_antes.txt" | sed 's/^/    /'
[ "$FAILS" = 0 ] || fail "$FAILS problema(s): corrígelos y repite; producción sin cambios"
PEND="$(P -At -c "SELECT count(*) FROM public.pegaso_ai_jobs WHERE status = 'pending' AND analysis_version = 'correlated-ai-0.4'")"

if [ "$PEND" != "0" ] || [ "$(P -At -c "SELECT count(*) FROM public.pegaso_ai_jobs WHERE status = 'running' AND analysis_version = 'correlated-ai-0.4'")" != "0" ]; then
    DB_BYTES="$(P -At -c "SELECT pg_database_size('pegaso')")"
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
    FREE_KB="$(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}')" || true
    [ $(( ${FREE_KB:-0} * 1024 )) -gt $(( DB_BYTES + 1073741824 )) ] || fail "espacio insuficiente en $BACKUP_DIR"
    BACKUP="$BACKUP_DIR/pegaso-antes-activar-v05-$TS.dump"
    log "1/4 Respaldo completo -> $BACKUP"
    docker exec "$PROD" sh -c 'pg_dump -U "$POSTGRES_USER" -d pegaso -Fc' > "$BACKUP" || fail "pg_dump falló; producción sin cambios"
    chmod 600 "$BACKUP"
    sha256sum "$BACKUP" | tee "$BACKUP.sha256" > "$OUT/respaldo.sha256"
    docker exec -i "$PROD" pg_restore --list < "$BACKUP" > "$OUT/respaldo_indice.txt" || fail "índice del respaldo ilegible; producción sin cambios"
    log "    Respaldo: $(du -h "$BACKUP" | cut -f1), sha256 $(cut -c1-16 "$OUT/respaldo.sha256")…"

    log "2/4 Ensayo del cierre (se deshace)"
    { grep -vE '^COMMIT;$' "$KIT/cerrar_v04.sql"; echo "ROLLBACK;"; } | P -At > "$OUT/ensayo.txt" 2>&1 \
        || { cat "$OUT/ensayo.txt"; fail "el ensayo falló; producción sin cambios"; }
    log "    $(grep '^cierre|' "$OUT/ensayo.txt")"
    [ "$(P -At -c "SELECT count(*) FROM public.pegaso_ai_jobs WHERE status = 'pending' AND analysis_version = 'correlated-ai-0.4'")" = "$PEND" ] \
        || fail "tras el ensayo cambió el número de pendientes v0.4"

    log "3/4 Confirmación del operador"
    echo
    echo "  Respaldo: $BACKUP"
    echo "  Los $PEND trabajos pendientes de la cola v0.4 pasarán a 'superseded' con el motivo"
    echo "  \"Cola v0.4 reemplazada por v0.5 (prioridad v1); aprobado por Leonardo 2026-10-16\"."
    echo "  No se borra nada: quedan en el historial. Los completed y failed no se tocan."
    printf "  Escriba APLICAR para continuar: "
    ANSWER=""
    read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
    [ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
    log "    Confirmado por el operador"

    log "4/4 Cerrando la cola v0.4"
    P -At < "$KIT/cerrar_v04.sql" > "$OUT/cierre.txt" 2>&1 || { cat "$OUT/cierre.txt"; fail "el cierre no se aplicó: transacción revertida"; }
    log "    OK: $(grep '^cierre|' "$OUT/cierre.txt")"
else
    log "1-4/4 No quedan pendientes v0.4: nada que cerrar"
fi

[ "$(P -At -c "SELECT count(*) FROM public.pegaso_ai_jobs WHERE status IN ('pending', 'running') AND analysis_version = 'correlated-ai-0.4'")" = "0" ] \
    || fail "siguen trabajos v0.4 pendientes o en curso"
P -At < "$KIT/estado_cola.sql" | tee "$OUT/estado.txt" | sed 's/^/    /'
log "RESULTADO: COLA v0.4 CERRADA (sin borrar nada). Siguiente: publicar \"$WF_Q\" y \"$WF_A\" en n8n"
