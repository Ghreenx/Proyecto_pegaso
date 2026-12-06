#!/usr/bin/env bash
# =====================================================================
# PASO 1 de la caja fuerte automática. Ejecutar como root en el servidor
# n8n, en una sesión SSH interactiva:   bash aplicar_008.sh
#
#   0. Comprobaciones (006 y 007 aplicadas; estado de 008).
#   1. Respaldo completo pg_dump -Fc con sha256 e índice legible.
#   2. Ensayo: 008 + pruebas dentro de una transacción que se deshace.
#   3. Confirmación APLICAR.
#   4. 008 en una transacción (lock_timeout 5 s) y pruebas (se deshacen).
#   5. Contraseña aleatoria para pegaso_evidence. Se MUESTRA UNA SOLA VEZ
#      en pantalla para copiarla en la credencial Postgres de n8n; no se
#      guarda en ningún archivo ni en los resultados.
# Si 008 ya estaba aplicada, solo verifica. Para cambiar la contraseña:
#     bash aplicar_008.sh --nueva-clave
# Reversión: 008_rollback.sql (no toca evidence_original).
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
BACKUP_DIR=/root/pegaso-backups
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-008-$TS"
NUEVA_CLAVE=0; [ "${1:-}" = "--nueva-clave" ] && NUEVA_CLAVE=1
mkdir -p "$OUT"

log()  { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-008-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-008-resultado.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-008-resultado.tgz"
}
trap finish EXIT
P() { docker exec -i "$PROD" sh -c 'PGOPTIONS="-c lock_timeout=5s" exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
body008() { grep -vE '^(BEGIN|COMMIT);$' "$KIT/008_evidence_vault_v1.sql"; }

for f in 008_evidence_vault_v1.sql 008_rollback.sql checks_008.sql estado_vault.sql; do
    [ -f "$KIT/$f" ] || fail "falta $f en $KIT"
done

log "0/5 Comprobaciones"
docker ps --format '{{.Names}}' | grep -qx "$PROD" || fail "no está en ejecución $PROD"
[ "$(P -At -c "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")" = "t" ] || fail "POSTGRES_USER no es superusuario"
[ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version IN ('006','007')")" = "2" ] || fail "006 y 007 deben estar aplicadas"
APPLIED="$(P -At -c "SELECT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '008')")"
log "    008 aplicada=$APPLIED"

if [ "$APPLIED" = "f" ]; then
    DB_BYTES="$(P -At -c "SELECT pg_database_size('pegaso')")"
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
    FREE_BYTES=$(( $(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}') * 1024 ))
    [ "$FREE_BYTES" -gt $(( DB_BYTES + 1073741824 )) ] || fail "espacio insuficiente en $BACKUP_DIR"
    BACKUP="$BACKUP_DIR/pegaso-antes-008-$TS.dump"
    log "1/5 Respaldo completo -> $BACKUP"
    docker exec "$PROD" sh -c 'pg_dump -U "$POSTGRES_USER" -d pegaso -Fc' > "$BACKUP" || fail "pg_dump falló; producción sin cambios"
    chmod 600 "$BACKUP"
    sha256sum "$BACKUP" | tee "$BACKUP.sha256" > "$OUT/respaldo.sha256"
    docker exec -i "$PROD" pg_restore --list < "$BACKUP" > "$OUT/respaldo_indice.txt" || fail "índice del respaldo ilegible; producción sin cambios"
    log "    Respaldo: $(du -h "$BACKUP" | cut -f1), $(wc -l < "$OUT/respaldo_indice.txt") entradas, sha256 $(cut -c1-16 "$OUT/respaldo.sha256")…"

    log "2/5 Ensayo (se deshace)"
    { echo "BEGIN;"; body008; grep -vE '^(BEGIN|ROLLBACK);$' "$KIT/checks_008.sql"; echo "ROLLBACK;"; } | P > "$OUT/ensayo.log" 2>&1 \
        || { cat "$OUT/ensayo.log"; fail "el ensayo falló; producción sin cambios"; }
    grep -q 'OK: pruebas de 008' "$OUT/ensayo.log" || fail "ensayo sin confirmación OK"
    [ "$(P -At -c "SELECT count(*) FROM pg_roles WHERE rolname = 'pegaso_evidence'")" = "0" ] || fail "tras el ensayo quedó el rol pegaso_evidence"
    log "    $(grep -o 'OK: pruebas de 008.*' "$OUT/ensayo.log")"

    log "3/5 Confirmación del operador"
    echo
    echo "  Respaldo: $BACKUP"
    echo "  Se creará el usuario pegaso_evidence (solo leer y añadir originales),"
    echo "  la tabla evidence_retrieval_attempt y la vista evidence_pending_v1."
    printf "  Escriba APLICAR para continuar: "
    ANSWER=""
    read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
    [ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
    log "    Confirmado por el operador"

    log "4/5 Aplicando 008"
    P < "$KIT/008_evidence_vault_v1.sql" > "$OUT/008.log" 2>&1 || fail "008 no se aplicó: transacción revertida, producción sin cambios (ver 008.log)"
    log "    OK: 008 aplicada"
else
    log "1-4/5 008 ya estaba aplicada: solo se verifica"
fi

P < "$KIT/checks_008.sql" > "$OUT/checks.log" 2>&1 || { cat "$OUT/checks.log"; fail "las pruebas de 008 fallaron"; }
grep -q 'OK: pruebas de 008' "$OUT/checks.log" || fail "pruebas sin confirmación OK"
log "    $(grep -o 'OK: pruebas de 008.*' "$OUT/checks.log")"
P -At < "$KIT/estado_vault.sql" | tee "$OUT/estado.txt" | sed 's/^/    /'

log "5/5 Contraseña de pegaso_evidence"
HAS_PASS="$(P -At -c "SELECT rolpassword IS NOT NULL FROM pg_authid WHERE rolname = 'pegaso_evidence'")"
if [ "$HAS_PASS" = "t" ] && [ "$NUEVA_CLAVE" = 0 ]; then
    log "    Ya tiene contraseña: no se cambia (para cambiarla: bash $0 --nueva-clave)"
else
    PASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
    [ "${#PASS}" -ge 24 ] || fail "no se pudo generar la contraseña"
    printf "ALTER ROLE pegaso_evidence PASSWORD '%s';\n" "$PASS" | P > /dev/null || fail "no se pudo asignar la contraseña"
    log "    Contraseña asignada (no se guarda en ningún archivo)"
    echo
    echo "  ============================================================"
    echo "  Credencial Postgres para n8n (cópiala AHORA; no se vuelve a mostrar):"
    echo "    Host:      el mismo que tu credencial actual \"Postgres account\" (normalmente: postgres)"
    echo "    Puerto:    5432            Base de datos: pegaso      SSL: disable"
    echo "    Usuario:   pegaso_evidence"
    echo "    Contraseña: $PASS"
    echo "  ============================================================"
    unset PASS
fi
log "RESULTADO: 008 APLICADA Y VERIFICADA"
