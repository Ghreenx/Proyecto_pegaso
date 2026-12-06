#!/usr/bin/env bash
# =====================================================================
# Migración 016: demanda de AbuseIPDB, una fila por IP y día (B1).
# Aprobado por Leonardo (docs/fase5/abuseipdb-motivo-y-cupo.md §3.3 B1). Va ANTES de importar Discovery v3.
# Ejecutar como root en el servidor n8n, en una sesión interactiva:
#     bash aplicar_016.sh             # aplica (con respaldo, ensayo y APLICAR)
#     bash aplicar_016.sh revertir    # quita la tabla si aún está vacía (con APLICAR)
#   0. Comprobaciones (015 aplicada; estado de 016).
#   1. Respaldo completo.
#   2. Ensayo (se deshace): 016 + pruebas.
#   3. Confirmación APLICAR.
#   4. 016 en una transacción (lock_timeout 5 s).
#   5. Pruebas (checks_016.sql, se deshacen).
# 016 solo añade la tabla ti_lookup_queue (con permisos para pegaso_app):
# no cambia datos existentes, n8n ni reglas.
# =====================================================================
set -euo pipefail

MODO="${1:-aplicar}"
[ "$MODO" = aplicar ] || [ "$MODO" = revertir ] || { echo "Uso: bash aplicar_016.sh [revertir]"; exit 1; }
KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
BACKUP_DIR=/root/pegaso-backups
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-016-$MODO-$TS"
mkdir -p "$OUT"
log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf "/tmp/pegaso-016-$MODO-resultado.tgz" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 "/tmp/pegaso-016-$MODO-resultado.tgz" 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-016-$MODO-resultado.tgz"
}
trap finish EXIT
P() { docker exec -i "$PROD" sh -c 'PGOPTIONS="-c lock_timeout=5s" exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
body() { grep -vE '^(BEGIN|COMMIT);$' "$KIT/$1"; }
confirmar() {
    printf "  Escriba APLICAR para continuar: "
    ANSWER=""
    read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
    [ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
    log "    Confirmado por el operador"
}

for f in 016_ti_lookup_queue.sql 016_rollback.sql checks_016.sql; do
    [ -f "$KIT/$f" ] || fail "falta $f en $KIT"
done

log "0/5 Comprobaciones"
docker ps --format '{{.Names}}' | grep -qx "$PROD" || fail "no está en ejecución $PROD"
[ "$(P -At -c "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")" = "t" ] || fail "POSTGRES_USER no es superusuario"
[ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '015'")" = "1" ] || fail "015 debe estar aplicada"
APPLIED="$(P -At -c "SELECT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '016')")"
LATER="$(P -At -c "SELECT coalesce(string_agg(version, ','), '-') FROM public.pegaso_schema_migrations WHERE version > '016'")"
log "    016 aplicada=$APPLIED; migraciones posteriores: $LATER"

if [ "$MODO" = revertir ]; then
    [ "$APPLIED" = "t" ] || { log "RESULTADO: 016 NO ESTABA APLICADA (nada que revertir)"; exit 0; }
    [ "$LATER" = "-" ] || fail "hay migraciones posteriores a 016 ($LATER): no se revierte"
    log "1/2 Confirmación del operador"
    echo
    echo "  Se quita la tabla ti_lookup_queue. Solo se puede si está vacía (si tiene filas, la reversión se niega)."
    echo "  Antes, vuelve a publicar Discovery v2: la v3 escribe en esa tabla."
    confirmar
    log "2/2 Revirtiendo 016"
    P < "$KIT/016_rollback.sql" > "$OUT/rollback.log" 2>&1 || fail "la reversión no se aplicó: transacción revertida (ver rollback.log)"
    [ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '016'")" = "0" ] || fail "016 sigue registrada"
    log "RESULTADO: 016 REVERTIDA (sin ti_lookup_queue)"
    exit 0
fi

if [ "$APPLIED" = "f" ]; then
    DB_BYTES="$(P -At -c "SELECT pg_database_size('pegaso')")"
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
    FREE_KB="$(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}')" || true
    [ $(( ${FREE_KB:-0} * 1024 )) -gt $(( DB_BYTES + 1073741824 )) ] || fail "espacio insuficiente en $BACKUP_DIR"
    BACKUP="$BACKUP_DIR/pegaso-antes-016-$TS.dump"
    log "1/5 Respaldo completo -> $BACKUP"
    docker exec "$PROD" sh -c 'pg_dump -U "$POSTGRES_USER" -d pegaso -Fc' > "$BACKUP" || fail "pg_dump falló; producción sin cambios"
    chmod 600 "$BACKUP"
    sha256sum "$BACKUP" | tee "$BACKUP.sha256" > "$OUT/respaldo.sha256"
    docker exec -i "$PROD" pg_restore --list < "$BACKUP" > /dev/null || fail "índice del respaldo ilegible; producción sin cambios"
    log "    Respaldo: $(du -h "$BACKUP" | cut -f1), sha256 $(cut -c1-16 "$OUT/respaldo.sha256")…"

    log "2/5 Ensayo (se deshace)"
    { echo "BEGIN;"; body 016_ti_lookup_queue.sql; grep -vE '^(BEGIN|ROLLBACK);$' "$KIT/checks_016.sql"; echo "ROLLBACK;"; } \
        | P -At > "$OUT/ensayo.txt" 2>&1 || { tail -20 "$OUT/ensayo.txt"; fail "el ensayo falló; producción sin cambios"; }
    grep -q 'OK: pruebas de 016' "$OUT/ensayo.txt" || fail "ensayo sin confirmación OK"
    [ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '016'")" = "0" ] || fail "tras el ensayo quedó 016"
    log "    $(grep -o 'OK: pruebas de 016.*' "$OUT/ensayo.txt")"

    log "3/5 Confirmación del operador"
    echo
    echo "  Respaldo: $BACKUP"
    echo "  016 añade la tabla ti_lookup_queue: una fila por IP y día de cupo para las consultas de AbuseIPDB aplazadas"
    echo "  (la usa Discovery v3). Hasta publicar la v3 queda vacía."
    echo "  No cambia datos existentes, n8n ni reglas."
    confirmar

    log "4/5 Aplicando 016"
    P < "$KIT/016_ti_lookup_queue.sql" > "$OUT/016.log" 2>&1 || fail "016 no se aplicó: transacción revertida, producción sin cambios (ver 016.log)"
    log "    OK: 016 aplicada"
else
    log "1-4/5 016 ya estaba aplicada: solo se verifica"
fi

log "5/5 Verificación"
P < "$KIT/checks_016.sql" > "$OUT/checks.txt" 2>&1 || { cat "$OUT/checks.txt"; fail "las pruebas de 016 fallaron"; }
grep -q 'OK: pruebas de 016' "$OUT/checks.txt" || fail "pruebas sin confirmación OK"
log "    $(grep -o 'OK: pruebas de 016.*' "$OUT/checks.txt")"
log "RESULTADO: 016 APLICADA Y VERIFICADA (siguiente: importar Discovery v3)"
