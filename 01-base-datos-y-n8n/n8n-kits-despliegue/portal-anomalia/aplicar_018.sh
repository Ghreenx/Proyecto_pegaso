#!/usr/bin/env bash
# =====================================================================
# Migración 018: características de la anomalía de comportamiento en el portal
# (vista portal.evento_anomalia). Muestra POR QUÉ un equipo se marcó anómalo.
# Aprobado por Leonardo el 2026-10-21.
# Ejecutar como root en el servidor n8n, en una sesión interactiva:
#     bash aplicar_018.sh             # aplica (con respaldo, ensayo y APLICAR)
#     bash aplicar_018.sh revertir    # quita la vista (con APLICAR)
#   0. Comprobaciones (017 aplicada; estado de 018).
#   1. Respaldo completo.
#   2. Ensayo (se deshace): 018 + pruebas.
#   3. Confirmación APLICAR.
#   4. 018 en una transacción (lock_timeout 5 s).
#   5. Pruebas (checks_018.sql, solo leen y se deshacen).
# 018 solo crea la vista portal.evento_anomalia (lectura para pegaso_portal):
# no toca portal.eventos, ni tablas, datos, n8n ni reglas. El dato ya existe
# en security_events.extensions.behavioral.features (regla 100200 de Wazuh).
# =====================================================================
set -euo pipefail

MODO="${1:-aplicar}"
[ "$MODO" = aplicar ] || [ "$MODO" = revertir ] || { echo "Uso: bash aplicar_018.sh [revertir]"; exit 1; }
KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
BACKUP_DIR=/root/pegaso-backups
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-018-$MODO-$TS"
mkdir -p "$OUT"
log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf "/tmp/pegaso-018-$MODO-resultado.tgz" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 "/tmp/pegaso-018-$MODO-resultado.tgz" 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-018-$MODO-resultado.tgz"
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

for f in 018_portal_behavioral_features.sql 018_rollback.sql checks_018.sql; do
    [ -f "$KIT/$f" ] || fail "falta $f en $KIT"
done

log "0/5 Comprobaciones"
docker ps --format '{{.Names}}' | grep -qx "$PROD" || fail "no está en ejecución $PROD"
[ "$(P -At -c "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")" = "t" ] || fail "POSTGRES_USER no es superusuario"
[ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '017'")" = "1" ] || fail "017 debe estar aplicada"
APPLIED="$(P -At -c "SELECT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '018')")"
LATER="$(P -At -c "SELECT coalesce(string_agg(version, ','), '-') FROM public.pegaso_schema_migrations WHERE version > '018'")"
log "    018 aplicada=$APPLIED; migraciones posteriores: $LATER"

if [ "$MODO" = revertir ]; then
    [ "$APPLIED" = "t" ] || { log "RESULTADO: 018 NO ESTABA APLICADA (nada que revertir)"; exit 0; }
    [ "$LATER" = "-" ] || fail "hay migraciones posteriores a 018 ($LATER): no se revierte"
    log "1/2 Confirmación del operador"
    echo
    echo "  Se quita la vista portal.evento_anomalia: el portal deja de mostrar el recuadro «Por qué se marcó como anómala»."
    echo "  No se pierde ningún dato: 018 solo crea una vista."
    confirmar
    log "2/2 Revirtiendo 018"
    P < "$KIT/018_rollback.sql" > "$OUT/rollback.log" 2>&1 || fail "la reversión no se aplicó: transacción revertida (ver rollback.log)"
    [ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '018'")" = "0" ] || fail "018 sigue registrada"
    log "RESULTADO: 018 REVERTIDA (sin la vista portal.evento_anomalia)"
    exit 0
fi

if [ "$APPLIED" = "f" ]; then
    DB_BYTES="$(P -At -c "SELECT pg_database_size('pegaso')")"
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
    FREE_KB="$(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}')" || true
    [ $(( ${FREE_KB:-0} * 1024 )) -gt $(( DB_BYTES + 1073741824 )) ] || fail "espacio insuficiente en $BACKUP_DIR"
    BACKUP="$BACKUP_DIR/pegaso-antes-018-$TS.dump"
    log "1/5 Respaldo completo -> $BACKUP"
    docker exec "$PROD" sh -c 'pg_dump -U "$POSTGRES_USER" -d pegaso -Fc' > "$BACKUP" || fail "pg_dump falló; producción sin cambios"
    chmod 600 "$BACKUP"
    sha256sum "$BACKUP" | tee "$BACKUP.sha256" > "$OUT/respaldo.sha256"
    docker exec -i "$PROD" pg_restore --list < "$BACKUP" > /dev/null || fail "índice del respaldo ilegible; producción sin cambios"
    log "    Respaldo: $(du -h "$BACKUP" | cut -f1), sha256 $(cut -c1-16 "$OUT/respaldo.sha256")…"

    log "2/5 Ensayo (se deshace)"
    { echo "BEGIN;"; body 018_portal_behavioral_features.sql; grep -vE '^(BEGIN|ROLLBACK);$' "$KIT/checks_018.sql"; echo "ROLLBACK;"; } \
        | P -At > "$OUT/ensayo.txt" 2>&1 || { tail -20 "$OUT/ensayo.txt"; fail "el ensayo falló; producción sin cambios"; }
    grep -q 'OK: pruebas de 018' "$OUT/ensayo.txt" || fail "ensayo sin confirmación OK"
    [ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '018'")" = "0" ] || fail "tras el ensayo quedó 018"
    log "    $(grep -o 'Anomalías: .*' "$OUT/ensayo.txt" | head -1)"
    log "    $(grep -o 'OK: pruebas de 018.*' "$OUT/ensayo.txt")"

    log "3/5 Confirmación del operador"
    echo
    echo "  Respaldo: $BACKUP"
    echo "  018 crea la vista portal.evento_anomalia para que el portal muestre, en un evento de anomalía,"
    echo "  las 16 características (conexiones, destinos, puertos, intentos fallidos S0, volumen) que la hicieron rara."
    echo "  No cambia portal.eventos, ni tablas, datos, n8n ni reglas."
    confirmar

    log "4/5 Aplicando 018"
    P < "$KIT/018_portal_behavioral_features.sql" > "$OUT/018.log" 2>&1 || fail "018 no se aplicó: transacción revertida, producción sin cambios (ver 018.log)"
    log "    OK: 018 aplicada"
else
    log "1-4/5 018 ya estaba aplicada: solo se verifica"
fi

log "5/5 Verificación"
P < "$KIT/checks_018.sql" > "$OUT/checks.txt" 2>&1 || { cat "$OUT/checks.txt"; fail "las pruebas de 018 fallaron"; }
grep -q 'OK: pruebas de 018' "$OUT/checks.txt" || fail "pruebas sin confirmación OK"
log "    $(grep -o 'Anomalías: .*' "$OUT/checks.txt" | head -1)"
log "    $(grep -o 'OK: pruebas de 018.*' "$OUT/checks.txt")"
log "RESULTADO: 018 APLICADA Y VERIFICADA (siguiente: actualizar el portal)"
