#!/usr/bin/env bash
# =====================================================================
# Portal del analista (Fase 5), parte del servidor n8n. Ejecutar como root,
# en una sesión interactiva:     bash aplicar_portal_n8n.sh [IP_DEL_PORTAL]
# (por defecto PORTAL; si hay NAT entre redes, la IP con la que llega)
#   0. Comprobaciones (012 aplicada; estado de 013, TLS, pg_hba y proxy).
#   1. Respaldo completo y ensayo de 013 (se deshace).
#   2. Confirmación APLICAR.
#   3. Migración 013 (vistas del portal, revisiones de la IA, cuenta pegaso_portal).
#   4. TLS de PostgreSQL: certificado propio (IP N8N-DB) y ssl=on por
#      RECARGA (sin reiniciar). Si algo falla, se vuelve atrás solo.
#   5. pg_hba: pegaso_portal solo con TLS, solo a la base pegaso (las demás
#      cuentas no cambian). Se valida antes de dejarlo; si falla, se restaura.
#   6. Proxy HAProxy nuevo (contenedor pegaso-pg-portal) que publica
#      N8N-DB:5432 y SOLO acepta la IP del portal. No se recrea ni
#      reinicia ningún contenedor existente.
#   7. Contraseña de pegaso_portal: se MUESTRA UNA SOLA VEZ (no se guarda).
# Resultados: /tmp/pegaso-portal-n8n-resultado.tgz (incluye el certificado
# PÚBLICO de PostgreSQL, que necesita el kit del servidor del portal).
# Vuelta atrás: bash revertir_portal_n8n.sh (013 se revierte con 013_rollback.sql).
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
NET=pegaso-network
PROXY=pegaso-pg-portal
PROXY_IMAGE=haproxy:2.8-alpine
HOST_IP=N8N-DB
PORTAL_IP="${1:-PORTAL}"
CONF_DIR=/opt/pegaso-portal-proxy
BACKUP_DIR=/root/pegaso-backups
HBA_MARK="# PEGASO portal (Fase 5)"
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-portal-n8n-$TS"
mkdir -p "$OUT"
log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-portal-n8n-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-portal-n8n-resultado.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-portal-n8n-resultado.tgz"
}
trap finish EXIT
P() { docker exec -i "$PROD" sh -c 'PGOPTIONS="-c lock_timeout=5s" exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
body013() { grep -vE '^(BEGIN|COMMIT);$' "$KIT/013_portal_v1.sql"; }

for f in 013_portal_v1.sql 013_rollback.sql checks_013.sql haproxy.cfg.plantilla; do
    [ -f "$KIT/$f" ] || fail "falta $f en $KIT"
done
[[ "$PORTAL_IP" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "IP del portal no válida: $PORTAL_IP"

log "0/7 Comprobaciones (IP del portal: $PORTAL_IP)"
[ "$(id -u)" = 0 ] || fail "ejecutar como root"
docker ps --format '{{.Names}}' | grep -x "$PROD" > /dev/null || fail "no está en ejecución $PROD"
ip -br addr | grep -w "$HOST_IP" > /dev/null || fail "este servidor no tiene la IP $HOST_IP"
command -v openssl >/dev/null || fail "falta openssl"
[ "$(P -At -c "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")" = "t" ] || fail "POSTGRES_USER no es superusuario"
[ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '012'")" = "1" ] || fail "012 debe estar aplicada"
docker network inspect "$NET" >/dev/null 2>&1 || fail "no existe la red Docker $NET"
APPLIED="$(P -At -c "SELECT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '013')")"
SSL_NOW="$(P -At -c "SHOW ssl")"
HBA="$(P -At -c "SHOW hba_file")"
PGDATA="$(P -At -c "SHOW data_directory")"
HBA_DONE="$(docker exec "$PROD" grep -c "^$HBA_MARK" "$HBA" || true)"
PROXY_NOW="$(docker ps -a --filter "name=^${PROXY}$" --format '{{.Status}}')"
log "    013 aplicada=$APPLIED; ssl=$SSL_NOW; pg_hba del portal=$([ "$HBA_DONE" -ge 1 ] && echo si || echo no); proxy=${PROXY_NOW:-no existe}"
ss -ltn | grep ":5432 " > /dev/null && [ -z "$PROXY_NOW" ] && fail "algo ya escucha en el puerto 5432 del servidor; no se toca nada"

if [ "$APPLIED" = "f" ]; then
    DB_BYTES="$(P -At -c "SELECT pg_database_size('pegaso')")"
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
    FREE_KB="$(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}')" || true
    [ $(( ${FREE_KB:-0} * 1024 )) -gt $(( DB_BYTES + 1073741824 )) ] || fail "espacio insuficiente en $BACKUP_DIR"
    BACKUP="$BACKUP_DIR/pegaso-antes-013-$TS.dump"
    log "1/7 Respaldo completo -> $BACKUP"
    docker exec "$PROD" sh -c 'pg_dump -U "$POSTGRES_USER" -d pegaso -Fc' > "$BACKUP" || fail "pg_dump falló; producción sin cambios"
    chmod 600 "$BACKUP"
    sha256sum "$BACKUP" | tee "$BACKUP.sha256" > "$OUT/respaldo.sha256"
    docker exec -i "$PROD" pg_restore --list < "$BACKUP" > /dev/null || fail "índice del respaldo ilegible; producción sin cambios"
    log "    Respaldo: $(du -h "$BACKUP" | cut -f1), sha256 $(cut -c1-16 "$OUT/respaldo.sha256")…"
    log "    Ensayo de 013 (se deshace)"
    { echo "BEGIN;"; body013; grep -vE '^(BEGIN|ROLLBACK);$' "$KIT/checks_013.sql"; echo "ROLLBACK;"; } | P -At > "$OUT/ensayo.txt" 2>&1 \
        || { tail -20 "$OUT/ensayo.txt"; fail "el ensayo falló; producción sin cambios"; }
    grep -q 'OK: pruebas de 013' "$OUT/ensayo.txt" || fail "ensayo sin confirmación OK"
    [ "$(P -At -c "SELECT count(*) FROM pg_roles WHERE rolname = 'pegaso_portal'")" = "0" ] || fail "tras el ensayo quedó la cuenta pegaso_portal"
    log "    $(grep -o 'OK: pruebas de 013.*' "$OUT/ensayo.txt")"
else
    log "1/7 013 ya estaba aplicada: no hace falta respaldo ni ensayo de la migración"
fi

log "2/7 Confirmación del operador"
echo
echo "  Se hará, en este orden:"
echo "   - migración 013 (vistas del esquema portal y cuenta pegaso_portal con mínimo privilegio);"
echo "   - TLS en PostgreSQL por recarga (sin reiniciar; n8n sigue conectando igual);"
echo "   - pg_hba: pegaso_portal solo con TLS y solo a la base pegaso;"
echo "   - contenedor nuevo $PROXY que publica $HOST_IP:5432 y SOLO acepta $PORTAL_IP;"
echo "   - contraseña nueva para pegaso_portal (se muestra una vez)."
printf "  Escriba APLICAR para continuar: "
ANSWER=""
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
log "    Confirmado por el operador"

if [ "$APPLIED" = "f" ]; then
    log "3/7 Aplicando 013"
    P < "$KIT/013_portal_v1.sql" > "$OUT/013.log" 2>&1 || fail "013 no se aplicó: transacción revertida, producción sin cambios (ver 013.log)"
fi
P < "$KIT/checks_013.sql" > "$OUT/checks.txt" 2>&1 || { cat "$OUT/checks.txt"; fail "las pruebas de 013 fallaron"; }
grep -q 'OK: pruebas de 013' "$OUT/checks.txt" || fail "pruebas de 013 sin confirmación OK"
log "3/7 $(grep -o 'OK: pruebas de 013.*' "$OUT/checks.txt")"

log "4/7 TLS de PostgreSQL"
mkdir -p "$CONF_DIR" && chmod 755 "$CONF_DIR"
if [ "$SSL_NOW" != "on" ]; then
    KEYDIR="$(mktemp -d /root/.pegaso-tls-XXXXXX)"
    chmod 700 "$KEYDIR"
    openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=pegaso-postgres" \
        -addext "subjectAltName=IP:$HOST_IP" -keyout "$KEYDIR/server.key" -out "$KEYDIR/server.crt" > "$OUT/openssl.txt" 2>&1 \
        || fail "no se pudo generar el certificado (PostgreSQL sin cambios de TLS)"
    docker cp "$KEYDIR/server.crt" "$PROD:$PGDATA/server.crt"
    docker cp "$KEYDIR/server.key" "$PROD:$PGDATA/server.key"
    docker exec "$PROD" sh -c "chown postgres:postgres '$PGDATA/server.crt' '$PGDATA/server.key' && chmod 600 '$PGDATA/server.key' && chmod 644 '$PGDATA/server.crt'"
    cp "$KEYDIR/server.crt" "$CONF_DIR/pegaso-postgres.crt"
    shred -u "$KEYDIR/server.key" 2>/dev/null || rm -f "$KEYDIR/server.key"
    rm -rf "$KEYDIR"
    P -c "ALTER SYSTEM SET ssl = 'on'" -c "SELECT pg_reload_conf()" > "$OUT/ssl_on.txt" 2>&1 \
        || { cat "$OUT/ssl_on.txt"; fail "PostgreSQL no aceptó ssl=on (TLS sin cambios). La 013 sí quedó aplicada"; }
    sleep 2
    TLS_OK="$(docker exec "$PROD" sh -c 'psql -X -At "host=localhost dbname=pegaso user=$POSTGRES_USER sslmode=require" -c "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"' 2>&1 || true)"
    if [ "$(P -At -c "SHOW ssl")" != "on" ] || [ "$TLS_OK" != "t" ]; then
        P -c "ALTER SYSTEM RESET ssl" -c "SELECT pg_reload_conf()" > /dev/null || true
        fail "TLS no quedó activo ($TLS_OK); se volvió a ssl=off. La 013 sí quedó aplicada"
    fi
    log "    OK: TLS activo por recarga (sin reiniciar). Certificado para la IP $HOST_IP, válido 10 años"
else
    docker exec "$PROD" cat "$PGDATA/server.crt" > "$CONF_DIR/pegaso-postgres.crt" 2>/dev/null || true
    log "    TLS ya estaba activo"
fi
cp "$CONF_DIR/pegaso-postgres.crt" "$OUT/pegaso-postgres.crt"
openssl x509 -in "$OUT/pegaso-postgres.crt" -noout -subject -ext subjectAltName -enddate -fingerprint -sha256 > "$OUT/certificado.txt" 2>&1 || true
log "    Certificado (público) en $CONF_DIR/pegaso-postgres.crt: $(grep -i fingerprint "$OUT/certificado.txt" || echo 'sin huella')"

log "5/7 pg_hba de pegaso_portal"
if [ "$HBA_DONE" -ge 1 ]; then
    log "    Ya estaba"
else
    docker exec "$PROD" cp -p "$HBA" "$HBA.pegaso-antes-$TS"
    docker exec -i "$PROD" sh -c 'f="$1"; t="$f.pegaso-tmp"; { printf "%s\n" "$2" \
        "hostnossl all pegaso_portal all reject" "hostssl pegaso pegaso_portal all scram-sha-256" "host all pegaso_portal all reject" ""; \
        cat "$f"; } > "$t" && cat "$t" > "$f" && rm -f "$t"' sh "$HBA" "$HBA_MARK (aplicar_portal_n8n.sh $TS): solo con TLS y solo a la base pegaso"
    P -c "SELECT pg_reload_conf()" > /dev/null
    sleep 1
    if [ "$(P -At -c "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL")" != "0" ]; then
        docker exec "$PROD" sh -c "cat '$HBA.pegaso-antes-$TS' > '$HBA'"
        P -c "SELECT pg_reload_conf()" > /dev/null
        fail "pg_hba con errores: se restauró el anterior"
    fi
    log "    OK: reglas de pegaso_portal al principio de pg_hba (copia: $HBA.pegaso-antes-$TS)"
fi
P -At -c "SELECT 'hba|' || line_number || '|' || type || '|' || array_to_string(database, ',') || '|' || array_to_string(user_name, ',') || '|' || coalesce(auth_method, '-')
          FROM pg_hba_file_rules ORDER BY line_number" > "$OUT/pg_hba.txt"

log "6/7 Proxy $PROXY (solo $PORTAL_IP)"
sed "s#__PORTAL_IP__#$PORTAL_IP#" "$KIT/haproxy.cfg.plantilla" > "$CONF_DIR/haproxy.cfg"
chmod 644 "$CONF_DIR/haproxy.cfg"
cp "$CONF_DIR/haproxy.cfg" "$OUT/haproxy.cfg"
docker pull -q "$PROXY_IMAGE" > "$OUT/proxy_imagen.txt" 2>&1 || fail "no se pudo descargar $PROXY_IMAGE"
docker run --rm --network "$NET" -v "$CONF_DIR/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" "$PROXY_IMAGE" haproxy -c -f /usr/local/etc/haproxy/haproxy.cfg > "$OUT/proxy_config.txt" 2>&1 \
    || { cat "$OUT/proxy_config.txt"; fail "configuración del proxy no válida"; }
[ -n "$PROXY_NOW" ] && docker rm -f "$PROXY" > /dev/null
docker run -d --name "$PROXY" --restart unless-stopped --network "$NET" -p "$HOST_IP:5432:5432" \
    -v "$CONF_DIR/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro" "$PROXY_IMAGE" > /dev/null || fail "no arrancó el proxy"
sleep 3
[ "$(docker inspect -f '{{.State.Running}}' "$PROXY")" = "true" ] || { docker logs "$PROXY" | tail -20; fail "el proxy no quedó en marcha"; }
log "    OK: $PROXY en marcha ($HOST_IP:5432 -> $PROD:5432; solo $PORTAL_IP)"

log "7/7 Contraseña de pegaso_portal"
PASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
[ "${#PASS}" -ge 24 ] || fail "no se pudo generar la contraseña"
# la orden no queda en los logs de PostgreSQL ni en pg_stat_statements (si existiera)
printf "SET log_statement = 'none';\nSET log_min_duration_statement = -1;\nSET pg_stat_statements.track_utility = off;\nALTER ROLE pegaso_portal PASSWORD '%s';\n" "$PASS" | P > /dev/null || fail "no se pudo asignar la contraseña"
log "    Contraseña asignada (no se guarda en ningún archivo)"
echo
echo "  ============================================================"
echo "  Contraseña de la cuenta pegaso_portal (cópiala AHORA; la pedirá el kit"
echo "  del servidor del portal y no se vuelve a mostrar):"
echo "    $PASS"
echo "  ============================================================"
unset PASS
log "RESULTADO: SERVIDOR n8n LISTO PARA EL PORTAL (013, TLS, pg_hba y proxy solo para $PORTAL_IP)"
