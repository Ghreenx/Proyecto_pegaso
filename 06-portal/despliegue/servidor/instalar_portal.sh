#!/usr/bin/env bash
# =====================================================================
# Portal del analista (Fase 5), servidor del portal (PORTAL). Ejecutar como
# root, en una sesión SSH interactiva, DESPUÉS de aplicar_portal_n8n.sh:
#     bash instalar_portal.sh
#   0. Comprobaciones: IP del servidor, archivos del kit (con el certificado
#      PÚBLICO de PostgreSQL), SSH en el puerto 22, y prueba TLS hasta PostgreSQL
#      (red, proxy y certificado) sin cambiar nada.
#   1. Pide la contraseña de pegaso_portal (no se muestra).
#   2. Confirmación APLICAR.
#   3. Apaga y deshabilita Suricata y Zeek (sus registros NO se borran).
#   4. Cortafuegos: entra solo SSH (22) y HTTPS (443).
#   5. Instala Docker (paquete docker.io de Ubuntu).
#   6. Construye la imagen del portal y arranca el portal y Caddy (HTTPS).
#   7. Comprueba el portal, su conexión a PostgreSQL y el HTTPS.
#   8. Crea tu cuenta de analista (contraseña y segundo factor, en pantalla).
# Si se vuelve a ejecutar, actualiza la imagen y los contenedores (las cuentas se conservan).
# Resultados: /tmp/pegaso-portal-instalacion.tgz
# Vuelta atrás: bash revertir_portal.sh
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PORTAL_IP=PORTAL
DB_HOST=N8N-DB
ETC=/etc/pegaso-portal
DATA=/var/lib/pegaso-portal
NET=pegaso-portal-net
APP=pegaso-portal
CADDY=pegaso-portal-caddy
CADDY_IMAGE=caddy:2-alpine
IMAGE=pegaso-portal:etapa1
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-portal-instalacion-$TS"
mkdir -p "$OUT"
log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-portal-instalacion.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-portal-instalacion.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-portal-instalacion.tgz"
}
trap finish EXIT

log "0/8 Comprobaciones"
[ "$(id -u)" = 0 ] || fail "ejecutar como root"
for f in Dockerfile Caddyfile.plantilla requirements.txt app/main.py app/admin.py; do
    [ -e "$KIT/$f" ] || fail "falta $f en $KIT"
done
[ -f "$KIT/pegaso-postgres.crt" ] || fail "falta el certificado PÚBLICO de PostgreSQL. Tráelo con:  scp pegaso@$DB_HOST:/opt/pegaso-portal-proxy/pegaso-postgres.crt $KIT/"
ip -br addr | grep -w "$PORTAL_IP" > /dev/null || fail "este servidor no tiene la IP $PORTAL_IP"
ss -ltn | grep -E ':22\s' > /dev/null || fail "SSH no escucha en el puerto 22: no se activa el cortafuegos para no dejarte fuera"
openssl x509 -in "$KIT/pegaso-postgres.crt" -noout -subject -ext subjectAltName -enddate -fingerprint -sha256 > "$OUT/certificado_pg.txt" 2>&1 \
    || fail "pegaso-postgres.crt no es un certificado válido"
grep -q "IP Address:$DB_HOST" "$OUT/certificado_pg.txt" || fail "el certificado no es para la IP $DB_HOST"
log "    Certificado de PostgreSQL: $(grep -i fingerprint "$OUT/certificado_pg.txt") (debe coincidir con el del kit n8n)"
timeout 15 openssl s_client -starttls postgres -connect "$DB_HOST:5432" -verify_return_error -CAfile "$KIT/pegaso-postgres.crt" \
    -verify_ip "$DB_HOST" < /dev/null > "$OUT/tls_pg.txt" 2>&1 || true
if grep -q "Verify return code: 0 (ok)" "$OUT/tls_pg.txt"; then
    log "    OK: TLS hasta PostgreSQL ($DB_HOST:5432) con el certificado esperado"
else
    tail -n 5 "$OUT/tls_pg.txt" | tee -a "$OUT/resumen.txt"
    fail "no se llega a PostgreSQL por TLS (¿aplicaste aplicar_portal_n8n.sh con la IP con la que llega este servidor?). Nada cambiado"
fi
for s in suricata zeek docker; do
    log "    $s: activo=$(systemctl is-active "$s" 2>/dev/null || true) al_arrancar=$(systemctl is-enabled "$s" 2>/dev/null || true)"
done
log "    cortafuegos: $(ufw status 2>/dev/null | head -1)"

log "1/8 Contraseña de la cuenta pegaso_portal (la mostró aplicar_portal_n8n.sh)"
PG_PASS=""
# al repetir la instalación, la ya guardada en $ETC/portal.env (root, 600) sirve pulsando Enter
SAVED_PASS="$( [ -f "$ETC/portal.env" ] && sed -n 's/^PEGASO_DB_DSN=.* password=\([A-Za-z0-9]*\) .*$/\1/p' "$ETC/portal.env" || true )"
if [ -n "$SAVED_PASS" ]; then
    read -rsp "  Pégala aquí, o pulsa Enter para usar la que ya está guardada en este servidor (no se muestra): " PG_PASS < /dev/tty || fail "no hay terminal interactiva; nada cambiado"
    [ -n "$PG_PASS" ] || { PG_PASS="$SAVED_PASS"; echo; log "    Se usa la contraseña ya guardada en $ETC/portal.env"; }
else
    read -rsp "  Pégala aquí (no se muestra): " PG_PASS < /dev/tty || fail "no hay terminal interactiva; nada cambiado"
fi
unset SAVED_PASS
echo
[[ "$PG_PASS" =~ ^[A-Za-z0-9]{24,}$ ]] || fail "la contraseña no tiene el formato esperado; nada cambiado"

log "2/8 Confirmación del operador"
echo
echo "  En este servidor ($PORTAL_IP) se hará:"
echo "   - apagar y deshabilitar Suricata y Zeek (sus registros NO se borran);"
echo "   - cortafuegos: solo entra SSH (22) y HTTPS (443);"
echo "   - instalar Docker y arrancar el portal y Caddy (HTTPS en https://$PORTAL_IP);"
echo "   - crear tu cuenta de analista."
printf "  Escriba APLICAR para continuar: "
ANSWER=""
read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; nada cambiado"
[ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; nada cambiado"
log "    Confirmado por el operador"

log "3/8 Suricata y Zeek"
# "zeekctl cron" (si está programado) volvería a arrancar Zeek: se comentan esas líneas, con copia
if crontab -l > "$OUT/crontab_root.antes" 2>/dev/null && grep -q '^[^#]*zeekctl' "$OUT/crontab_root.antes"; then
    sed -E 's/^([^#]*zeekctl.*)$/#PEGASO-desactivado \1/' "$OUT/crontab_root.antes" | crontab -
    log "    crontab de root: líneas de zeekctl comentadas (copia en crontab_root.antes)"
fi
for f in $(grep -l '^[^#]*zeekctl' /etc/crontab /etc/cron.d/* 2>/dev/null || true); do
    cp -p "$f" "$OUT/$(basename "$f").antes"
    sed -i -E 's/^([^#]*zeekctl.*)$/#PEGASO-desactivado \1/' "$f"
    log "    $f: líneas de zeekctl comentadas (copia en $(basename "$f").antes)"
done
[ -x /opt/zeek/bin/zeekctl ] && /opt/zeek/bin/zeekctl stop > "$OUT/zeekctl.txt" 2>&1 || true
for s in suricata zeek; do
    systemctl list-unit-files "$s.service" --no-legend 2>/dev/null | grep . > /dev/null && systemctl disable --now "$s" > /dev/null 2>&1 || true
done
sleep 3
LEFT="$(pgrep -a -x 'suricata|Suricata-Main|zeek|zeekctl' 2>/dev/null | tr '\n' ' ' || true)"
[ -z "$LEFT" ] || fail "siguen procesos de sensor: $LEFT"
log "    OK: Suricata y Zeek apagados y deshabilitados (registros conservados en /var/log/suricata y /opt/zeek/logs)"

log "4/8 Cortafuegos"
command -v ufw > /dev/null || { apt-get update -q > "$OUT/apt.txt" 2>&1; DEBIAN_FRONTEND=noninteractive apt-get install -y -q ufw >> "$OUT/apt.txt" 2>&1; }
ufw default deny incoming > /dev/null
ufw default allow outgoing > /dev/null
ufw allow 22/tcp > /dev/null
ufw allow 443/tcp > /dev/null
ufw --force enable > /dev/null
ufw status verbose > "$OUT/cortafuegos.txt"
log "    OK: $(head -1 "$OUT/cortafuegos.txt"); entrada solo 22/tcp y 443/tcp"

log "5/8 Docker"
if ! command -v docker > /dev/null; then
    apt-get update -q >> "$OUT/apt.txt" 2>&1
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q docker.io >> "$OUT/apt.txt" 2>&1 || fail "no se pudo instalar docker.io (ver apt.txt)"
fi
systemctl enable --now docker > /dev/null 2>&1 || fail "Docker no arrancó"
docker version --format 'docker {{.Server.Version}}' | tee -a "$OUT/resumen.txt"

log "6/8 Imagen y contenedores"
install -d -m 700 "$ETC"
install -d -m 750 -o 10001 -g 10001 "$DATA"
install -m 644 "$KIT/pegaso-postgres.crt" "$ETC/pg.crt"
sed "s#__PORTAL_IP__#$PORTAL_IP#" "$KIT/Caddyfile.plantilla" > "$ETC/Caddyfile" && chmod 644 "$ETC/Caddyfile"
SECRET="$( [ -f "$ETC/portal.env" ] && sed -n 's/^PEGASO_PORTAL_SECRET=//p' "$ETC/portal.env" || true )"
[ -n "$SECRET" ] || SECRET="$(head -c 64 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 48)"
umask 077
cat > "$ETC/portal.env" <<EOF
PEGASO_DB_DSN=host=$DB_HOST port=5432 dbname=pegaso user=pegaso_portal password=$PG_PASS sslmode=verify-full sslrootcert=$ETC/pg.crt
PEGASO_PORTAL_SECRET=$SECRET
PEGASO_PORTAL_USERS_DB=$DATA/usuarios.db
PEGASO_PORTAL_HTTPS=1
PEGASO_PORTAL_TOTP=1
EOF
umask 022
unset PG_PASS SECRET
chmod 600 "$ETC/portal.env"
docker build -q -t "$IMAGE" "$KIT" > "$OUT/build.txt" 2>&1 || { tail -20 "$OUT/build.txt"; fail "no se pudo construir la imagen del portal"; }
docker network inspect "$NET" > /dev/null 2>&1 || docker network create "$NET" > /dev/null
docker rm -f "$APP" "$CADDY" > /dev/null 2>&1 || true
docker run -d --name "$APP" --restart unless-stopped --network "$NET" --env-file "$ETC/portal.env" \
    -v "$ETC/pg.crt:$ETC/pg.crt:ro" -v "$DATA:$DATA" --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    "$IMAGE" > /dev/null || fail "no arrancó el portal"
docker pull -q "$CADDY_IMAGE" > /dev/null || fail "no se pudo descargar $CADDY_IMAGE"
docker run -d --name "$CADDY" --restart unless-stopped --network "$NET" -p 443:443 \
    -v "$ETC/Caddyfile:/etc/caddy/Caddyfile:ro" -v pegaso-portal-caddy-data:/data -v pegaso-portal-caddy-config:/config \
    "$CADDY_IMAGE" > /dev/null || fail "no arrancó Caddy"
log "    OK: contenedores $APP y $CADDY en marcha"

log "7/8 Comprobaciones del portal"
for i in $(seq 1 10); do
    sleep 2
    docker exec "$APP" python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/salud', timeout=10).read().decode())" > "$OUT/salud.txt" 2>&1 || true
    grep -qx ok "$OUT/salud.txt" && break
done
grep -qx ok "$OUT/salud.txt" || { docker logs "$APP" 2>&1 | tail -20 | tee "$OUT/portal_logs.txt"; fail "el portal no responde"; }
docker exec "$APP" python -c "
from app.config import load
from app.db import Database
d = Database(load().db_dsn)
print('episodios=%s eventos_24h=%s' % (d.one('SELECT count(*) AS n FROM portal.episodios')['n'],
      d.one(\"SELECT count(*) AS n FROM portal.eventos WHERE hora > now() - interval '1 day'\")['n']))" > "$OUT/base.txt" 2>&1 \
    || { sed 's/password=[^ ]*/password=****/' "$OUT/base.txt" | tail -5; fail "el portal no se conecta a PostgreSQL"; }
log "    OK: conexión a PostgreSQL con TLS verificado ($(cat "$OUT/base.txt"))"
# HTTPS comprobado de verdad: con la CA interna de Caddy y la IP del servidor (no se ignora el certificado)
HTTPS=""
for i in $(seq 1 10); do
    sleep 2
    docker exec "$CADDY" cat /data/caddy/pki/authorities/local/root.crt > "$OUT/pegaso-portal-ca.crt" 2>/dev/null || continue
    HTTPS="$(curl -s --max-time 10 --cacert "$OUT/pegaso-portal-ca.crt" "https://$PORTAL_IP/salud" || true)"
    [ "$HTTPS" = "ok" ] && break
done
[ "$HTTPS" = "ok" ] || { docker logs "$CADDY" 2>&1 | tail -20 | tee "$OUT/caddy_logs.txt"; fail "HTTPS no responde en https://$PORTAL_IP"; }
# cabeceras de seguridad con un GET normal (el portal responde 405 a HEAD); el valor de la cookie se oculta
curl -s -o /dev/null -D - --max-time 10 --cacert "$OUT/pegaso-portal-ca.crt" "https://$PORTAL_IP/entrar" \
    | sed -E 's/^(set-cookie: [^=]+=)[^;]*/\1(oculto)/I' > "$OUT/cabeceras.txt" || true
openssl x509 -in "$OUT/pegaso-portal-ca.crt" -noout -subject -enddate -fingerprint -sha256 > "$OUT/ca_portal.txt" 2>&1 || true
log "    OK: https://$PORTAL_IP responde con certificado válido para la IP (CA interna de Caddy: pegaso-portal-ca.crt en el resultado)"

log "8/8 Tu cuenta de analista"
if docker exec "$APP" python -m app.admin listar | grep . > /dev/null; then
    log "    Ya hay cuentas: no se crea ninguna (para más: docker exec -it $APP python -m app.admin crear USUARIO \"Nombre\" analista)"
else
    U=""; N=""
    read -rp "  Usuario para tu cuenta (letras, números, punto o guion; ej.: leonardo): " U < /dev/tty
    read -rp "  Tu nombre como se verá en el portal: " N < /dev/tty
    docker exec -it "$APP" python -m app.admin crear "$U" "$N" analista < /dev/tty || fail "no se pudo crear la cuenta (repite este paso con: docker exec -it $APP python -m app.admin crear USUARIO \"Nombre\" analista)"
    log "    OK: cuenta $U creada (analista)"
fi
docker exec "$APP" python -m app.admin listar > "$OUT/cuentas.txt" 2>&1 || true
log "RESULTADO: PORTAL INSTALADO EN https://$PORTAL_IP (entra con tu usuario, tu contraseña y el código de tu aplicación)"
