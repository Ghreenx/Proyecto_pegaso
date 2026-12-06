#!/usr/bin/env bash
# =====================================================================
# Actualiza SOLO el código del portal con un kit nuevo, en el servidor del portal.
# A diferencia de instalar_portal.sh, NO reescribe /etc/pegaso-portal/portal.env (conserva el
# segundo factor tal como esté), NO toca las cuentas, el cortafuegos, Caddy ni los sensores.
#
#   sudo bash actualizar_portal.sh <kit.tgz> [sha256_esperado]
#
# 1. comprueba el kit (y su sha256 si se da)   2. lo descomprime
# 3. construye la imagen (si falla, se para y el portal actual sigue en marcha)
# 4. recrea el contenedor con la misma configuración   5. comprueba que responde
# =====================================================================
set -euo pipefail

KIT_TGZ="${1:-}"
ESPERADO="${2:-}"
DIR=/tmp/pegaso-portal-actualizacion
APP=pegaso-portal
IMAGE=pegaso-portal:etapa1
ETC=/etc/pegaso-portal
DATA=/var/lib/pegaso-portal
NET=pegaso-portal-net

fallo() { echo; echo "FALLO: $*"; echo "El portal que estaba en marcha no se ha tocado salvo que se indique."; exit 1; }

[ "$(id -u)" = 0 ] || fallo "ejecútalo con sudo"
[ -n "$KIT_TGZ" ] && [ -f "$KIT_TGZ" ] || fallo "no encuentro el kit: '${KIT_TGZ}'"
[ -f "$ETC/portal.env" ] || fallo "no existe $ETC/portal.env (¿es este el servidor del portal?)"

echo "1/5 Comprobando el kit"
SHA="$(sha256sum "$KIT_TGZ" | cut -d' ' -f1)"
echo "    sha256 $SHA"
if [ -n "$ESPERADO" ] && [ "$SHA" != "$ESPERADO" ]; then
    fallo "el kit no es el esperado (esperaba $ESPERADO)"
fi

echo "2/5 Descomprimiendo"
rm -rf "$DIR"
mkdir -p "$DIR"
tar xzf "$KIT_TGZ" -C "$DIR"
for f in Dockerfile requirements.txt app/main.py; do
    [ -f "$DIR/$f" ] || fallo "al kit le falta $f"
done

echo "3/5 Construyendo la imagen (el portal actual sigue funcionando mientras tanto)"
docker build -q -t "$IMAGE" "$DIR" > /dev/null || fallo "no se pudo construir la imagen"

echo "4/5 Recreando el contenedor con la configuración actual"
docker rm -f "$APP" > /dev/null 2>&1 || true
docker run -d --name "$APP" --restart unless-stopped --network "$NET" --env-file "$ETC/portal.env" \
    -v "$ETC/pg.crt:$ETC/pg.crt:ro" -v "$DATA:$DATA" --read-only --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges "$IMAGE" > /dev/null || fallo "no arrancó el contenedor (el portal está PARADO: vuelve a ejecutar este script)"

echo "5/5 Comprobando"
for i in $(seq 1 20); do
    sleep 2
    if docker exec "$APP" python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/salud', timeout=5).read().decode())" 2>/dev/null | grep -qx ok; then
        echo
        echo "OK: el portal responde."
        docker exec "$APP" python -c "from app.config import load; print('    segundo factor obligatorio:', load().require_totp)"
        docker exec "$APP" python -c "import reportlab; print('    reportlab', reportlab.Version)" 2>/dev/null || echo "    (este kit no trae reportlab)"
        exit 0
    fi
done
docker logs --tail 30 "$APP" 2>&1 || true
fallo "el portal no responde tras arrancar"
