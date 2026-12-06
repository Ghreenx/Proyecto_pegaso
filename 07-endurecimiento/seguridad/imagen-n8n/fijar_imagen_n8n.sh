#!/usr/bin/env bash
# PEGASO - Hardening #1: fija la imagen de n8n a la VERSIÓN y la HUELLA que corre hoy
# (reproducible) y recrea el contenedor. No cambia datos: n8n guarda todo en el volumen n8n_data.
#
# Uso (en el servidor de n8n, N8N-DB, como root):
#   bash fijar_imagen_n8n.sh            # respaldo, ensayo, APLICAR y verificación
#   bash fijar_imagen_n8n.sh revertir   # vuelve al compose.yaml respaldado (:latest)
#
# Diseño aprobado: docs/fase5/hardening-seguridad-diagnostico-y-diseno.md §1 (D1 = versión actual).
set -uo pipefail

MODO="${1:-fijar}"
COMPOSE_DIR="${PEGASO_COMPOSE_DIR:-/opt/pegaso-n8n}"
COMPOSE_FILE="$COMPOSE_DIR/compose.yaml"
SERVICE="n8n"
CONTAINER="pegaso-n8n"
IMAGE_REPO="docker.n8n.io/n8nio/n8n"
RESP_DIR="${PEGASO_RESP_DIR:-/tmp/pegaso-fijar-imagen-n8n}"
VERIFY_SLEEP="${PEGASO_VERIFY_SLEEP:-2}"

say(){ printf '%s\n' "$*"; }
die(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ -f "$COMPOSE_FILE" ] || die "no existe $COMPOSE_FILE (ajusta PEGASO_COMPOSE_DIR)"
command -v docker >/dev/null 2>&1 || die "docker no está disponible"
mkdir -p "$RESP_DIR" || die "no pude crear $RESP_DIR"

# ---------------------------------------------------------------- revertir
if [ "$MODO" = "revertir" ]; then
  ULTIMO="$(ls -1t "$RESP_DIR"/respaldo.compose.yaml.* 2>/dev/null | grep -v '\.sha256$' | head -n1)"
  [ -n "$ULTIMO" ] || die "no hay respaldo en $RESP_DIR"
  say "Voy a restaurar el respaldo y recrear el contenedor:"
  say "  $ULTIMO  ->  $COMPOSE_FILE"
  printf 'Escribe REVERTIR para continuar: '
  read -r R || true; [ "$R" = "REVERTIR" ] || die "cancelado (no se tocó nada)"
  cp "$COMPOSE_FILE" "$RESP_DIR/pre-revert.compose.yaml.$(date +%Y%m%d-%H%M%S)" 2>/dev/null || true
  cp "$ULTIMO" "$COMPOSE_FILE" || die "no pude restaurar el compose"
  ( cd "$COMPOSE_DIR" && docker compose up -d "$SERVICE" ) || die "no pude recrear el contenedor"
  say "RESULTADO: COMPOSE RESTAURADO."
  say "  imagen configurada ahora: $(docker inspect --format '{{.Config.Image}}' "$CONTAINER" 2>/dev/null || echo '?')"
  exit 0
fi

[ "$MODO" = "fijar" ] || die "uso: fijar_imagen_n8n.sh [fijar|revertir]"

# ---------------------------------------------------------------- 1) estado actual
docker inspect "$CONTAINER" >/dev/null 2>&1 || die "el contenedor $CONTAINER no existe o no corre"
IMG_ACTUAL="$(docker inspect --format '{{.Config.Image}}' "$CONTAINER" 2>/dev/null)"
IMG_ID="$(docker inspect --format '{{.Image}}' "$CONTAINER" 2>/dev/null)"
[ -n "$IMG_ID" ] || die "no pude leer el ID de imagen del contenedor"
say "Imagen configurada hoy: $IMG_ACTUAL"
say "ID de imagen en uso:    $IMG_ID"

VERSION="$(docker exec "$CONTAINER" n8n --version 2>/dev/null | tr -d '\r' | tail -n1 | tr -d '[:space:]')"
[ -n "$VERSION" ] || die "no pude leer la versión de n8n (docker exec $CONTAINER n8n --version)"
say "Versión de n8n que corre hoy: $VERSION"

# huella (RepoDigest) de la imagen que corre; es lo que hace la fijación reproducible
DIGEST_FULL="$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$IMG_ID" 2>/dev/null | grep "$IMAGE_REPO@" | head -n1)"
DIGEST="${DIGEST_FULL##*@}"

if [ -z "$DIGEST" ] || [ "$DIGEST" = "$DIGEST_FULL" ]; then
  say ""
  say "No encontré la huella (RepoDigest) de la imagen que corre."
  say "Esto pasa si la imagen no se descargó del registro con digest. Para no arriesgar"
  say "una descarga de otra imagen, NO cambio nada. Opciones: ejecutar 'docker compose pull'"
  say "para traer el digest, o avisar para fijar solo por versión a conciencia."
  die "sin huella disponible; no se tocó nada"
fi

PINNED="$IMAGE_REPO:$VERSION@$DIGEST"
say "Imagen fijada propuesta: $PINNED"
say "(esta huella es la de la imagen que YA corre: recrear reutiliza la misma imagen, no descarga nada)"

# ---------------------------------------------------------------- 2) respaldo
TS="$(date +%Y%m%d-%H%M%S)"
BKP="$RESP_DIR/respaldo.compose.yaml.$TS"
cp "$COMPOSE_FILE" "$BKP" || die "no pude respaldar el compose"
( sha256sum "$BKP" > "$BKP.sha256" ) 2>/dev/null || true
say "Respaldo: $BKP"

# ---------------------------------------------------------------- 3) reescribir SOLO la imagen de n8n
TMP="$RESP_DIR/nuevo.compose.yaml.$TS"
awk -v pin="$PINNED" -v repo="$IMAGE_REPO" '
  {
    if ($1 == "image:" && index($0, repo) > 0) {
      match($0, /^[ \t]*/)
      print substr($0, 1, RLENGTH) "image: " pin
    } else {
      print $0
    }
  }
' "$COMPOSE_FILE" > "$TMP" || die "no pude generar el compose nuevo"

CAMBIOS="$(diff "$COMPOSE_FILE" "$TMP" | grep -c '^> ')"
[ "$CAMBIOS" = "1" ] || { rm -f "$TMP"; die "esperaba 1 línea cambiada y hubo $CAMBIOS; abortado sin tocar nada"; }

# ---------------------------------------------------------------- 4) ensayo: validar el compose nuevo
say "Ensayo: validando el compose nuevo (todavía NO se aplica)..."
docker compose -f "$TMP" --project-directory "$COMPOSE_DIR" config -q \
  || { rm -f "$TMP"; die "el compose nuevo no es válido; no se tocó nada"; }

say "---- cambio en la línea de imagen ----"
diff "$COMPOSE_FILE" "$TMP" || true
say "--------------------------------------"

# ---------------------------------------------------------------- 5) APLICAR
printf 'Escribe APLICAR para fijar la imagen y recrear el contenedor n8n: '
read -r R || true; [ "$R" = "APLICAR" ] || { rm -f "$TMP"; die "cancelado (no se tocó nada)"; }

cp "$TMP" "$COMPOSE_FILE" || die "no pude escribir el compose nuevo"
( cd "$COMPOSE_DIR" && docker compose up -d "$SERVICE" ) \
  || die "falló 'docker compose up -d $SERVICE'; para revertir: bash $0 revertir"

# ---------------------------------------------------------------- 6) verificar
sleep "$VERIFY_SLEEP"
EN_MARCHA="$(docker inspect --format '{{.State.Running}}' "$CONTAINER" 2>/dev/null)"
IMG_ID2="$(docker inspect --format '{{.Image}}' "$CONTAINER" 2>/dev/null)"
IMG_CFG2="$(docker inspect --format '{{.Config.Image}}' "$CONTAINER" 2>/dev/null)"

grep -q -- "$PINNED" "$COMPOSE_FILE" || die "el compose no contiene la imagen fijada tras aplicar"
[ "$EN_MARCHA" = "true" ] || die "el contenedor no está en marcha tras recrear; revisa 'docker logs $CONTAINER'"
[ "$IMG_ID2" = "$IMG_ID" ] || say "AVISO: el ID de imagen cambió ($IMG_ID -> $IMG_ID2); revísalo"

VERSION2="$(docker exec "$CONTAINER" n8n --version 2>/dev/null | tr -d '\r' | tail -n1 | tr -d '[:space:]')"
[ "$VERSION2" = "$VERSION" ] || say "AVISO: la versión cambió ($VERSION -> $VERSION2)"

say ""
say "RESULTADO: IMAGEN FIJADA Y VERIFICADA"
say "  antes:  $IMG_ACTUAL"
say "  ahora:  $IMG_CFG2"
say "  versión n8n: $VERSION2"
say "  respaldo para revertir: $BKP"
say "  revertir: bash $0 revertir"
