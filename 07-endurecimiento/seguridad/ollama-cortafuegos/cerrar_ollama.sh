#!/usr/bin/env bash
# PEGASO - Hardening #2: cierra Ollama a la LAN con cortafuegos (ufw). Solo el servidor de n8n
# puede llegar al puerto 11434. Diseño aprobado: docs/fase5/hardening-seguridad-diagnostico-y-diseno.md §2 (D2 = solo cortafuegos).
#
# Uso (en el servidor de OLLAMA, RED-INT-C.14, como root):
#   bash cerrar_ollama.sh revisar     # SOLO LEE: estado del cortafuegos y exposición de 11434
#   bash cerrar_ollama.sh aplicar     # añade: permitir desde n8n + denegar el resto, en 11434
#   bash cerrar_ollama.sh revertir    # quita esas dos reglas
#
# Si ufw está INACTIVO, 'aplicar' NO lo activa por su cuenta (activar un cortafuegos puede cortar
# tu sesión SSH). Para activarlo: PEGASO_ACTIVAR_UFW=si bash cerrar_ollama.sh aplicar
# (primero permite SSH y pide una confirmación aparte). Hazlo con una 2.ª sesión abierta.
set -uo pipefail

MODO="${1:-revisar}"
N8N_IP="${PEGASO_N8N_IP:-N8N-DB}"
PORT="${PEGASO_OLLAMA_PORT:-11434}"
SSH_PORT="${PEGASO_SSH_PORT:-22}"

say(){ printf '%s\n' "$*"; }
die(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }

command -v ufw >/dev/null 2>&1 \
  || die "no encuentro ufw en este host. Dime qué cortafuegos usa (nftables, firewalld…) y adapto el kit."

ufw_status(){ ufw status 2>/dev/null; }
is_active(){ ufw_status | head -n1 | grep -qi 'Status: active'; }

verify_rules(){
  local s; s="$(ufw_status)"
  printf '%s\n' "$s" | grep -Eq "^$PORT/tcp[[:space:]].*ALLOW[[:space:]].*$N8N_IP" \
    || { say "FALTA: regla ALLOW de $PORT desde $N8N_IP"; return 1; }
  printf '%s\n' "$s" | grep -Eq "^$PORT/tcp[[:space:]].*DENY" \
    || { say "FALTA: regla DENY de $PORT"; return 1; }
  return 0
}

# ------------------------------------------------------------------ revisar
if [ "$MODO" = "revisar" ]; then
  say "== Cortafuegos del host de Ollama =="
  if is_active; then say "ufw: ACTIVO"; else say "ufw: INACTIVO (no filtra nada todavía)"; fi
  say ""
  say "Reglas actuales:"
  ufw_status
  say ""
  if ufw_status | grep -Eq "^$PORT/tcp[[:space:]].*DENY"; then
    say "Puerto $PORT: ya hay una regla DENY (parece cerrado al resto)."
  else
    say "Puerto $PORT: sin regla DENY -> hoy accesible desde toda la LAN (si ufw no lo bloquea)."
  fi
  say ""
  say "RESULTADO: REVISIÓN TERMINADA (no se cambió nada)."
  exit 0
fi

# ------------------------------------------------------------------ aplicar
if [ "$MODO" = "aplicar" ]; then
  say "Reglas a añadir en el host de Ollama:"
  say "  permitir  $PORT/tcp desde $N8N_IP (el servidor de n8n)"
  say "  denegar   $PORT/tcp al resto"
  say ""

  if is_active; then
    say "ufw está ACTIVO: añado solo estas dos reglas (no toco SSH ni el resto)."
    printf 'Escribe APLICAR para añadir las reglas: '
    read -r R || true; [ "$R" = "APLICAR" ] || die "cancelado (no se tocó nada)"
    ufw allow from "$N8N_IP" to any port "$PORT" proto tcp || die "no pude añadir la regla ALLOW"
    ufw deny "$PORT"/tcp || die "no pude añadir la regla DENY"
  else
    say "AVISO: ufw está INACTIVO. Activarlo aplica una política por defecto y PUEDE CORTAR TU SESIÓN SSH."
    if [ "${PEGASO_ACTIVAR_UFW:-}" != "si" ]; then
      say ""
      say "No activo el cortafuegos por mi cuenta. Si quieres activarlo, vuelve a ejecutar así"
      say "(MEJOR desde la consola física o con una 2.ª sesión SSH abierta):"
      say "  PEGASO_ACTIVAR_UFW=si bash $0 aplicar"
      say "Primero permitiré SSH ($SSH_PORT/tcp) para no dejarte fuera."
      die "ufw inactivo; no se activó nada"
    fi
    say "Voy a: permitir SSH ($SSH_PORT/tcp), añadir las reglas de Ollama y ACTIVAR ufw."
    say "Ten abierta una 2.ª sesión por si acaso."
    printf 'Escribe APLICAR-Y-ACTIVAR para continuar: '
    read -r R || true; [ "$R" = "APLICAR-Y-ACTIVAR" ] || die "cancelado (no se tocó nada)"
    ufw allow "$SSH_PORT"/tcp || die "no pude permitir SSH; NO activo ufw"
    ufw allow from "$N8N_IP" to any port "$PORT" proto tcp || die "no pude añadir la regla ALLOW"
    ufw deny "$PORT"/tcp || die "no pude añadir la regla DENY"
    ufw --force enable || die "no pude activar ufw"
  fi

  say ""
  if verify_rules; then
    say "RESULTADO: OLLAMA CERRADO Y VERIFICADO (solo $N8N_IP llega a $PORT)."
    say "Revertir: bash $0 revertir"
    exit 0
  fi
  die "las reglas no quedaron como se esperaba; revisa 'ufw status'"
fi

# ------------------------------------------------------------------ revertir
if [ "$MODO" = "revertir" ]; then
  say "Quito las dos reglas de Ollama (ALLOW desde $N8N_IP y DENY de $PORT)."
  say "NO desactivo ufw ni quito la regla de SSH (eso es decisión aparte)."
  printf 'Escribe REVERTIR para continuar: '
  read -r R || true; [ "$R" = "REVERTIR" ] || die "cancelado (no se tocó nada)"
  ufw delete allow from "$N8N_IP" to any port "$PORT" proto tcp 2>/dev/null || say "(no estaba la regla ALLOW)"
  ufw delete deny "$PORT"/tcp 2>/dev/null || say "(no estaba la regla DENY)"
  say ""
  say "RESULTADO: REGLAS DE OLLAMA QUITADAS."
  say "Estado de $PORT ahora:"
  ufw_status | grep -E "^$PORT/tcp" || say "  (sin reglas para $PORT)"
  exit 0
fi

die "uso: cerrar_ollama.sh [revisar|aplicar|revertir]"
