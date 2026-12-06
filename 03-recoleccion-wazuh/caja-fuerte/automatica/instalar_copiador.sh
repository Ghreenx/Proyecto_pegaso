#!/usr/bin/env bash
# =====================================================================
# PASO 2 de la caja fuerte automática. Ejecutar como root en el servidor
# Wazuh, en una sesión SSH interactiva:   bash instalar_copiador.sh
#
#   1. Comprobaciones: python3 + requests, Indexer en 127.0.0.1:9200.
#   2. Usuario del Indexer pegaso_evidence con un rol de SOLO LECTURA sobre
#      wazuh-alerts-* (pide una vez la clave de admin del Indexer; no se
#      guarda). Su contraseña es aleatoria y solo queda en
#      /etc/pegaso/evidence.env (root, 600), junto con la clave X-PEGASO-Token.
#   3. Instala el copiador en /opt/pegaso/wazuh/pipeline/ y las unidades
#      systemd. El temporizador queda APAGADO hasta activar_copiador.sh.
#   4. Muestra UNA VEZ la clave X-PEGASO-Token para la credencial de n8n.
# Si ya existe /etc/pegaso/evidence.env, se reutiliza (no cambia claves).
# Para crear claves nuevas:  bash instalar_copiador.sh --nuevas-claves
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
ENVF=/etc/pegaso/evidence.env
DEST=/opt/pegaso/wazuh/pipeline/pegaso_evidence_retriever.py
UNITDIR=/etc/systemd/system
IX=https://127.0.0.1:9200
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-copiador-instalacion-$TS"
NUEVAS=0; [ "${1:-}" = "--nuevas-claves" ] && NUEVAS=1
mkdir -p "$OUT"
log()  { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-copiador-instalacion.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-copiador-instalacion.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-copiador-instalacion.tgz"
}
trap finish EXIT
sha() { sha256sum < "$1" | cut -d' ' -f1; }

log "1/4 Comprobaciones"
[ "$(id -u)" = 0 ] || fail "ejecutar como root"
for f in pegaso_evidence_retriever.py pegaso-evidence-retriever.service pegaso-evidence-retriever.timer; do
    [ -f "$KIT/$f" ] || fail "falta $f en el kit"
done
python3 -c 'import requests' 2>/dev/null || fail "python3 no tiene el módulo requests"
CODE="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "$IX/" || true)"
[ "$CODE" = "401" ] || fail "el Indexer no responde en $IX como se esperaba (HTTP $CODE)"
log "    OK: python3 + requests; Indexer en $IX (pide autenticación)"

log "2/4 Usuario de solo lectura en el Indexer y claves"
if [ -f "$ENVF" ] && [ "$NUEVAS" = 0 ]; then
    log "    Ya existe $ENVF: se reutilizan el usuario y las claves"
    SHOW_TOKEN=0
else
    read -rsp "    Clave del usuario admin del Wazuh Indexer: " IXP; echo
    ADM() { printf 'user = "admin:%s"\n' "$IXP" | curl -sk -K - -H 'Content-Type: application/json' -o "$OUT/adm_resp.json" -w '%{http_code}' "$@"; }
    [ "$(ADM "$IX/_plugins/_security/authinfo")" = "200" ] || { unset IXP; fail "la clave de admin no es válida"; }
    IXUSER_PASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 28)Aa9."
    TOKEN="$(head -c 48 /dev/urandom | sha256sum | cut -c1-64)"
    c1="$(ADM -X PUT "$IX/_plugins/_security/api/roles/pegaso_evidence_read" \
          -d '{"description":"PEGASO: lectura de wazuh-alerts-* para la caja fuerte","index_permissions":[{"index_patterns":["wazuh-alerts-*"],"allowed_actions":["read"]}]}')"
    # El cuerpo con la contraseña va en un archivo privado temporal (no en la línea de
    # órdenes ni en los resultados) porque la entrada estándar de curl lleva la clave de admin.
    BODY="$(umask 077; mktemp /root/.pegaso-ix-XXXXXX)"
    printf '{"password":"%s","description":"PEGASO copiador de originales (solo lectura)"}' "$IXUSER_PASS" > "$BODY"
    c2="$(ADM -X PUT "$IX/_plugins/_security/api/internalusers/pegaso_evidence" --data-binary @"$BODY")"
    rm -f "$BODY"
    c3="$(ADM -X PUT "$IX/_plugins/_security/api/rolesmapping/pegaso_evidence_read" -d '{"users":["pegaso_evidence"]}')"
    unset IXP
    log "    Indexer: rol HTTP $c1, usuario HTTP $c2, asignación HTTP $c3"
    for c in "$c1" "$c2" "$c3"; do
        case "$c" in 200|201) ;; *) cat "$OUT/adm_resp.json" 2>/dev/null; fail "el Indexer rechazó la creación (HTTP $c)";; esac
    done
    umask 077
    mkdir -p /etc/pegaso && chmod 700 /etc/pegaso
    cat > "$ENVF.tmp" <<EOF
# PEGASO - copiador de originales (creado $TS por instalar_copiador.sh). NO versionar.
PEGASO_INDEXER_URL=$IX
PEGASO_INDEXER_USER=pegaso_evidence
PEGASO_INDEXER_PASSWORD=$IXUSER_PASS
PEGASO_N8N_URL=http://N8N-DB:5678/webhook/pegaso/evidence
PEGASO_EVIDENCE_TOKEN=$TOKEN
PEGASO_BATCH=500
EOF
    chmod 600 "$ENVF.tmp" && mv -f "$ENVF.tmp" "$ENVF"
    unset IXUSER_PASS
    SHOW_TOKEN=1
    log "    OK: $ENVF (root, 600)"
fi
# Comprobación con el usuario nuevo: puede buscar en wazuh-alerts-*
set -a; . "$ENVF"; set +a
RC="$(printf 'user = "%s:%s"\n' "$PEGASO_INDEXER_USER" "$PEGASO_INDEXER_PASSWORD" \
      | curl -sk -K - -o "$OUT/prueba_lectura.json" -w '%{http_code}' -H 'Content-Type: application/json' \
        "$IX/wazuh-alerts-*/_search" -d '{"size":0,"track_total_hits":true}')"
[ "$RC" = "200" ] || fail "el usuario pegaso_evidence no puede leer wazuh-alerts-* (HTTP $RC)"
log "    OK: pegaso_evidence lee wazuh-alerts-* ($(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['hits']['total']['value'])" "$OUT/prueba_lectura.json") alertas)"
RW="$(printf 'user = "%s:%s"\n' "$PEGASO_INDEXER_USER" "$PEGASO_INDEXER_PASSWORD" \
      | curl -sk -K - -o /dev/null -w '%{http_code}' "$IX/_plugins/_security/api/internalusers")"
[ "$RW" = "403" ] || [ "$RW" = "401" ] || fail "pegaso_evidence puede leer la configuración de seguridad (HTTP $RW)"
log "    OK: pegaso_evidence NO accede a la configuración de seguridad (HTTP $RW)"

log "3/4 Copiador y unidades systemd"
if [ -f "$DEST" ] && [ "$(sha "$DEST")" = "$(sha "$KIT/pegaso_evidence_retriever.py")" ]; then
    log "    El copiador ya estaba instalado e idéntico"
else
    cp "$KIT/pegaso_evidence_retriever.py" "$DEST.tmp" && chmod 750 "$DEST.tmp" && mv -f "$DEST.tmp" "$DEST"
    log "    Instalado $DEST ($(sha "$DEST" | cut -c1-16)…)"
fi
install -m 644 "$KIT/pegaso-evidence-retriever.service" "$UNITDIR/pegaso-evidence-retriever.service"
install -m 644 "$KIT/pegaso-evidence-retriever.timer" "$UNITDIR/pegaso-evidence-retriever.timer"
systemctl daemon-reload
log "    Unidades instaladas; temporizador: $(systemctl is-enabled pegaso-evidence-retriever.timer 2>/dev/null || true) (se activa en el paso 5)"

log "4/4 Clave para n8n"
if [ "$SHOW_TOKEN" = 1 ]; then
    echo
    echo "  ============================================================"
    echo "  Credencial \"Header Auth\" para n8n (cópiala AHORA; no se vuelve a mostrar):"
    echo "    Name:  X-PEGASO-Token"
    echo "    Value: $PEGASO_EVIDENCE_TOKEN"
    echo "  ============================================================"
else
    log "    La clave no cambió (está en $ENVF). Para verla:  grep TOKEN $ENVF"
fi
log "RESULTADO: COPIADOR INSTALADO (temporizador apagado)"
