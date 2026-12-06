#!/usr/bin/env bash
# =====================================================================
# Rescate de los Discovery candidate antiguos. PASO 2 de 3.
# Ejecutar como root en el servidor Wazuh:
#     bash rescatar_wazuh.sh /tmp/pegaso-rescate-claves.tsv
#
#   1. Copia protegida de los archivos diarios del 12, 13 y 14-oct (y sus
#      .sum) en /root/pegaso-backups/archives-rescate/, verificada con
#      sha256. Los originales no se tocan. Ocupa unos 1,8 GB.
#   2. Escaneo de solo lectura: para cada candidato busca la línea que da
#      la misma clave de Discovery y la misma hora exacta, y comprueba
#      cada archivo diario contra el .sum que escribió Wazuh.
# No escribe en ninguna base de datos.
# Resultado: /tmp/pegaso-rescate-resultado.tgz (llevarlo al servidor n8n)
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
CLAVES="${1:-/tmp/pegaso-rescate-claves.tsv}"
SRC=/var/ossec/logs/archives/2026/Oct
DST=/root/pegaso-backups/archives-rescate/2026-Oct
DISC=/opt/pegaso/wazuh/pipeline/pegaso_destination_discovery.py
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-rescate-$TS"
mkdir -p "$OUT"
log()  { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/informe.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-rescate-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-rescate-resultado.tgz 2>/dev/null || true
    echo "Resultado: /tmp/pegaso-rescate-resultado.tgz"
}
trap finish EXIT
trap 'log "FALLO inesperado en la línea $LINENO"' ERR

[ "$(id -u)" = 0 ] || fail "ejecutar como root"
[ -s "$CLAVES" ] || fail "no existe $CLAVES (copiarlo desde el servidor n8n)"
[ -f "$DISC" ] || fail "no existe $DISC"
cp "$CLAVES" "$OUT/claves.tsv"
log "Candidatos a rescatar: $(wc -l < "$CLAVES")"

FILES=()
for d in 12 13 14; do
    [ -f "$SRC/ossec-archive-$d.json.gz" ] && FILES+=("ossec-archive-$d.json.gz") || log "AVISO: no existe ossec-archive-$d.json.gz"
done
[ "${#FILES[@]}" -gt 0 ] || fail "no queda ningún archivo diario del 12-14 oct"

log "1/2 Copia protegida en $DST"
mkdir -p "$DST" && chmod 700 /root/pegaso-backups /root/pegaso-backups/archives-rescate "$DST"
NEED=0
for f in "${FILES[@]}"; do [ -f "$DST/$f" ] || NEED=$((NEED + $(stat -c %s "$SRC/$f"))); done
FREE=$(( $(df --output=avail -B1 "$DST" | tail -n 1) ))
[ "$NEED" -lt $((FREE - 20 * 1024 * 1024 * 1024)) ] || fail "no hay espacio suficiente (se necesitan $((NEED / 1048576)) MB y dejar 20 GB libres)"
for f in "${FILES[@]}"; do
    s_src="$(sha256sum < "$SRC/$f" | cut -d' ' -f1)"
    if [ -f "$DST/$f" ] && [ "$(sha256sum < "$DST/$f" | cut -d' ' -f1)" = "$s_src" ]; then
        log "    ya estaba copiado e idéntico: $f"
    else
        cp -p "$SRC/$f" "$DST/$f.tmp" && mv -f "$DST/$f.tmp" "$DST/$f"
        [ "$(sha256sum < "$DST/$f" | cut -d' ' -f1)" = "$s_src" ] || fail "la copia de $f no coincide"
        log "    copiado y verificado: $f ($(( $(stat -c %s "$DST/$f") / 1048576 )) MB)"
    fi
    sum="${f%.gz}"; sum="${sum}.sum"
    [ -f "$SRC/$sum" ] && cp -p "$SRC/$sum" "$DST/$sum" && cp "$SRC/$sum" "$OUT/$sum"
    echo "$s_src  $f" >> "$OUT/sha256_gz.txt"
done
cp "$OUT/sha256_gz.txt" "$DST/sha256_gz_$TS.txt"

log "2/2 Escaneo (solo lectura; puede tardar varios minutos)"
PATHS=()
for f in "${FILES[@]}"; do PATHS+=("$SRC/$f"); done
RC=0
nice -n 10 ionice -c3 python3 "$KIT/escanear_archives.py" "$OUT/claves.tsv" "$DISC" "$OUT/rescate.jsonl" "${PATHS[@]}" \
    2>&1 | tee -a "$OUT/informe.txt" || RC=$?
[ -s "$OUT/rescate.jsonl" ] || fail "el escaneo no produjo resultados"
grep '"tipo": "candidato"' "$OUT/rescate.jsonl" | grep -o '"estado": "[a-z_]*"' | sort | uniq -c | sed 's/^/    /' | tee -a "$OUT/informe.txt"
if grep -q 'RESULTADO ESCANEO' "$OUT/informe.txt" && [ "$RC" = 0 ]; then
    log "RESULTADO: TODOS LOS CANDIDATOS ENCONTRADOS Y ARCHIVOS VERIFICADOS CONTRA SU .sum"
else
    log "RESULTADO: escaneo terminado con avisos (ver arriba); solo se cargarán los candidatos en estado ok"
fi
