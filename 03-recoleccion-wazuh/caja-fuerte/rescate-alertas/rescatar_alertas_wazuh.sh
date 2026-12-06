#!/usr/bin/env bash
# =====================================================================
# Rescate de alertas que no están en el Indexer. PASO 2 de 3.
# Ejecutar como root en el servidor Wazuh:
#     bash rescatar_alertas_wazuh.sh /tmp/pegaso-no-indexadas.tsv
#   1. Copia protegida de TODOS los archivos diarios de alertas
#      (ossec-alerts-*.json.gz y .sum, unos pocos MB por día) en
#      /root/pegaso-backups/alerts-rescate/, verificada con sha256.
#   2. Escaneo de solo lectura de los días que indican los ids de alerta
#      (y el día siguiente, por si la alerta quedó en el archivo posterior):
#      la línea debe tener exactamente ese "id" de alerta; cada archivo se
#      compara con el .sum que escribió Wazuh.
# No escribe en ninguna base de datos.
# Resultado: /tmp/pegaso-alertas-resultado.tgz (llevarlo al servidor n8n)
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
CLAVES="${1:-/tmp/pegaso-no-indexadas.tsv}"
SRC=/var/ossec/logs/alerts
DST=/root/pegaso-backups/alerts-rescate
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-alertas-$TS"
mkdir -p "$OUT"
log()  { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$OUT/informe.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-alertas-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-alertas-resultado.tgz 2>/dev/null || true
    echo "Resultado: /tmp/pegaso-alertas-resultado.tgz"
}
trap finish EXIT
trap 'log "FALLO inesperado en la línea $LINENO"' ERR

[ "$(id -u)" = 0 ] || fail "ejecutar como root"
[ -s "$CLAVES" ] || fail "no existe $CLAVES (copiarlo desde el servidor n8n)"
cp "$CLAVES" "$OUT/claves.tsv"
log "Alertas a rescatar: $(wc -l < "$CLAVES")"

log "1/2 Copia protegida de los archivos diarios de alertas en $DST"
mkdir -p "$DST" && chmod 700 /root/pegaso-backups "$DST"
N=0
while IFS= read -r f; do
    rel="${f#$SRC/}"; mkdir -p "$DST/$(dirname "$rel")"
    if [ -f "$DST/$rel" ] && cmp -s "$f" "$DST/$rel"; then continue; fi
    cp -p "$f" "$DST/$rel.tmp" && mv -f "$DST/$rel.tmp" "$DST/$rel"
    cmp -s "$f" "$DST/$rel" || fail "la copia de $rel no coincide"
    N=$((N + 1))
done < <(find "$SRC" -type f \( -name 'ossec-alerts-*.json.gz' -o -name 'ossec-alerts-*.json.sum' \) | sort)
log "    copiados $N archivos nuevos; total protegidos: $(find "$DST" -type f | wc -l) ($(du -sh "$DST" | cut -f1))"
( cd "$DST" && find . -type f -name '*.gz' -exec sha256sum {} + | sort -k2 ) > "$OUT/sha256_alertas_gz.txt"

log "2/2 Escaneo (solo lectura)"
# Días UTC indicados por los ids (parte entera = segundos), más el día siguiente
mapfile -t FILES < <(cut -f2 "$CLAVES" | cut -d. -f1 | while read -r s; do
    for d in 0 86400; do LC_ALL=C date -u -d "@$((s + d))" +"$SRC/%Y/%b/ossec-alerts-%d.json.gz"; done
done | sort -u | while read -r p; do [ -f "$p" ] && echo "$p"; done)
[ "${#FILES[@]}" -gt 0 ] || fail "no existe ningún archivo diario de alertas de esos días"
printf '    %s\n' "${FILES[@]}" | tee -a "$OUT/informe.txt"
RC=0
nice -n 10 python3 "$KIT/escanear_alertas.py" "$OUT/claves.tsv" "$OUT/rescate.jsonl" "${FILES[@]}" 2>&1 | tee -a "$OUT/informe.txt" || RC=$?
[ -s "$OUT/rescate.jsonl" ] || fail "el escaneo no produjo resultados"
grep '"tipo": "alerta"' "$OUT/rescate.jsonl" | grep -o '"estado": "[a-z_]*"' | sort | uniq -c | sed 's/^/    /' | tee -a "$OUT/informe.txt"
if [ "$RC" = 0 ]; then
    log "RESULTADO: TODAS LAS ALERTAS ENCONTRADAS Y ARCHIVOS VERIFICADOS CONTRA SU .sum"
else
    log "RESULTADO: escaneo terminado con avisos (ver arriba); solo se cargarán las alertas en estado ok"
fi
