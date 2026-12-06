#!/usr/bin/env bash
# =====================================================================
# ANTES de editar n8n (solo lectura). Ejecutar como root en el servidor n8n:
#     bash antes_wf2b.sh
#
# 1. Comprueba que los 4 nodos publicados tienen exactamente el SQL contra
#    el que se probó wf-2b-v1 (si no, NO hay que editar: avisar).
# 2. Guarda una copia importable de la versión publicada de los dos
#    workflows en /root/pegaso-backups/ (además del historial de n8n).
# 3. Guarda la "foto" de todos los nodos para comparar después.
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
STATE=/root/pegaso-backups/wf2b
TS="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$STATE" && chmod 700 /root/pegaso-backups "$STATE"

N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }
fail() { echo "FALLO: $*"; exit 1; }

docker ps --format '{{.Names}}' | grep -qx "$PROD" || fail "no está en ejecución $PROD"

# SQL publicado esperado (versión probada en la regresión)
declare -A EXPECTED=(
    ["dm0Q6oqZT2sBudJ7|Create or Update Incident"]=abc96053b460d906d7c193beb191b22c56232ea0eda6d24ea8acdcb558d8256d
    ["dm0Q6oqZT2sBudJ7|Correlate Existing Context"]=62867776f51067f7233fabf35e28f4c28b8a1a4a30d09bab6ac54dd29c3d06da
    ["dm0Q6oqZT2sBudJ7|Correlate Incoming Context"]=35d64203b73fad85508ec3541a7ae45d061e1c4eaad31585efc9a2a193e4635b
    ["M9x5p4Ir1fpsip5c|Correlate Context"]=35d64203b73fad85508ec3541a7ae45d061e1c4eaad31585efc9a2a193e4635b
)

N -At < "$KIT/nodos.sql" > "$STATE/foto_antes.txt"
N -At -c "SELECT id || '|' || active || '|' || coalesce(\"activeVersionId\", '-') FROM workflow_entity WHERE id IN ('dm0Q6oqZT2sBudJ7','M9x5p4Ir1fpsip5c') ORDER BY 1" \
    > "$STATE/versiones_antes.txt"

ok=1
for key in "${!EXPECTED[@]}"; do
    got="$(grep -F "$key|" "$STATE/foto_antes.txt" | cut -d'|' -f4)"
    if [ "$got" = "${EXPECTED[$key]}" ]; then
        echo "OK   publicado = versión probada: $key"
    else
        echo "DIFERENTE: $key (publicado ${got:-no encontrado})"; ok=0
    fi
done
grep -q '|true|' "$STATE/versiones_antes.txt" || fail "algún workflow no está activo"

for id in dm0Q6oqZT2sBudJ7 M9x5p4Ir1fpsip5c; do
    N -At -c "SELECT json_build_object('name', w.name, 'nodes', h.nodes, 'connections', h.connections, 'settings', w.settings)
              FROM workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\" WHERE w.id = '$id'" \
        > "$STATE/respaldo_${id}_antes_${TS}.json"
    [ -s "$STATE/respaldo_${id}_antes_${TS}.json" ] || fail "no se pudo respaldar $id"
done
sha256sum "$STATE"/respaldo_*_antes_${TS}.json > "$STATE/respaldo_${TS}.sha256"
date -u +%Y-%m-%dT%H:%M:%SZ > "$STATE/hora_antes.txt"

echo
cat "$STATE/versiones_antes.txt" | sed 's/^/Versión publicada: /'
echo "Respaldos: $(ls "$STATE"/respaldo_*_antes_${TS}.json | tr '\n' ' ')"
if [ "$ok" = 1 ]; then
    echo "RESULTADO ANTES: LISTO PARA EDITAR (los 4 nodos publicados coinciden con la versión probada)"
else
    echo "RESULTADO ANTES: NO EDITAR - el SQL publicado no coincide con el probado; enviar este resultado para revisarlo"
    exit 1
fi
