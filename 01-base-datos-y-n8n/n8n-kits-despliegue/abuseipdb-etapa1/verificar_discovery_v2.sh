#!/usr/bin/env bash
# =====================================================================
# Destination Discovery v2 (A7 umbral 25 y A1-A3 motivo de AbuseIPDB). SOLO LEE.
# Ejecutar como root en el servidor n8n:
#     bash verificar_discovery_v2.sh antes     # tras importar la v2, ANTES de publicarla
#     bash verificar_discovery_v2.sh despues   # al menos 15 minutos después de publicarla
# antes:   prueba los nodos nuevos con el Node.js de n8n; comprueba que el Discovery
#          publicado sigue siendo el de partida (huellas_base.txt), que la v2
#          importada es exactamente la probada (huellas.txt), sus credenciales y
#          que no está publicada.
# despues: la v2 publicada es la probada y la anterior está despublicada; desde
#          que la v2 recibe flujos: ningún evento de reputación por debajo de 25,
#          motivo (categorías) en lo consultado, respuestas guardadas sin la
#          lista completa, cada consulta gasta 1 del cupo y errores de ejecución.
# Resultados: /tmp/pegaso-verificar-discovery-v2-<modo>.tgz
# =====================================================================
set -uo pipefail

MODO="${1:-}"
[ "$MODO" = antes ] || [ "$MODO" = despues ] || { echo "Uso: bash verificar_discovery_v2.sh antes|despues"; exit 1; }
KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
N8N=pegaso-n8n
WF="PEGASO - Destination Discovery - v2"
OLD_ID=Nb6crWSJnhUQQ4g8
UMBRAL=25
OUT="/tmp/pegaso-verificar-discovery-v2-$MODO-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
log() { echo "$*" | tee -a "$OUT/resumen.txt"; }
FAILS=0; WARN=0
bad()  { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
warn() { log "AVISO: $*"; WARN=$((WARN + 1)); }
finish() {
    tar czf "/tmp/pegaso-verificar-discovery-v2-$MODO.tgz" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 "/tmp/pegaso-verificar-discovery-v2-$MODO.tgz" 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-verificar-discovery-v2-$MODO.tgz"
}
trap finish EXIT
N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
[ "$(id -u)" = 0 ] || { echo "ejecutar como root"; exit 1; }
for f in huellas.txt huellas_base.txt probar_a7.js; do
    [ -f "$KIT/$f" ] || { echo "falta $f en $KIT"; exit 1; }
done

# huellas <id> <borrador|publicado>: las mismas cadenas que n8n/workflows/abuseipdb-a7/armar_workflow.py
huellas() {
    local src
    if [ "$2" = publicado ]; then
        src="SELECT h.nodes::json AS nodes, h.connections::json AS conns FROM workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\" WHERE w.id = '$1'"
    else
        src="SELECT w.nodes::json AS nodes, w.connections::json AS conns FROM workflow_entity w WHERE w.id = '$1'"
    fi
    N -At <<SQL
WITH src AS ($src),
n AS (SELECT x AS n FROM src CROSS JOIN LATERAL json_array_elements(src.nodes) x WHERE x->>'type' <> 'n8n-nodes-base.stickyNote'),
pares AS (SELECT n, k, coalesce((SELECT string_agg((p->>'name') || '=' || (p->>'value'), ';' ORDER BY o)
                                 FROM json_array_elements(n->'parameters'->k->'parameters') WITH ORDINALITY q(p, o)), '') AS v
          FROM n CROSS JOIN (VALUES ('queryParameters'), ('headerParameters')) kk(k)
          WHERE n->>'type' = 'n8n-nodes-base.httpRequest'),
h AS (
    SELECT n->>'name' AS nodo, 'tipo' AS clave, (n->>'type') || '@' || (n->>'typeVersion') || '|' || coalesce(n->>'onError', '-') AS v FROM n
    UNION ALL
    SELECT n->>'name', k.key, n->'parameters'->>k.key FROM n CROSS JOIN (VALUES ('query'), ('jsCode'), ('jsonBody'), ('mode')) k(key)
    WHERE n->'parameters'->>k.key IS NOT NULL
    UNION ALL
    SELECT n->>'name', 'http', coalesce(n->'parameters'->>'method', '-') || '|' || coalesce(n->'parameters'->>'url', '-') || '|'
           || (SELECT v FROM pares p WHERE p.n::text = n.n::text AND p.k = 'queryParameters') || '|'
           || (SELECT v FROM pares p WHERE p.n::text = n.n::text AND p.k = 'headerParameters')
    FROM n WHERE n->>'type' = 'n8n-nodes-base.httpRequest'
    UNION ALL
    SELECT n->>'name', 'webhook', coalesce(n->'parameters'->>'httpMethod', '-') || '|' || coalesce(n->'parameters'->>'path', '-')
    FROM n WHERE n->>'type' = 'n8n-nodes-base.webhook'
    UNION ALL
    SELECT n->>'name', 'condiciones',
           (SELECT string_agg((c->>'leftValue') || '|' || (c->'operator'->>'operation') || '|' || coalesce(c->>'rightValue', ''), ',' ORDER BY o)
            FROM json_array_elements(n->'parameters'->'conditions'->'conditions') WITH ORDINALITY x(c, o))
    FROM n WHERE n->>'type' = 'n8n-nodes-base.if'
    UNION ALL
    SELECT n->>'name', 'reglas',
           (SELECT string_agg((v->>'outputKey') || '|' || (c->>'leftValue') || '|' || (c->'operator'->>'operation') || '|' || coalesce(c->>'rightValue', ''),
                              ',' ORDER BY vo, co)
            FROM json_array_elements(n->'parameters'->'rules'->'values') WITH ORDINALITY a(v, vo)
            CROSS JOIN LATERAL json_array_elements(v->'conditions'->'conditions') WITH ORDINALITY b(c, co))
    FROM n WHERE n->>'type' = 'n8n-nodes-base.switch'
    UNION ALL
    SELECT '(workflow)', 'conexiones',
           (SELECT string_agg(e.src || '|' || e.i || '|' || e.dst || '|' || e.j, E'\n' ORDER BY e.src COLLATE "C", e.i, e.dst COLLATE "C", e.j)
            FROM (SELECT c.key AS src, (m.o - 1) AS i, t->>'node' AS dst, (t->>'index')::int AS j
                  FROM src CROSS JOIN LATERAL json_each(src.conns) c
                  CROSS JOIN LATERAL json_array_elements(c.value->'main') WITH ORDINALITY m(arr, o)
                  CROSS JOIN LATERAL json_array_elements(m.arr) t) e)
)
SELECT nodo || '|' || clave || '|' || encode(sha256(convert_to(rtrim(replace(v, E'\r\n', E'\n'), E' \n\t'), 'UTF8')), 'hex') FROM h;
SQL
}
# comparar <archivo de huellas> <huellas obtenidas> <descripción>: 0 si coinciden todas y no sobra ninguna
comparar() {
    local ok=1 count=0 node key sha
    while IFS='|' read -r node key sha; do
        case "$node" in ''|'#'*) continue ;; esac
        count=$((count + 1))
        printf '%s\n' "$2" | grep -xF "$node|$key|$sha" > /dev/null || { log "      distinto: $node ($key)"; ok=0; }
    done < "$1"
    local got
    got="$(printf '%s\n' "$2" | grep -c .)"
    [ "$got" = "$count" ] || { log "      hay $got huellas y se esperaban $count (nodos añadidos o quitados)"; ok=0; }
    [ "$ok" = 1 ]
}
# credencial Postgres de cada nodo: "nodo|id"
credenciales() {
    local src
    if [ "$2" = publicado ]; then
        src="SELECT h.nodes::json AS nodes FROM workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\" WHERE w.id = '$1'"
    else
        src="SELECT w.nodes::json AS nodes FROM workflow_entity w WHERE w.id = '$1'"
    fi
    N -At -c "SELECT (n->>'name') || '|' || coalesce(n->'credentials'->'postgres'->>'id', '-') FROM ($src) s CROSS JOIN LATERAL json_array_elements(s.nodes) n
              WHERE n->>'type' = 'n8n-nodes-base.postgres' ORDER BY 1"
}

log "== $(TZ='<-05>5' date '+%Y-%m-%d %H:%M') (hora de Ecuador) · modo: $MODO"
OLDROW="$(N -At -c "SELECT active::text || '|' || coalesce(\"activeVersionId\", '-') || '|' || coalesce(\"isArchived\", false)::text FROM workflow_entity WHERE id = '$OLD_ID'")"
IFS='|' read -r OLD_ACTIVE OLD_VER OLD_ARCH <<< "$OLDROW"
ROWS="$(N -At -c "SELECT id || '|' || active::text || '|' || coalesce(\"activeVersionId\", '-') || '|' || coalesce(settings::json->>'executionOrder', '-')
                  FROM workflow_entity WHERE name = '$WF' AND NOT coalesce(\"isArchived\", false)")"
NROWS="$(printf '%s' "$ROWS" | grep -c .)"

if [ "$MODO" = antes ]; then
    log "== 1. Nodos nuevos con el Node.js de n8n ($(docker exec "$N8N" node --version 2>/dev/null))"
    docker exec -i "$N8N" node - < "$KIT/probar_a7.js" > "$OUT/probar_a7.txt" 2>&1
    if grep -q "RESULTADO A7: TODO OK" "$OUT/probar_a7.txt"; then log "OK   $(grep -c '^OK' "$OUT/probar_a7.txt") comprobaciones"
    else grep -E '^FALLO|Error' "$OUT/probar_a7.txt" | head -10 | tee -a "$OUT/resumen.txt"; bad "las pruebas de los nodos no pasan con el Node.js de n8n (ver probar_a7.txt)"; fi

    log "== 2. Discovery publicado hoy (punto de partida)"
    if [ "$OLD_ACTIVE" != true ] || [ "$OLD_VER" = "-" ]; then
        bad "\"PEGASO - Destination Discovery\" ($OLD_ID) no está publicado: este paso es antes del cambio"
    else
        BASE="$(huellas "$OLD_ID" publicado)"; printf '%s\n' "$BASE" > "$OUT/huellas_publicado_actual.txt"
        if comparar "$KIT/huellas_base.txt" "$BASE"; then log "OK   el publicado es el de partida ($(grep -c . <<< "$BASE") huellas; versión $OLD_VER)"
        else bad "el Discovery publicado ya no es el de partida: alguien lo cambió. No publiques la v2; envía el resultado"; fi
    fi

    log "== 3. v2 importada"
    if [ "$NROWS" != 1 ]; then
        bad "debe haber exactamente 1 workflow \"$WF\" sin archivar (hay $NROWS). ¿La importaste?"
    else
        IFS='|' read -r WID ACTIVE VER ORDER <<< "$ROWS"
        log "     id=$WID publicado=$ACTIVE executionOrder=$ORDER"
        [ "$ACTIVE" = false ] || bad "la v2 ya está publicada: este paso es antes de publicarla"
        [ "$ORDER" = v1 ] || bad "la v2 debe tener executionOrder v1 (como el publicado); tiene $ORDER"
        V2="$(huellas "$WID" borrador)"; printf '%s\n' "$V2" > "$OUT/huellas_v2_borrador.txt"
        if comparar "$KIT/huellas.txt" "$V2"; then log "OK   la v2 importada es exactamente la probada ($(grep -c . <<< "$V2") huellas)"
        else bad "la v2 importada no es la probada: vuelve a importarla sin tocar nada"; fi
        CRED_OLD="$(credenciales "$OLD_ID" publicado | cut -d'|' -f2 | sort -u)"
        CRED_V2="$(credenciales "$WID" borrador)"; printf '%s\n' "$CRED_V2" > "$OUT/credenciales_v2.txt"
        if [ "$(printf '%s\n' "$CRED_V2" | cut -d'|' -f2 | sort -u)" = "$CRED_OLD" ] && [ "$(grep -c . <<< "$CRED_OLD")" = 1 ]; then
            log "OK   los $(grep -c . <<< "$CRED_V2") nodos de PostgreSQL usan la misma credencial que el publicado ($CRED_OLD)"
        else
            bad "credenciales de PostgreSQL distintas de las del publicado (ver credenciales_v2.txt): elige \"Postgres account\" en esos nodos"
        fi
    fi

    log "== 4. Situación de partida (últimas 24 h)"
    P -At > "$OUT/partida.txt" 2>&1 <<SQL
SELECT 'eventos_reputacion_24h|' || count(*) || '|bajo_' || $UMBRAL || '=' || count(*) FILTER (WHERE sc < $UMBRAL)
FROM (SELECT CASE WHEN r->>'provider_score' ~ '^[0-9]+(\.[0-9]+)?$' THEN (r->>'provider_score')::numeric END AS sc
      FROM public.security_events se
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                                   THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r
      WHERE se.source_product = 'Destination Discovery' AND se.event_class = 'threat_intelligence_reputation_signal'
        AND se.ingested_at > now() - interval '24 hours' AND r->>'provider' = 'AbuseIPDB') s;
SQL
    sed 's/^/     /' "$OUT/partida.txt" | tee -a "$OUT/resumen.txt"
    if [ "$FAILS" = 0 ]; then log "RESULTADO ANTES: LISTO PARA PUBLICAR ($WARN aviso(s))"
    else log "RESULTADO ANTES: NO PUBLICAR ($FAILS problema(s)): envía el resultado"; fi
    exit 0
fi

# ------------------------------------------------------------------ despues
log "== 1. Publicación"
if [ "$NROWS" != 1 ]; then
    bad "debe haber exactamente 1 workflow \"$WF\" sin archivar (hay $NROWS)"
    log "RESULTADO DESPUÉS: $FAILS PROBLEMA(S)"; exit 0
fi
IFS='|' read -r WID ACTIVE VER ORDER <<< "$ROWS"
{ [ "$ACTIVE" = true ] && [ "$VER" != "-" ]; } || bad "la v2 no está publicada"
[ "$OLD_ACTIVE" = true ] && bad "el Discovery anterior sigue publicado: despublícalo (sin borrarlo); no pueden estar los dos"
[ "$OLD_ACTIVE" = false ] && log "OK   el Discovery anterior está despublicado (se conserva para volver atrás; archivado=$OLD_ARCH)"
V2="$(huellas "$WID" publicado)"; printf '%s\n' "$V2" > "$OUT/huellas_v2_publicado.txt"
if comparar "$KIT/huellas.txt" "$V2"; then log "OK   la v2 publicada es exactamente la probada ($(grep -c . <<< "$V2") huellas)"
else bad "la v2 publicada no es la probada"; fi

log "== 2. Desde que la v2 recibe flujos"
DESDE="$(N -At -c "SELECT coalesce(to_char(min(\"startedAt\") AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS+00'), '') FROM execution_entity WHERE \"workflowId\" = '$WID'")"
if [ -z "$DESDE" ]; then
    warn "la v2 todavía no tiene ejecuciones guardadas: espera unos minutos y repite"
    log "RESULTADO DESPUÉS: $FAILS problema(s), $WARN aviso(s)"; exit 0
fi
log "     primera ejecución guardada: $(N -At -c "SELECT to_char(timestamptz '$DESDE' AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI') || ' (Ecuador)'")"
N -At -c "SELECT status || '|' || count(*) FROM execution_entity WHERE \"workflowId\" = '$WID' GROUP BY status ORDER BY status" > "$OUT/ejecuciones.txt"
sed 's/^/     ejecuciones|/' "$OUT/ejecuciones.txt" | tee -a "$OUT/resumen.txt"
ERR="$(grep '^error|' "$OUT/ejecuciones.txt" | cut -d'|' -f2)"; OKS="$(grep '^success|' "$OUT/ejecuciones.txt" | cut -d'|' -f2)"
[ -n "$ERR" ] && [ "${ERR:-0}" -gt 0 ] && { [ -z "$OKS" ] && bad "todas las ejecuciones de la v2 fallan" || warn "$ERR ejecución(es) con error: revisa en n8n"; }

P -At > "$OUT/estado.txt" 2>&1 <<SQL
SELECT 'eventos_reputacion|' || count(*) || '|bajo_umbral=' || count(*) FILTER (WHERE sc < $UMBRAL)
       || '|con_motivo=' || count(*) FILTER (WHERE con_motivo) || '|puntuacion_min=' || coalesce(min(sc)::text, '-')
FROM (SELECT CASE WHEN r->>'provider_score' ~ '^[0-9]+(\.[0-9]+)?$' THEN (r->>'provider_score')::numeric END AS sc,
             jsonb_typeof(r #> '{metadata,reports_summary,categories}') = 'object' AS con_motivo
      FROM public.security_events se
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                                   THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r
      WHERE se.source_product = 'Destination Discovery' AND se.event_class = 'threat_intelligence_reputation_signal'
        AND se.ingested_at > timestamptz '$DESDE' AND r->>'provider' = 'AbuseIPDB') s;
SELECT 'consultas|' || count(*) FILTER (WHERE lookup_status = 'success') || '|aplazadas=' || count(*) FILTER (WHERE lookup_status = 'deferred_rate_limit')
       || '|otras=' || count(*) FILTER (WHERE lookup_status NOT IN ('success', 'deferred_rate_limit'))
FROM public.ti_lookup_attempts WHERE recorded_at > timestamptz '$DESDE';
SELECT 'cupo|consultas_del_dia=' || count(*) || '|restantes_max=' || coalesce(max(rem)::text, '-') || '|restantes_min=' || coalesce(min(rem)::text, '-')
FROM (SELECT CASE WHEN rate_headers ->> 'x-ratelimit-remaining' ~ '^[0-9]+$' THEN (rate_headers ->> 'x-ratelimit-remaining')::int END AS rem
      FROM public.ti_lookup_attempts
      WHERE lookup_status = 'success' AND recorded_at > timestamptz '$DESDE'
        AND (recorded_at AT TIME ZONE 'UTC')::date = (now() AT TIME ZONE 'UTC')::date) s WHERE rem IS NOT NULL;
SELECT 'cache|renovadas=' || count(*) || '|con_motivo=' || count(*) FILTER (WHERE metadata ? 'reports_summary')
       || '|con_lista_completa=' || count(*) FILTER (WHERE raw_response -> 'data' ? 'reports')
       || '|raw_response_max_bytes=' || coalesce(max(pg_column_size(raw_response))::text, '-')
       || '|bajo_umbral=' || count(*) FILTER (WHERE provider_score > 0 AND provider_score < $UMBRAL)
FROM public.threat_intelligence WHERE provider = 'AbuseIPDB' AND queried_at > timestamptz '$DESDE';
SELECT 'motivo_ejemplo|' || indicator_value || '|' || provider_score || '|' || (metadata #> '{reports_summary,categories}')::text
FROM public.threat_intelligence
WHERE provider = 'AbuseIPDB' AND queried_at > timestamptz '$DESDE' AND jsonb_typeof(metadata #> '{reports_summary,categories}') = 'object'
  AND metadata #> '{reports_summary,categories}' <> '{}'::jsonb
ORDER BY provider_score DESC, queried_at DESC LIMIT 3;
SQL
sed 's/^/     /' "$OUT/estado.txt" | tee -a "$OUT/resumen.txt"
grep -qiE '^(ERROR|psql)' "$OUT/estado.txt" && bad "alguna consulta de estado falló (ver estado.txt)"
EV="$(grep '^eventos_reputacion|' "$OUT/estado.txt")"
BAJO="$(sed -n 's/.*|bajo_umbral=\([0-9]*\)|.*/\1/p' <<< "$EV")"
[ "${BAJO:-0}" = 0 ] && log "OK   ningún evento de reputación por debajo de $UMBRAL desde la v2" \
                     || bad "$BAJO evento(s) de reputación por debajo de $UMBRAL desde la v2 (no debería haber ninguno)"
CA="$(grep '^cache|' "$OUT/estado.txt")"
REN="$(sed -n 's/^cache|renovadas=\([0-9]*\)|.*/\1/p' <<< "$CA")"
MOT="$(sed -n 's/.*|con_motivo=\([0-9]*\)|.*/\1/p' <<< "$CA")"
LISTA="$(sed -n 's/.*|con_lista_completa=\([0-9]*\)|.*/\1/p' <<< "$CA")"
[ "${LISTA:-0}" = 0 ] || bad "$LISTA respuesta(s) guardadas con la lista completa de reportes (no debería)"
CUPO="$(grep '^cupo|' "$OUT/estado.txt")"
NC="$(sed -n 's/^cupo|consultas_del_dia=\([0-9]*\)|.*/\1/p' <<< "$CUPO")"
MX="$(sed -n 's/.*|restantes_max=\([0-9-]*\)|.*/\1/p' <<< "$CUPO")"; MN="$(sed -n 's/.*|restantes_min=\([0-9-]*\)$/\1/p' <<< "$CUPO")"
if [ "${NC:-0}" -ge 2 ] && [ "$MX" != "-" ]; then
    [ $((MX - MN)) = $((NC - 1)) ] && log "OK   cada consulta con verbose gasta 1 del cupo ($NC consultas hoy: de $MX a $MN restantes)" \
                                  || warn "el cupo bajó $((MX - MN)) con $NC consultas (se esperaba $((NC - 1))): revisa si verbose gasta más"
fi
[ "${REN:-0}" -gt 0 ] && [ "${MOT:-0}" = 0 ] && bad "hay $REN consulta(s) nuevas pero ninguna trae el motivo: AbuseIPDB no atendió verbose"
if [ "$FAILS" -gt 0 ]; then
    log "RESULTADO DESPUÉS: $FAILS PROBLEMA(S), $WARN aviso(s): envía el resultado"
elif [ "${REN:-0}" = 0 ]; then
    log "RESULTADO DESPUÉS: PUBLICACIÓN CORRECTA; FALTA VER UNA CONSULTA REAL ($WARN aviso(s)). El cupo de AbuseIPDB vuelve a las 19:00 (Ecuador): repite después."
else
    log "RESULTADO DESPUÉS: PUBLICACIÓN VERIFICADA ($REN consultas nuevas, $MOT con motivo; $WARN aviso(s))"
fi
