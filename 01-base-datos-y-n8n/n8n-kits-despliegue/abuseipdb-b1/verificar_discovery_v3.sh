#!/usr/bin/env bash
# =====================================================================
# Destination Discovery v3 (B1: reserva, ritmo, cola por IP y día y caché según la respuesta). SOLO LEE.
# Ejecutar como root en el servidor n8n:
#     bash verificar_discovery_v3.sh antes     # tras aplicar la 016 e importar la v3, ANTES de publicarla
#     bash verificar_discovery_v3.sh despues   # al menos 30 minutos después de publicarla
# antes:   prueba los nodos nuevos con el Node.js de n8n; comprueba que la 016 está aplicada, que la v2 publicada sigue
#          siendo la de partida (huellas_base.txt), que la v3 importada es exactamente la probada (huellas.txt), sus
#          credenciales y que no está publicada.
# despues: la v3 publicada es la probada y la v2 está despublicada; desde que la v3 recibe flujos: ningún aplazado
#          nuevo en ti_lookup_attempts, la demanda en ti_lookup_queue (una fila por IP y día, con su motivo), como
#          máximo unas 10 consultas de Discovery cada 15 minutos y 950 al día, caché según la respuesta y, como en la
#          v2, ningún evento de reputación por debajo de 25.
# Resultados: /tmp/pegaso-verificar-discovery-v3-<modo>.tgz
# =====================================================================
set -uo pipefail

MODO="${1:-}"
[ "$MODO" = antes ] || [ "$MODO" = despues ] || { echo "Uso: bash verificar_discovery_v3.sh antes|despues"; exit 1; }
KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
N8N=pegaso-n8n
WF="PEGASO - Destination Discovery - v3"
OLD="PEGASO - Destination Discovery - v2"
UMBRAL=25
OUT="/tmp/pegaso-verificar-discovery-v3-$MODO-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
log() { echo "$*" | tee -a "$OUT/resumen.txt"; }
FAILS=0; WARN=0
bad()  { log "FALLO: $*"; FAILS=$((FAILS + 1)); }
warn() { log "AVISO: $*"; WARN=$((WARN + 1)); }
finish() {
    tar czf "/tmp/pegaso-verificar-discovery-v3-$MODO.tgz" -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 "/tmp/pegaso-verificar-discovery-v3-$MODO.tgz" 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-verificar-discovery-v3-$MODO.tgz"
}
trap finish EXIT
N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }
P() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
[ "$(id -u)" = 0 ] || { echo "ejecutar como root"; exit 1; }
for f in huellas.txt huellas_base.txt probar_b1.js; do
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

fila() { N -At -c "SELECT id || '|' || active::text || '|' || coalesce(\"activeVersionId\", '-') || '|' || coalesce(settings::json->>'executionOrder', '-')
                     FROM workflow_entity WHERE name = '$1' AND NOT coalesce(\"isArchived\", false)"; }

log "== $(TZ='<-05>5' date '+%Y-%m-%d %H:%M') (hora de Ecuador) · modo: $MODO"
OLDROWS="$(fila "$OLD")"; NOLD="$(printf '%s' "$OLDROWS" | grep -c .)"
IFS='|' read -r OLD_ID OLD_ACTIVE OLD_VER _ <<< "$OLDROWS"
ROWS="$(fila "$WF")"; NROWS="$(printf '%s' "$ROWS" | grep -c .)"

if [ "$MODO" = antes ]; then
    log "== 1. Nodos nuevos con el Node.js de n8n ($(docker exec "$N8N" node --version 2>/dev/null))"
    docker exec -i "$N8N" node - < "$KIT/probar_b1.js" > "$OUT/probar_b1.txt" 2>&1
    if grep -q "RESULTADO B1: TODO OK" "$OUT/probar_b1.txt"; then log "OK   $(grep -c '^OK' "$OUT/probar_b1.txt") comprobaciones"
    else grep -E '^FALLO|Error' "$OUT/probar_b1.txt" | head -10 | tee -a "$OUT/resumen.txt"; bad "las pruebas de los nodos no pasan con el Node.js de n8n (ver probar_b1.txt)"; fi

    log "== 2. Migración 016"
    [ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '016'")" = 1 ] && [ "$(P -At -c "SELECT to_regclass('public.ti_lookup_queue') IS NOT NULL")" = t ] \
        && log "OK   016 aplicada: existe ti_lookup_queue" || bad "falta la migración 016 (ti_lookup_queue): aplícala antes con aplicar_016.sh"

    log "== 3. v2 publicada (punto de partida)"
    if [ "$NOLD" != 1 ] || [ "$OLD_ACTIVE" != true ] || [ "$OLD_VER" = "-" ]; then
        bad "\"$OLD\" debe estar publicada (y ser una sola) antes del cambio"
    else
        BASE="$(huellas "$OLD_ID" publicado)"; printf '%s\n' "$BASE" > "$OUT/huellas_v2_publicada.txt"
        if comparar "$KIT/huellas_base.txt" "$BASE"; then log "OK   la v2 publicada es la de partida ($(grep -c . <<< "$BASE") huellas)"
        else bad "la v2 publicada ya no es la de partida: alguien la cambió. No publiques la v3; envía el resultado"; fi
    fi

    log "== 4. v3 importada"
    if [ "$NROWS" != 1 ]; then
        bad "debe haber exactamente 1 workflow \"$WF\" sin archivar (hay $NROWS). ¿La importaste?"
    else
        IFS='|' read -r WID ACTIVE VER ORDER <<< "$ROWS"
        log "     id=$WID publicado=$ACTIVE executionOrder=$ORDER"
        [ "$ACTIVE" = false ] || bad "la v3 ya está publicada: este paso es antes de publicarla"
        [ "$ORDER" = v1 ] || bad "la v3 debe tener executionOrder v1 (como la v2); tiene $ORDER"
        V3="$(huellas "$WID" borrador)"; printf '%s\n' "$V3" > "$OUT/huellas_v3_borrador.txt"
        if comparar "$KIT/huellas.txt" "$V3"; then log "OK   la v3 importada es exactamente la probada ($(grep -c . <<< "$V3") huellas)"
        else bad "la v3 importada no es la probada: vuelve a importarla sin tocar nada"; fi
        CRED_V3="$(credenciales "$WID" borrador)"; printf '%s\n' "$CRED_V3" > "$OUT/credenciales_v3.txt"
        CRED_OLD=""; [ "$NOLD" = 1 ] && CRED_OLD="$(credenciales "$OLD_ID" borrador | cut -d'|' -f2 | sort -u)"
        if [ -n "$CRED_OLD" ] && [ "$(grep -c . <<< "$CRED_OLD")" = 1 ] && [ "$(printf '%s\n' "$CRED_V3" | cut -d'|' -f2 | sort -u)" = "$CRED_OLD" ]; then
            log "OK   los $(grep -c . <<< "$CRED_V3") nodos de PostgreSQL usan la misma credencial que la v2 ($CRED_OLD)"
        else
            bad "credenciales de PostgreSQL distintas de las de la v2 (ver credenciales_v3.txt): elige \"Postgres account\" en esos nodos"
        fi
    fi

    log "== 5. Situación de partida (hoy, día de cupo UTC)"
    P -At > "$OUT/partida.txt" 2>&1 <<SQL
SELECT 'intentos_hoy|' || lookup_status || '|' || count(*) FROM public.ti_lookup_attempts
WHERE recorded_at >= (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') GROUP BY lookup_status ORDER BY 1;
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
{ [ "$ACTIVE" = true ] && [ "$VER" != "-" ]; } || bad "la v3 no está publicada"
[ "$OLD_ACTIVE" = true ] && bad "la v2 sigue publicada: despublícala (sin borrarla); no pueden estar las dos"
[ "$OLD_ACTIVE" = false ] && log "OK   la v2 está despublicada (se conserva para volver atrás)"
V3="$(huellas "$WID" publicado)"; printf '%s\n' "$V3" > "$OUT/huellas_v3_publicado.txt"
if comparar "$KIT/huellas.txt" "$V3"; then log "OK   la v3 publicada es exactamente la probada ($(grep -c . <<< "$V3") huellas)"
else bad "la v3 publicada no es la probada"; fi

log "== 2. Desde que la v3 recibe flujos"
DESDE="$(N -At -c "SELECT coalesce(to_char(min(\"startedAt\") AT TIME ZONE 'UTC', 'YYYY-MM-DD HH24:MI:SS+00'), '') FROM execution_entity WHERE \"workflowId\" = '$WID'")"
if [ -z "$DESDE" ]; then
    warn "la v3 todavía no tiene ejecuciones guardadas: espera unos minutos y repite"
    log "RESULTADO DESPUÉS: $FAILS problema(s), $WARN aviso(s)"; exit 0
fi
log "     primera ejecución guardada: $(N -At -c "SELECT to_char(timestamptz '$DESDE' AT TIME ZONE INTERVAL '-05:00', 'YYYY-MM-DD HH24:MI') || ' (Ecuador)'")"
N -At -c "SELECT status || '|' || count(*) FROM execution_entity WHERE \"workflowId\" = '$WID' GROUP BY status ORDER BY status" > "$OUT/ejecuciones.txt"
sed 's/^/     ejecuciones|/' "$OUT/ejecuciones.txt" | tee -a "$OUT/resumen.txt"
ERR="$(grep '^error|' "$OUT/ejecuciones.txt" | cut -d'|' -f2)"; OKS="$(grep '^success|' "$OUT/ejecuciones.txt" | cut -d'|' -f2)"
[ -n "$ERR" ] && [ "${ERR:-0}" -gt 0 ] && { [ -z "$OKS" ] && bad "todas las ejecuciones de la v3 fallan" || warn "$ERR ejecución(es) con error: revisa en n8n"; }

P -At > "$OUT/estado.txt" 2>&1 <<SQL
SELECT 'aplazados_en_attempts|' || count(*) FROM public.ti_lookup_attempts
WHERE recorded_at > timestamptz '$DESDE' AND lookup_status = 'deferred_rate_limit' AND request ->> 'workflow_name' = '$WF';
SELECT 'cola|ip=' || count(*) || '|peticiones=' || coalesce(sum(request_count), 0)
       || '|cupo_agotado=' || coalesce(sum((reasons ->> 'cupo_agotado')::int), 0) || '|reserva=' || coalesce(sum((reasons ->> 'reserva')::int), 0)
       || '|ritmo=' || coalesce(sum((reasons ->> 'ritmo')::int), 0) || '|equipos_max=' || coalesce(max(cardinality(sources)), 0)
FROM public.ti_lookup_queue WHERE last_requested_at > timestamptz '$DESDE';
SELECT 'consultas_discovery|desde_v3=' || count(*) || '|max_en_15_min=' || coalesce(max(c), 0)
FROM (SELECT count(*) OVER (ORDER BY recorded_at RANGE BETWEEN CURRENT ROW AND interval '15 minutes' FOLLOWING) AS c
      FROM public.ti_lookup_attempts
      WHERE recorded_at > timestamptz '$DESDE' AND lookup_status IN ('success', 'rate_limited', 'provider_error', 'invalid_response')
        AND request ->> 'workflow_name' LIKE 'PEGASO - Destination Discovery%') s;
SELECT 'cupo_hoy|discovery=' || count(*) FILTER (WHERE request ->> 'workflow_name' LIKE 'PEGASO - Destination Discovery%')
       || '|discovery_v3=' || count(*) FILTER (WHERE request ->> 'workflow_name' = '$WF' AND recorded_at > timestamptz '$DESDE')
       || '|otros=' || count(*) FILTER (WHERE request ->> 'workflow_name' NOT LIKE 'PEGASO - Destination Discovery%' OR request ->> 'workflow_name' IS NULL)
FROM public.ti_lookup_attempts
WHERE recorded_at >= (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC') AND lookup_status IN ('success', 'rate_limited', 'provider_error', 'invalid_response');
SELECT 'cache|renovadas=' || count(*) || '|ttl_distinto=' || count(*) FILTER (WHERE horas IS DISTINCT FROM esperado)
       || '|720h=' || count(*) FILTER (WHERE horas = 720) || '|168h=' || count(*) FILTER (WHERE horas = 168)
       || '|72h=' || count(*) FILTER (WHERE horas = 72) || '|24h=' || count(*) FILTER (WHERE horas = 24)
FROM (SELECT round(extract(epoch FROM expires_at - queried_at) / 3600) AS horas,
             CASE WHEN provider_score = 0 AND (metadata ->> 'is_whitelisted' = 'true' OR metadata ->> 'usage_type' ILIKE '%content delivery network%') THEN 720
                  WHEN provider_score = 0 THEN 168 WHEN provider_score < $UMBRAL THEN 72 ELSE 24 END AS esperado
      FROM public.threat_intelligence ti
      WHERE provider = 'AbuseIPDB' AND queried_at > timestamptz '$DESDE'
        -- las que renovó Ingest Candidate siguen con la caché de antes (24 h / 7 días)
        AND NOT EXISTS (SELECT 1 FROM public.ti_lookup_attempts a
                        WHERE a.indicator_value = ti.indicator_value AND a.lookup_status = 'success' AND a.recorded_at > timestamptz '$DESDE'
                          AND a.request ->> 'workflow_name' NOT LIKE 'PEGASO - Destination Discovery%')) s;
SELECT 'eventos_reputacion|' || count(*) || '|bajo_umbral=' || count(*) FILTER (WHERE sc < $UMBRAL)
FROM (SELECT CASE WHEN r->>'provider_score' ~ '^[0-9]+(\.[0-9]+)?$' THEN (r->>'provider_score')::numeric END AS sc
      FROM public.security_events se
      CROSS JOIN LATERAL jsonb_array_elements(CASE WHEN jsonb_typeof(se.extensions #> '{threat_intelligence,records}') = 'array'
                                                   THEN se.extensions #> '{threat_intelligence,records}' ELSE '[]'::jsonb END) r
      WHERE se.source_product = 'Destination Discovery' AND se.event_class = 'threat_intelligence_reputation_signal'
        AND se.ingested_at > timestamptz '$DESDE' AND r->>'provider' = 'AbuseIPDB') s;
SQL
sed 's/^/     /' "$OUT/estado.txt" | tee -a "$OUT/resumen.txt"
grep -qiE '^(ERROR|psql)' "$OUT/estado.txt" && bad "alguna consulta de estado falló (ver estado.txt)"
valor() { sed -n "s/.*|$2=\([0-9]*\).*/\1/p" <<< "$(grep "^$1|" "$OUT/estado.txt")"; }
AP="$(sed -n 's/^aplazados_en_attempts|\([0-9]*\)$/\1/p' "$OUT/estado.txt")"
[ "${AP:-0}" = 0 ] && log "OK   ningún aplazado nuevo en ti_lookup_attempts (van a la cola)" || bad "$AP aplazado(s) de la v3 en ti_lookup_attempts (deberían ir a la cola)"
COLA_IP="$(valor cola ip)"; COLA_PET="$(valor cola peticiones)"
[ "${COLA_PET:-0}" -gt 0 ] && log "OK   la demanda va a la cola: $COLA_PET petición(es) en $COLA_IP fila(s) (una por IP y día)"
MAX15="$(valor consultas_discovery max_en_15_min)"
if [ "${MAX15:-0}" -le 12 ]; then log "OK   ritmo: como máximo $MAX15 consultas de Discovery en 15 minutos"
else warn "ritmo: hubo $MAX15 consultas de Discovery en 15 minutos (límite 10; puede pasar si muchas ejecuciones coinciden)"; fi
DH="$(valor cupo_hoy discovery)"; DV="$(valor cupo_hoy discovery_v3)"; ANT=$(( ${DH:-0} - ${DV:-0} ))
# Las consultas del día hechas ANTES de publicar la v3 (la v2 no tenía reserva) no cuentan contra la v3
if [ "$ANT" -ge 950 ]; then
    [ "${DV:-0}" -le 5 ] && log "OK   reserva: antes del cambio ya se habían gastado $ANT consultas de Discovery hoy; la v3 lleva ${DV:-0} (respeta las 950)" \
                         || bad "antes del cambio ya había $ANT consultas de Discovery hoy y la v3 hizo ${DV:-0} más (debía aplazarlas por la reserva)"
elif [ "${DH:-0}" -le 955 ]; then
    log "OK   reserva: Discovery lleva ${DH:-0} consultas hoy (${DV:-0} de la v3; máximo 950)"
else
    bad "Discovery lleva $DH consultas hoy (${DV:-0} de la v3): pasó de 950"
fi
TTL="$(valor cache ttl_distinto)"; REN="$(valor cache renovadas)"
[ "${TTL:-0}" = 0 ] && [ "${REN:-0}" -gt 0 ] && log "OK   caché según la respuesta en las $REN IP renovadas"
[ "${TTL:-0}" != 0 ] && bad "$TTL IP renovadas con una caché distinta de la prevista"
BAJO="$(valor eventos_reputacion bajo_umbral)"
[ "${BAJO:-0}" = 0 ] && log "OK   ningún evento de reputación por debajo de $UMBRAL" || bad "$BAJO evento(s) de reputación por debajo de $UMBRAL"
if [ "$FAILS" -gt 0 ]; then
    log "RESULTADO DESPUÉS: $FAILS PROBLEMA(S), $WARN aviso(s): envía el resultado"
elif [ "${REN:-0}" = 0 ] && [ "${COLA_PET:-0}" = 0 ]; then
    log "RESULTADO DESPUÉS: PUBLICACIÓN CORRECTA; FALTAN DATOS (aún no hay consultas ni aplazamientos de la v3). Repite más tarde."
else
    log "RESULTADO DESPUÉS: PUBLICACIÓN VERIFICADA ($REN consultas nuevas, $COLA_PET aplazamientos en la cola; $WARN aviso(s))"
fi
