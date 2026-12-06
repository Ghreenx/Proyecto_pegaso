#!/usr/bin/env bash
# =====================================================================
# PASO 1 de la cola IA v0.5 (Fase 4). Ejecutar como root en el servidor
# n8n, en una sesión SSH interactiva:   bash aplicar_011.sh
#
#   0. Comprobaciones (010 aplicada; estado de 011 y de la cola v0.4) y
#      prueba de los nodos de código con el Node.js del contenedor de n8n.
#   1. Respaldo completo pg_dump -Fc con sha256 e índice legible.
#   2. Ensayo (se deshace): 011 + pruebas + la cola v0.5 con los datos
#      reales (qué se guardaría y qué se encolaría).
#   3. Confirmación APLICAR.
#   4. 011 en una transacción (lock_timeout 5 s), pruebas y ensayo (se deshacen).
#   5. Contraseña aleatoria para pegaso_priority. Se MUESTRA UNA SOLA VEZ
#      en pantalla para copiarla en la credencial Postgres de n8n; no se
#      guarda en ningún archivo ni en los resultados.
# No toca la cola v0.4 ni sus workflows: siguen funcionando igual.
# Si 011 ya estaba aplicada, solo verifica. Para cambiar la contraseña:
#     bash aplicar_011.sh --nueva-clave
# Reversión: 011_rollback.sql (se niega si ya hay trabajos v0.5).
# =====================================================================
set -euo pipefail

KIT="$(cd "$(dirname "$0")" && pwd)"
PROD=pegaso-postgres
N8N=pegaso-n8n
BACKUP_DIR=/root/pegaso-backups
TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="/tmp/pegaso-011-$TS"
NUEVA_CLAVE=0; [ "${1:-}" = "--nueva-clave" ] && NUEVA_CLAVE=1
mkdir -p "$OUT"

log()  { echo "[$(TZ='<-05>5' date +%H:%M:%S) Ecuador] $*" | tee -a "$OUT/resumen.txt"; }
fail() { log "FALLO: $*"; exit 1; }
finish() {
    tar czf /tmp/pegaso-011-resultado.tgz -C "$(dirname "$OUT")" "$(basename "$OUT")" 2>/dev/null || true
    chmod 644 /tmp/pegaso-011-resultado.tgz 2>/dev/null || true
    echo "Resultados: /tmp/pegaso-011-resultado.tgz"
}
trap finish EXIT
P() { docker exec -i "$PROD" sh -c 'PGOPTIONS="-c lock_timeout=5s" exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso "$@"' psql "$@"; }
body011() { grep -vE '^(BEGIN|COMMIT);$' "$KIT/011_ai_queue_v05.sql"; }
checks_body() { grep -vE '^(BEGIN|ROLLBACK);$' "$KIT/checks_011.sql"; }
q() { sed '$ s/;[[:space:]]*$//' "$KIT/$1"; }     # consulta sin el ; final (para PREPARE)
# Ensayo de la cola v0.5 con los datos reales; quien lo llama lo envuelve en BEGIN ... ROLLBACK.
ensayo_sql() {
    echo "SET LOCAL ROLE pegaso_priority;"
    echo "PREPARE ens_snapshot AS $(q snapshot_prioridad.sql);"
    echo "EXECUTE ens_snapshot('ensayo aplicar_011');"
    echo "RESET ROLE;"
    echo "SET LOCAL ROLE pegaso_app;"
    echo "PREPARE ens_encolar AS $(q encolar.sql);"
    echo "EXECUTE ens_encolar('200');"
    echo "RESET ROLE;"
    cat <<'SQL'
SELECT 'ensayo|encolados_por_prioridad|' || coalesce(string_agg(p || '=' || n, ',' ORDER BY p DESC), 'ninguno')
FROM (SELECT a.priority AS p, count(*) AS n FROM public.pegaso_ai_jobs j JOIN public.priority_assessment a ON a.id = j.priority_assessment_id
      WHERE j.analysis_version = 'correlated-ai-0.5' AND j.status = 'pending' GROUP BY 1) s;
SELECT 'ensayo|reglas|' || rs || '|' || count(*)
FROM (SELECT (SELECT string_agg(r->>'rule', ',' ORDER BY r->>'rule') FROM jsonb_array_elements(j.context_payload->'priority'->'rules') r) AS rs
      FROM public.pegaso_ai_jobs j WHERE j.analysis_version = 'correlated-ai-0.5' AND j.status = 'pending') s
GROUP BY rs ORDER BY count(*) DESC, rs;
SELECT 'ensayo|contexto_caracteres|max=' || coalesce(max(length(context_payload::text)), 0)
       || '|mediana=' || coalesce(percentile_disc(0.5) WITHIN GROUP (ORDER BY length(context_payload::text)), 0) || '|limite=16000'
FROM public.pegaso_ai_jobs WHERE analysis_version = 'correlated-ai-0.5';
SELECT 'ensayo|primer_trabajo|episodio=' || j.incident_id || '|' || a.priority || '|evidencias=' || jsonb_array_length(j.context_payload->'evidence')
       || '|de=' || (j.context_payload->'evidence_summary'->>'base_total')
FROM public.pegaso_ai_jobs j JOIN public.priority_assessment a ON a.id = j.priority_assessment_id
WHERE j.analysis_version = 'correlated-ai-0.5' AND j.status = 'pending'
ORDER BY CASE a.priority WHEN 'P4' THEN 4 WHEN 'P3' THEN 3 WHEN 'P2' THEN 2 ELSE 0 END DESC, j.created_at, j.id LIMIT 1;
SELECT 'ensayo|v04|' || status || '=' || count(*) FROM public.pegaso_ai_jobs WHERE analysis_version = 'correlated-ai-0.4' GROUP BY status ORDER BY status;
DEALLOCATE ALL;
SQL
}

for f in 011_ai_queue_v05.sql 011_rollback.sql checks_011.sql snapshot_prioridad.sql encolar.sql probar_validador.js; do
    [ -f "$KIT/$f" ] || fail "falta $f en $KIT"
done

log "0/5 Comprobaciones"
docker ps --format '{{.Names}}' | grep -qx "$PROD" || fail "no está en ejecución $PROD"
docker ps --format '{{.Names}}' | grep -qx "$N8N" || fail "no está en ejecución $N8N"
[ "$(P -At -c "SELECT rolsuper FROM pg_roles WHERE rolname = current_user")" = "t" ] || fail "POSTGRES_USER no es superusuario"
[ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version IN ('009','010')")" = "2" ] || fail "009 y 010 deben estar aplicadas"
APPLIED="$(P -At -c "SELECT EXISTS (SELECT 1 FROM public.pegaso_schema_migrations WHERE version = '011')")"
log "    011 aplicada=$APPLIED"
P -At -c "SELECT 'antes|' || analysis_version || '|' || status || '|' || count(*) FROM public.pegaso_ai_jobs GROUP BY analysis_version, status ORDER BY analysis_version, status" | tee "$OUT/cola_antes.txt" | sed 's/^/    /'
P -At -c "SELECT 'antes|permisos_pegaso_app|ai_jobs_select=' || has_table_privilege('pegaso_app', 'public.pegaso_ai_jobs', 'SELECT')
                 || '|ai_jobs_insert=' || has_table_privilege('pegaso_app', 'public.pegaso_ai_jobs', 'INSERT')
                 || '|ai_jobs_update=' || has_table_privilege('pegaso_app', 'public.pegaso_ai_jobs', 'UPDATE')
                 || '|analyst_conclusions_select=' || has_table_privilege('pegaso_app', 'public.analyst_conclusions', 'SELECT')" \
    | tee -a "$OUT/cola_antes.txt" | sed 's/^/    /'
log "    Prueba de los nodos de código (Node.js del contenedor de n8n, sin red ni base)"
docker exec -i "$N8N" node - < "$KIT/probar_validador.js" > "$OUT/probar_validador.txt" 2>&1 \
    || { tail -20 "$OUT/probar_validador.txt"; fail "la prueba de los nodos de código falló; producción sin cambios"; }
grep -q 'RESULTADO VALIDADOR: TODO OK' "$OUT/probar_validador.txt" || fail "prueba de los nodos sin confirmación OK"
log "    OK: nodos de código ($(grep -c '^OK' "$OUT/probar_validador.txt") comprobaciones)"

if [ "$APPLIED" = "f" ]; then
    DB_BYTES="$(P -At -c "SELECT pg_database_size('pegaso')")"
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"
    FREE_KB="$(df -Pk "$BACKUP_DIR" | awk 'NR==2 {print $4}')" || true
    [ $(( ${FREE_KB:-0} * 1024 )) -gt $(( DB_BYTES + 1073741824 )) ] || fail "espacio insuficiente en $BACKUP_DIR"
    BACKUP="$BACKUP_DIR/pegaso-antes-011-$TS.dump"
    log "1/5 Respaldo completo -> $BACKUP"
    docker exec "$PROD" sh -c 'pg_dump -U "$POSTGRES_USER" -d pegaso -Fc' > "$BACKUP" || fail "pg_dump falló; producción sin cambios"
    chmod 600 "$BACKUP"
    sha256sum "$BACKUP" | tee "$BACKUP.sha256" > "$OUT/respaldo.sha256"
    docker exec -i "$PROD" pg_restore --list < "$BACKUP" > "$OUT/respaldo_indice.txt" || fail "índice del respaldo ilegible; producción sin cambios"
    log "    Respaldo: $(du -h "$BACKUP" | cut -f1), $(wc -l < "$OUT/respaldo_indice.txt") entradas, sha256 $(cut -c1-16 "$OUT/respaldo.sha256")…"

    log "2/5 Ensayo con los datos reales (se deshace)"
    { echo "BEGIN;"; body011; checks_body; ensayo_sql; echo "ROLLBACK;"; } | P -At > "$OUT/ensayo.txt" 2>&1 \
        || { tail -20 "$OUT/ensayo.txt"; fail "el ensayo falló; producción sin cambios"; }
    grep -q 'OK: pruebas de 011' "$OUT/ensayo.txt" || fail "ensayo sin confirmación OK"
    [ "$(P -At -c "SELECT count(*) FROM pg_roles WHERE rolname = 'pegaso_priority'")" = "0" ] || fail "tras el ensayo quedó el rol pegaso_priority"
    [ "$(P -At -c "SELECT count(*) FROM public.pegaso_schema_migrations WHERE version = '011'")" = "0" ] || fail "tras el ensayo quedó 011 registrada"
    grep -E 'OK: pruebas|snapshot_v1|^[0-9]+\||ensayo\|' "$OUT/ensayo.txt" | cut -c1-220 | sed 's/^/    /' | tee -a "$OUT/resumen.txt"

    log "3/5 Confirmación del operador"
    echo
    echo "  Respaldo: $BACKUP"
    echo "  011 añade a pegaso_ai_jobs el estado superseded y 3 columnas opcionales, da a pegaso_app"
    echo "  lectura de analyst_conclusions y crea el usuario pegaso_priority (solo leer y guardar"
    echo "  evaluaciones de prioridad). La cola v0.4 y sus workflows siguen igual."
    printf "  Escriba APLICAR para continuar: "
    ANSWER=""
    read -r ANSWER < /dev/tty || fail "no hay terminal interactiva; producción sin cambios"
    [ "$ANSWER" = "APLICAR" ] || fail "cancelado por el operador; producción sin cambios"
    log "    Confirmado por el operador"

    log "4/5 Aplicando 011"
    P < "$KIT/011_ai_queue_v05.sql" > "$OUT/011.log" 2>&1 || fail "011 no se aplicó: transacción revertida, producción sin cambios (ver 011.log)"
    log "    OK: 011 aplicada"
else
    log "1-4/5 011 ya estaba aplicada: solo se verifica"
fi

P < "$KIT/checks_011.sql" > "$OUT/checks.txt" 2>&1 || { cat "$OUT/checks.txt"; fail "las pruebas de 011 fallaron"; }
grep -q 'OK: pruebas de 011' "$OUT/checks.txt" || fail "pruebas sin confirmación OK"
log "    $(grep -o 'OK: pruebas de 011.*' "$OUT/checks.txt")"
{ echo "BEGIN;"; ensayo_sql; echo "ROLLBACK;"; } | P -At > "$OUT/ensayo_despues.txt" 2>&1 \
    || { tail -20 "$OUT/ensayo_despues.txt"; fail "el ensayo de la cola tras 011 falló"; }
grep -E 'snapshot_v1|^[0-9]+\||ensayo\|' "$OUT/ensayo_despues.txt" | cut -c1-220 | sed 's/^/    /' | tee -a "$OUT/resumen.txt"

log "5/5 Contraseña de pegaso_priority"
HAS_PASS="$(P -At -c "SELECT rolpassword IS NOT NULL FROM pg_authid WHERE rolname = 'pegaso_priority'")"
if [ "$HAS_PASS" = "t" ] && [ "$NUEVA_CLAVE" = 0 ]; then
    log "    Ya tiene contraseña: no se cambia (para cambiarla: bash $0 --nueva-clave)"
else
    PASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
    [ "${#PASS}" -ge 24 ] || fail "no se pudo generar la contraseña"
    printf "ALTER ROLE pegaso_priority PASSWORD '%s';\n" "$PASS" | P > /dev/null || fail "no se pudo asignar la contraseña"
    log "    Contraseña asignada (no se guarda en ningún archivo)"
    echo
    echo "  ============================================================"
    echo "  Credencial Postgres para n8n (cópiala AHORA; no se vuelve a mostrar):"
    echo "    Nombre:    PEGASO prioridad (pegaso_priority)"
    echo "    Host:      postgres        Puerto: 5432        Base de datos: pegaso      SSL: disable"
    echo "    Usuario:   pegaso_priority"
    echo "    Contraseña: $PASS"
    echo "  ============================================================"
    unset PASS
fi
log "RESULTADO: 011 APLICADA Y VERIFICADA (la cola v0.4 sigue activa; siguiente: importar los workflows)"
