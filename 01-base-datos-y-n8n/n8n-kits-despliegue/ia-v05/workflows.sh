# Funciones comunes de activar_v05.sh y verificar_v05.sh (se cargan con "source"; no se ejecuta solo).
# Leen la base de n8n ($POSTGRES_DB) sin escribir nada y comparan los workflows con lo probado (huellas.txt).
WF_Q="PEGASO - Encolar IA v0.6"
WF_A="PEGASO - Analizar cola IA - v0.5"
OLD_A=wmd8EbzbPVM5sl9J      # PEGASO - Analizar cola IA - v0.4
N() { docker exec -i "$PROD" sh -c 'exec psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' psql "$@"; }

# nodos_wf <id> <draft|publicado>: "nodo|clave|sha256" de cada consulta/código/cuerpo y "nodo|postgres|id|nombre" de cada credencial
nodos_wf() {
    local from
    if [ "$2" = "publicado" ]; then
        from="workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\" CROSS JOIN LATERAL json_array_elements(h.nodes::json) n"
    else
        from="workflow_entity w CROSS JOIN LATERAL json_array_elements(w.nodes::json) n"
    fi
    N -At <<SQL
SELECT (n->>'name') || '|' || k.key || '|'
       || encode(sha256(convert_to(rtrim(replace(n->'parameters'->>k.key, E'\r\n', E'\n'), E' \n\t'), 'UTF8')), 'hex')
FROM $from CROSS JOIN (VALUES ('query'), ('jsCode'), ('jsonBody')) k(key)
WHERE w.id = '$1' AND n->'parameters'->>k.key IS NOT NULL;
SELECT (n->>'name') || '|postgres|' || coalesce(n->'credentials'->'postgres'->>'id', '-') || '|' || coalesce(n->'credentials'->'postgres'->>'name', '-')
FROM $from
WHERE w.id = '$1' AND n->>'type' = 'n8n-nodes-base.postgres';
SQL
}

# comprobar_workflows <draft|publicado>: registra con log() y cuenta los problemas con bad()
comprobar_workflows() {
    local modo="$1" name wid active ver rows nodes ok app_cred ev_cred node key sha wfn cred cname
    app_cred="$(N -At -c "SELECT n->'credentials'->'postgres'->>'id' FROM workflow_entity w CROSS JOIN LATERAL json_array_elements(w.nodes::json) n
                          WHERE w.id = '$OLD_A' AND n->>'name' = 'Tomar un trabajo'")"
    ev_cred="$(N -At -c "SELECT n->'credentials'->'postgres'->>'id' FROM workflow_entity w CROSS JOIN LATERAL json_array_elements(w.nodes::json) n
                         WHERE w.name = 'PEGASO - Evidence Vault' AND n->'credentials'->'postgres' IS NOT NULL LIMIT 1")"
    [ -n "$app_cred" ] || bad "no se encontró la credencial \"Postgres account\" (pegaso_app) del analizador v0.4"
    for name in "$WF_Q" "$WF_A"; do
        rows="$(N -At -c "SELECT id || '|' || active::text || '|' || coalesce(\"activeVersionId\", '-') FROM workflow_entity
                          WHERE name = '$name' AND NOT coalesce(\"isArchived\", false)")"
        if [ "$(printf '%s' "$rows" | grep -c .)" != "1" ]; then
            bad "debe haber exactamente 1 workflow \"$name\" sin archivar (hay $(printf '%s' "$rows" | grep -c .))"
            continue
        fi
        IFS='|' read -r wid active ver <<< "$rows"
        log "     \"$name\": id=$wid publicado=$active"
        if [ "$modo" = "publicado" ] && { [ "$active" != "true" ] || [ "$ver" = "-" ]; }; then
            bad "\"$name\" no está publicado"
            continue
        fi
        nodes="$(nodos_wf "$wid" "$modo")"
        printf '%s\n' "$nodes" > "$OUT/nodos_${wid}_$modo.txt"
        ok=1
        while IFS='|' read -r wfn node key sha; do
            [ "$wfn" = "$name" ] || continue
            printf '%s\n' "$nodes" | grep -qxF "$node|$key|$sha" || { bad "\"$name\" / $node: $key distinto del probado"; ok=0; }
        done < "$KIT/huellas.txt"
        [ "$ok" = 1 ] && log "OK   \"$name\": consultas, código y cuerpo idénticos a los probados ($(grep -c "^$name|" "$KIT/huellas.txt"))"
        while IFS='|' read -r node _ cred cname; do
            if [ "$name" = "$WF_Q" ] && [ "$node" = "Guardar prioridad v1" ]; then
                if [ "$cred" = "-" ]; then
                    bad "\"Guardar prioridad v1\" sin credencial (elige \"PEGASO prioridad (pegaso_priority)\")"
                elif [ "$cred" = "$app_cred" ] || [ "$cred" = "$ev_cred" ]; then
                    bad "\"Guardar prioridad v1\" usa la credencial \"$cname\"; debe ser la de pegaso_priority"
                else
                    log "OK   Guardar prioridad v1: credencial \"$cname\" (no es la de pegaso_app ni la de pegaso_evidence)"
                fi
            elif [ "$cred" = "$app_cred" ]; then
                log "OK   $node: credencial \"$cname\" (pegaso_app)"
            else
                bad "$node debe usar la credencial \"Postgres account\" (pegaso_app); tiene \"$cname\""
            fi
        done < <(printf '%s\n' "$nodes" | grep -F '|postgres|')
    done
    # Nada publicado puede seguir creando ni analizando trabajos v0.4
    rows="$(N -At -c "SELECT w.id || ' ' || w.name FROM workflow_entity w JOIN workflow_history h ON h.\"versionId\" = w.\"activeVersionId\"
                      WHERE w.active AND h.nodes::text LIKE '%correlated-ai-0.4%'")"
    if [ -n "$rows" ]; then
        bad "siguen publicados workflows de la cola v0.4 (despublícalos, no los borres): $(printf '%s' "$rows" | tr '\n' ';')"
    else
        log "OK   ningún workflow publicado crea ni analiza trabajos v0.4"
    fi
}
