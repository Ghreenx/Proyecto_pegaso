#!/usr/bin/env bash
# Estado de la caja fuerte (solo lectura). Ejecutar como root en el servidor n8n:  bash estado_vault.sh
KIT="$(cd "$(dirname "$0")" && pwd)"
docker exec -i pegaso-postgres sh -c 'exec psql -X -q -At -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d pegaso' < "$KIT/estado_vault.sql"
