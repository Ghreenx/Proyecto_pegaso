# 01 · Base de datos y orquestador (PostgreSQL + n8n)

Es la máquina base del sistema (`N8N-DB`): la base de datos **PostgreSQL** y el orquestador **n8n**,
donde viven los flujos (workflows) que ingieren, enriquecen, correlacionan y priorizan.

## Contenido

| Ruta | Qué es |
|---|---|
| `compose.yaml` | levanta `pegaso-postgres` (PostgreSQL 17) y `pegaso-n8n` |
| `migraciones/` | 52 archivos SQL (001 → 050, cada uno con su `*_rollback.sql`) + `priority_v1_snapshot.sql`. El orden **ES** la definición del esquema |
| `n8n-workflows/` | los flujos de n8n (ingesta, discovery, TI, IA, portal). `publicados/` son los vigentes |
| `n8n-kits-despliegue/` | kits que importan/configuran cada flujo por etapas |

## Pasos

1. Copia `../CONFIGURACION/variables.env.ejemplo` a `.env` y rellena los valores.
2. Levanta la base de datos y n8n:
   ```bash
   docker compose --env-file .env -f compose.yaml up -d
   ```
3. Aplica las **migraciones en orden** (001 → 050):
   ```bash
   for f in migraciones/0*.sql; do
     case "$f" in *_rollback.sql) continue;; esac
     echo ">> $f"; docker exec -i pegaso-postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" < "$f"
   done
   docker exec -i pegaso-postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
     -c "SELECT version FROM pegaso_schema_migrations ORDER BY version;"
   ```
4. Entra a n8n en `http://N8N-DB:5678/` e **importa los flujos** de `n8n-workflows/publicados/`.
   Cada flujo se **activa** en la etapa que le toca: TI en el paso 4, IA en el paso 5, portal en el
   paso 6 (ver la guía de cada carpeta).

> Los flujos de **IA** están en `n8n-workflows/ia-v05/` y `n8n-workflows/ia-v06/` (ver `05-ia-analista/`).
> El número de serie del FortiGate aparece como `TU_SERIE_FORTIGATE` en el flujo de Destination
> Discovery y en la migración 006: sustitúyelo por el real.
