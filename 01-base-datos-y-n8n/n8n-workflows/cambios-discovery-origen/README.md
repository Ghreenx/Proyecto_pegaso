# Destination Discovery guarda el origen (paso 2 de la Fase 2b)

Código de los 3 nodos "Build" del workflow `Nb6crWSJnhUQQ4g8` (PEGASO - Destination Discovery): `actual/` es lo publicado en la versión `a58c04ce`; `nuevo/` es el cambio.

| Nodo | sha256 actual (normalizado) | sha256 nuevo (normalizado) |
|---|---|---|
| Build Candidate Event | `9a11c3f1…6a0b` | `855dbc59…af1e` |
| Build Reputation Context Event | `647941ae…3c29` | `b5f44134…a712` |
| Build Unclassified TI Context Event | `3bd73b17…2e87` | `44e27f13…d3e2` |

Normalizado = sin `\r` y sin espacios ni saltos finales (lo mismo que calcula `deploy/n8n/discovery-origen/nodos.sql`).

## Qué cambia

`provenance` gana `archive_id`, `archive_timestamp`, `archive_file`, `archive_offset` y `archive_sha256`; en `Build Candidate Event` también `archive_record` (texto exacto de la línea de `archives.json`). Nada más del evento cambia. `event_origin_v1` (migración 006) ya lee `provenance.archive_id` y `provenance.archive_timestamp`, y clasifica estos eventos como `wazuh_archive`.

## Decisión de diseño

Los valores se leen del nodo Webhook (`$('Webhook').first()`) en vez de añadirlos al `jsonb_build_object` de "Lookup Existing TI":

- cada ejecución procede de un único POST, así que el Webhook tiene exactamente un elemento;
- se editan 3 nodos de código y ningún nodo SQL;
- el registro completo (~1–3 KB) no se copia en cada nodo intermedio del historial de ejecuciones;
- solo se usa si `source_event_id` coincide con el del evento; si el Webhook no se encuentra (p. ej., nodo renombrado), los campos quedan en `null` y el evento sale igual, sin error.

Pruebas: `deploy/test/discovery-origen/` (script: 31 comprobaciones; nodos: 24, que además se repiten en el contenedor de n8n desde `antes_discovery.sh`).
