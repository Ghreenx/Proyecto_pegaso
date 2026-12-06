# Workflows n8n de PEGASO

Los workflows viven en la base de datos de n8n (servidor N8N-DB), no en archivos.
Esta carpeta guarda exportaciones de solo lectura para versionarlos.

| Carpeta / archivo | Contenido |
|---|---|
| `publicados/` | Versión **publicada** (la que ejecuta n8n) de los workflows activos. Capturada el 2026-10-15T06:28Z y actualizada a las 17:12Z, tras publicar el SQL wf-2b-v1 en Ingest Candidate e Ingest Context (ver `cambios-2b/`), a las 18:18Z, tras publicar Destination Discovery `a1ceddff` (ver `cambios-discovery-origen/`), el 2026-10-16 a las 04:00Z, con el workflow nuevo **PEGASO - Evidence Vault** `t5oCQwhrzK2GJQIg` (ver `evidence-vault/`), y a las 05:56Z, tras activar la cola IA v0.5 (ver `ia-v05/`). Se regeneran con `actualizar_exportaciones.py` |
| `cambios-2b/` | SQL anterior (`actual/`) y nuevo (`nuevo/`) de los 4 nodos que clasifican vínculos; el nuevo está publicado desde el 2026-10-15 17:03 UTC |
| `inactivos/` | Versión del editor de los workflows inactivos o archivados en la misma fecha. Desde el 2026-10-16 incluye la cola IA v0.4, despublicada sin borrar |
| `manifest-2026-10-15.json` | IDs, `versionId`, `activeVersionId`, fecha de publicación, número de nodos y sha256 de cada exportación |
| `Y46JDOkP3qijrlwy.json`, `rcn3pqPhpdwCe2Ii.json`, `tRYwVxww2I3dmBwx.json` | Exportaciones anteriores (hasta el 2026-10-13) de workflows que hoy están **archivados**; su estado actual está en `inactivos/` |

Workflows activos el 2026-10-16 (05:56 UTC):

| Workflow | ID | Webhook o disparador |
|---|---|---|
| PEGASO - Ingest Candidate | `dm0Q6oqZT2sBudJ7` | `POST /webhook/pegaso/candidate` |
| PEGASO - Ingest Context | `M9x5p4Ir1fpsip5c` | `POST /webhook/pegaso/context` |
| PEGASO - Destination Discovery | `Nb6crWSJnhUQQ4g8` | `POST /webhook/pegaso/discovery` |
| PEGASO - Evidence Vault | `t5oCQwhrzK2GJQIg` | `GET /webhook/pegaso/evidence/pending`, `POST /webhook/pegaso/evidence/store` (Header Auth `X-PEGASO-Token`) y cada 5 min |
| PEGASO - Encolar IA v0.6 | `bLYxvBks8J1uv0mp` | Programación (cada 5 min): guarda la prioridad v1 y encola P2+ |
| PEGASO - Analizar cola IA - v0.5 | `NfsYtCbzDZmqpwAP` | Programación (cada minuto) |

Las exportaciones conservan las referencias a credenciales de n8n (ID y nombre), pero no sus valores.
Para restaurar un workflow, se importa el JSON en n8n y se asignan de nuevo las credenciales.
No importar sobre producción sin revisión: puede duplicar webhooks activos.
