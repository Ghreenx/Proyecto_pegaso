# Rescate de los Discovery candidate antiguos

Los 28 TI positivos de Destination Discovery del 12 al 14‑oct son anteriores al paso 2, así que no guardan referencia a su registro original. Sus archivos diarios (`ossec-archive-12/13/14.json.gz`) todavía existen; los del 1 al 11‑oct desaparecieron sin causa conocida. Este kit los guarda en `evidence_original`.

| Paso | Dónde | Archivo | Qué hace |
|---|---|---|---|
| 1 | n8n | `exportar_claves.sh` | Solo lectura: claves de los candidatos vinculados sin referencia ni copia → `/tmp/pegaso-rescate-claves.tsv` |
| 2 | Wazuh | `rescatar_wazuh.sh` + `escanear_archives.py` | Copia protegida de los 3 `.json.gz` en `/root/pegaso-backups/archives-rescate/` (verificada con sha256). Escaneo de solo lectura: la línea debe dar la misma clave de Discovery (con el propio `build_event()` instalado) y la misma hora exacta. Cada archivo se compara con su `.sum` → `/tmp/pegaso-rescate-resultado.tgz` |
| 3 | n8n | `cargar_rescate.sh` + `cargar_pre.sql` + `cargar_post.sql` | Ensayo (se deshace), `APLICAR` y carga con el rol `pegaso_evidence_writer`. Antes de insertar se comprueba otra vez que es un Discovery candidate, que el sha256 del texto es el de Wazuh y que coinciden la hora y la sesión |

Cada fila guarda:
- `origin_kind`: `wazuh_archive`;
- `retrieval_method`: `archives_gz_scan_v1`;
- `retrieved_by`: `pegaso_rescate_discovery_v1`;
- `source_location`: `<archivo .json.gz>#offset=<byte en el contenido descomprimido>`;
- `retrieved_at`: hora del escaneo.

`evidence_original` es append-only: lo cargado no se puede modificar ni borrar. Repetir la carga no duplica nada.

Solo se cargan los candidatos en estado `ok`. Los demás estados (`no_encontrado`, `sin_hora_exacta`, `ambiguo`, `no_utf8`) se informan y no se cargan.

Pruebas locales (`deploy/test/caja-fuerte/`):
- escáner con `.gz` sintéticos: 23/23;
- carga de punta a punta en un PostgreSQL local con el esquema observado de producción más 006 y 007: 15/15 (texto idéntico byte a byte, sha256 igual en los tres puntos, se rechazan un registro manipulado y uno que no es candidate, no duplica, sigue siendo append-only);
- `rescatar_wazuh.sh` simulado.
