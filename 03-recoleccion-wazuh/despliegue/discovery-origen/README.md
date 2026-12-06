# Instalar en Wazuh el Discovery que envía el origen

| Archivo | Uso |
|---|---|
| `instalar_discovery.sh` | Comprobaciones, prueba sintética, prueba con datos reales (solo lectura), respaldo, confirmación `APLICAR`, sustitución atómica y revisión de las primeras ejecuciones |
| `revertir_discovery.sh` | Vuelve a la versión anterior desde el respaldo |
| `pegaso_destination_discovery.py` | Versión nueva (sha256 `a86215db…`); se copia en el kit desde `wazuh/pipeline/` |
| `test_script.py` | Prueba sintética: versión instalada frente a la nueva (desde `deploy/test/discovery-origen/`) |
| `probar_en_wazuh.py` | Prueba con los últimos 50 MB reales de `archives.json`, sin enviar nada |

Qué cambia: antes de cada POST a n8n, el script añade `archive_id` y `archive_timestamp` (campos `id` y `timestamp` del registro de Wazuh), `archive_file` y `archive_offset` (dónde empieza la línea), `archive_sha256` (sha256 de los bytes exactos de la línea, sin el salto final) y `archive_record` (el texto de la línea). El resto del envío, la deduplicación y el offset del estado no cambian. El registro no se escribe en el journal.

Con `archive_offset` y `archive_sha256` cualquiera puede comprobar más tarde el original en el archivo diario rotado (en el servidor se observaron `.json.gz` diarios; si un día tuviera varios archivos, buscar por `archive_id` y quedarse con la línea cuyo sha256 coincide, porque `archive_id` **no es único**: se observaron dos registros distintos con el mismo):

```text
zcat /var/ossec/logs/archives/AAAA/Mes/ossec-archive-DD.json.gz | tail -c +$((OFFSET + 1)) | head -n 1 | tr -d '\n' | sha256sum
```

No se reinicia ningún servicio: el timer `pegaso-destination-discovery` ejecuta el script cada minuto y la siguiente ejecución usa la versión nueva. Si esa ejecución falla (Traceback), el instalador restaura solo la versión anterior.

La instalación se simuló en local en 7 casos (normal, repetida, revertir, Traceback con restauración, versión inesperada, cancelación, errores de envío).
