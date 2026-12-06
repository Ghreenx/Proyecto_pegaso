# Rescate de alertas vinculadas que no están en el Wazuh Indexer

Hallazgo (2026-10-16) **[V]**: el copiador automático no encontró en el Indexer algunas alertas vinculadas a episodios. A las 02:29 eran 28, todas de Zeek: 24 de DNS (regla 100110, `dns.log`) del 6 al 12‑oct y 4 de `notice.log` (regla 100100) del 7‑oct. La alerta `1791248965.2691842` **sí está** en `ossec-alerts-06.json.gz`. Por tanto, Wazuh la generó y PEGASO la recibió, pero el Indexer no la guardó. **[I]** Lo más probable es que el Indexer rechazara esos documentos por un conflicto de mapeo en campos de Zeek.

Los archivos diarios de alertas (`/var/ossec/logs/alerts/2026/Oct/ossec-alerts-DD.json.gz`, con su `.sum`) se conservan desde, al menos, el 6‑oct. Este kit rescata el original desde ahí, con el mismo método que el rescate de Discovery.

| Paso | Dónde | Archivo | Qué hace |
|---|---|---|---|
| 1 | n8n | `exportar_no_indexadas.sh` | Solo lectura: alertas pendientes cuyo último intento fue `not_found` → `/tmp/pegaso-no-indexadas.tsv`. Ejecutarlo **cuando el relleno haya terminado**: muestra cuántas alertas quedan sin intentar |
| 2 | Wazuh | `rescatar_alertas_wazuh.sh` + `escanear_alertas.py` | Copia protegida de **todos** los archivos diarios de alertas en `/root/pegaso-backups/alerts-rescate/`. Escaneo de solo lectura del día de cada alerta y del siguiente: la línea debe tener ese `id` de alerta en el primer nivel. Comparación con el `.sum` → `/tmp/pegaso-alertas-resultado.tgz` |
| 3 | n8n | `cargar_alertas.sh` + `cargar_pre.sql` + `cargar_alertas_post.sql` | Ensayo, `APLICAR` y carga con `pegaso_evidence_writer`. Solo se cargan las alertas que siguen pendientes, cuyo `id` es su `wazuh_alert_id` y cuyo sha256 es el calculado en Wazuh |

Cada fila guarda:
- `origin_kind`: `wazuh_alert`;
- `origin_ref`: el id de la alerta;
- `retrieval_method`: `alerts_gz_scan_v1`;
- `retrieved_by`: `pegaso_rescate_alertas_v1`;
- `source_location`: `<archivo>#offset=<n>`.

El historial `not_found` de `evidence_retrieval_attempt` se conserva: documenta que esas alertas no estaban en el Indexer.

Prueba local: `deploy/test/caja-fuerte/test_rescate_alertas.py`, 12/12.
