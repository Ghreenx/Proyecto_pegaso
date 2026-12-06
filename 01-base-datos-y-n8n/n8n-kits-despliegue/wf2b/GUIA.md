# Guía: publicar el SQL wf-2b-v1 en n8n

Objetivo: reemplazar el SQL de 4 nodos en 2 workflows por la versión validada en copia (17/17 pruebas, regresión idéntica). La regla de episodios **no cambia**: sigue activa `legacy-v0`, así que los episodios se agrupan igual que hoy. Lo único nuevo es que los vínculos empiezan a guardarse etiquetados.

Archivos para pegar (en `Descargas\pegaso-wf2b-publicar\`):

| Archivo | Workflow | Nodo |
|---|---|---|
| `1_IngestCandidate__Create_or_Update_Incident.sql` | PEGASO - Ingest Candidate | Create or Update Incident |
| `2_IngestCandidate__Correlate_Existing_Context.sql` | PEGASO - Ingest Candidate | Correlate Existing Context |
| `3_IngestCandidate__Correlate_Incoming_Context.sql` | PEGASO - Ingest Candidate | Correlate Incoming Context |
| `4_IngestContext__Correlate_Context.sql` | PEGASO - Ingest Context | Correlate Context |

## Paso 1: antes de tocar n8n (servidor, como root)

```text
mkdir -p /tmp/pegaso-kit-wf2b-pub && tar xzf /tmp/pegaso-kit-wf2b-pub.tgz -C /tmp/pegaso-kit-wf2b-pub
bash /tmp/pegaso-kit-wf2b-pub/antes_wf2b.sh
```

Debe terminar en `RESULTADO ANTES: LISTO PARA EDITAR`. Si dice `NO EDITAR`, detente y envía el resultado.

## Paso 2: editar Ingest Candidate (navegador)

1. Abre `http://N8N-DB:5678/workflow/dm0Q6oqZT2sBudJ7`. Comprueba que el título es **PEGASO - Ingest Candidate**. Hay una copia archivada con el mismo nombre; esta URL abre la correcta.
2. Haz doble clic en el nodo **Create or Update Incident**.
3. En el PC, abre `1_IngestCandidate__Create_or_Update_Incident.sql` con el Bloc de notas, pulsa `Ctrl+A` y luego `Ctrl+C`.
4. En n8n, haz clic dentro del campo **Query**, pulsa `Ctrl+A` y luego `Ctrl+V`. El campo debe quedar con el texto nuevo, que empieza con `/* ===` y la línea `PEGASO - Ingest Candidate - "Create or Update Incident"`.
5. Cierra el panel del nodo.
6. Repite los pasos 2–5 con **Correlate Existing Context** (archivo 2) y **Correlate Incoming Context** (archivo 3).
7. Guarda (`Ctrl+S`) y luego pulsa **Publish** / **Publicar**. Si aparece un aviso de cambios sin publicar, publícalos.

No cambies nada más: ni otros nodos, ni conexiones, ni credenciales. Mover nodos de sitio no importa.

## Paso 3: editar Ingest Context (navegador)

1. Abre `http://N8N-DB:5678/workflow/M9x5p4Ir1fpsip5c` (**PEGASO - Ingest Context**).
2. Doble clic en **Correlate Context**, y pega el archivo 4 de la misma forma.
3. Cierra el panel, guarda y publica.

## Paso 4: verificar (servidor, unos 10 minutos después)

```text
bash /tmp/pegaso-kit-wf2b-pub/despues_wf2b.sh
```

Comprueba que:
- los 4 nodos tienen exactamente el SQL validado;
- ningún otro nodo ni conexión cambió;
- no hay ejecuciones con error;
- los vínculos nuevos salen clasificados.

Debe terminar en `RESULTADO DESPUÉS: PUBLICACIÓN VERIFICADA`. Si dice `AVISO: aún no hay vínculos nuevos`, repítelo unos minutos después. Trae el resultado `/tmp/pegaso-wf2b-publicacion.tgz`.

## Volver atrás (si algo sale mal)

- En el editor de cada workflow, abre el **historial de versiones** (icono de reloj o menú `⋯` → *Version history*). Elige la versión publicada antes del cambio (Ingest Candidate: 2026-10-14 19:34 UTC; Ingest Context: 2026-10-14 17:08 UTC), **restáurala y publícala**.
- Alternativa: pegar de nuevo el SQL anterior, que está en el repositorio en `n8n/workflows/cambios-2b/actual/`.
- `antes_wf2b.sh` deja además una copia de la versión publicada en `/root/pegaso-backups/wf2b/`.

Los vínculos que se hayan guardado clasificados mientras tanto no estorban, porque las columnas nuevas no las usa ninguna vista existente.
