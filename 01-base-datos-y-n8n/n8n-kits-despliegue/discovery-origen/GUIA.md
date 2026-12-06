# Guía: publicar en n8n el cambio "Discovery guarda el origen"

Objetivo: que los eventos de Destination Discovery guarden en `provenance` la referencia al registro original de `archives.json` (`archive_id`, `archive_timestamp`, `archive_file`, `archive_offset`, `archive_sha256`) y, solo en los TI positivos (`candidate`), el texto exacto del registro (`archive_record`).

Se cambian **3 nodos de código** de un único workflow. Ningún nodo SQL, ninguna conexión y ninguna credencial cambian. El resto del evento queda idéntico (24/24 pruebas, también con el Node.js del contenedor de n8n en `antes_discovery.sh`).

Orden recomendado: primero la parte de Wazuh (`deploy/wazuh/discovery-origen/`), después esta. El orden contrario tampoco rompe nada: mientras el script de Wazuh no envíe la referencia, los campos quedan en `null`.

Archivos para pegar (en `Descargas\pegaso-discovery-publicar\`):

| Archivo | Nodo |
|---|---|
| `1_Build_Candidate_Event.js` | Build Candidate Event |
| `2_Build_Reputation_Context_Event.js` | Build Reputation Context Event |
| `3_Build_Unclassified_TI_Context_Event.js` | Build Unclassified TI Context Event |

## Paso 1: antes de tocar n8n (servidor n8n, como root)

```text
mkdir -p /tmp/pegaso-kit-discovery-n8n && tar xzf /tmp/pegaso-kit-discovery-n8n.tgz -C /tmp/pegaso-kit-discovery-n8n
bash /tmp/pegaso-kit-discovery-n8n/antes_discovery.sh
```

Debe terminar en `RESULTADO ANTES: LISTO PARA EDITAR`. Si dice `NO EDITAR`, detente y envía el resultado.

## Paso 2: editar Destination Discovery (navegador)

1. Abre `http://N8N-DB:5678/workflow/Nb6crWSJnhUQQ4g8`. Comprueba que el título es **PEGASO - Destination Discovery**. Hay una copia archivada con el mismo nombre; esta URL abre la correcta.
2. Haz doble clic en el nodo **Build Candidate Event**.
3. En el PC, abre `1_Build_Candidate_Event.js` con el Bloc de notas, pulsa `Ctrl+A` y luego `Ctrl+C`.
4. En n8n, haz clic dentro del código del nodo, pulsa `Ctrl+A` y luego `Ctrl+V`. Debe quedar el texto nuevo: la línea 3 empieza con `/* Origen del registro en archives.json`.
5. Cierra el panel del nodo.
6. Repite los pasos 2–5 con **Build Reputation Context Event** (archivo 2) y **Build Unclassified TI Context Event** (archivo 3).
7. Guarda (`Ctrl+S`) y luego pulsa **Publish** / **Publicar**.

No cambies nada más. Mover nodos de sitio no importa.

## Paso 3: verificar (servidor n8n, unos 10 minutos después)

```text
bash /tmp/pegaso-kit-discovery-n8n/despues_discovery.sh
```

Comprueba que los 3 nodos tienen exactamente el código probado, que nada más cambió, que no hay ejecuciones con error y, si ya llegaron eventos de Discovery, que llevan la referencia (y el registro con sha256 correcto en los `candidate`).

- `PUBLICACIÓN VERIFICADA CON EVENTOS REALES`: terminado.
- `PUBLICACIÓN CORRECTA; FALTA VER UN EVENTO REAL`: todo bien, pero todavía no llegó ningún evento de Discovery (es normal: hoy casi no hay TI vigente). Se repite más tarde.

Trae el resultado `/tmp/pegaso-discovery-origen-publicacion.tgz`.

## Volver atrás

- En el editor, abre el **historial de versiones** y restaura y publica la versión anterior (la publicada el 2026-10-14 a las 19:51 UTC, `a58c04ce`).
- Alternativa: pegar el código anterior, que está en `n8n/workflows/cambios-discovery-origen/actual/`.
- `antes_discovery.sh` deja también una copia de la versión publicada en `/root/pegaso-backups/discovery-origen/`.

Los eventos guardados mientras tanto con la referencia no estorban: son campos adicionales dentro de `raw_event`.
