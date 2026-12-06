# Hardening #1: fijar la imagen de n8n

Objetivo: dejar de usar `n8nio/n8n:latest` y **fijar la versión y la huella (`@sha256`) que corre hoy**, para que n8n sea reproducible y no cambie de versión sin aviso. Diseño aprobado: `docs/fase5/hardening-seguridad-diagnostico-y-diseno.md` §1.

**No cambia datos.** n8n guarda todo en el volumen `n8n_data`; esto solo recrea el contenedor con la misma imagen que ya corre (misma huella), así que **no descarga nada** y el corte es de unos segundos.

| Pieza | Dónde | Qué hace |
|---|---|---|
| `fijar_imagen_n8n.sh` | Servidor n8n (N8N-DB) | Lee versión y huella reales, respalda el `compose.yaml`, cambia **solo** la línea de imagen de n8n, valida, pide **APLICAR** y recrea el contenedor. Verifica que quedó fijada |

## Antes de empezar

- Hazlo en una **ventana corta** (el editor de n8n se corta unos segundos al recrear).
- Requiere tu autorización para recrear el contenedor (lo pide el script con **APLICAR**).

## Cómo se ejecuta

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-fijar-imagen-n8n.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-fijar-imagen-n8n && tar xzf /tmp/pegaso-kit-fijar-imagen-n8n.tgz -C /tmp/pegaso-kit-fijar-imagen-n8n
```
```bash
bash /tmp/pegaso-kit-fijar-imagen-n8n/fijar_imagen_n8n.sh
```

El script:
1. Lee la versión (`n8n --version`) y la huella (`RepoDigest`) de la imagen que corre.
2. Respalda `compose.yaml` en `/tmp/pegaso-fijar-imagen-n8n/`.
3. Cambia **solo** la línea `image:` del servicio n8n por `…n8n:<versión>@sha256:<huella>` (comprueba que cambió exactamente 1 línea; no toca postgres).
4. Valida el compose nuevo (`docker compose config`) sin aplicarlo y te muestra el cambio.
5. Pide **APLICAR** y hace `docker compose up -d n8n`.
6. Verifica: contenedor en marcha, el compose contiene la imagen fijada y la misma imagen (mismo ID) y versión.

Debe terminar con `RESULTADO: IMAGEN FIJADA Y VERIFICADA`.

Si no encuentra la huella (imagen sin `RepoDigest`), **no cambia nada** y te avisa: normalmente basta con `docker compose pull` para traer el digest, o avísame.

## Volver atrás

```bash
bash /tmp/pegaso-kit-fijar-imagen-n8n/fijar_imagen_n8n.sh revertir
```

Restaura el último `compose.yaml` respaldado (vuelve a `:latest`) y recrea el contenedor.

## Prueba local

`deploy/test/seguridad/simular_fijar_imagen.py` (con docker simulado): comprueba que fija por versión+huella, que **solo** cambia la línea de n8n (postgres intacto), que respalda, y que sin huella aborta sin tocar nada.
