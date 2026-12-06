# 06 · Portal del analista

Aplicación web para el analista (`PORTAL`): **FastAPI + Jinja2**, **sin JavaScript** y con una
política de seguridad de contenido (CSP) estricta. Muestra los episodios con su prioridad,
evidencias, relaciones, la explicación de la IA y el historial del caso.

## Contenido

| Ruta | Qué es |
|---|---|
| `portal/app/` | la aplicación (rutas, plantillas, estilos) |
| `portal/tests/` | pruebas del portal |
| `portal/requirements.txt` | dependencias de Python |
| `despliegue/` | kits de despliegue: `servidor/` (Caddy + app con TLS) y `n8n/` (vistas del portal y cuenta de solo lectura) |
| `despliegue/GUIA.md` | guía del despliegue del portal |

## Pasos

1. Las **vistas del portal** y la cuenta `pegaso_portal` se crean con las migraciones del paso 1
   (013 en adelante). Si hace falta, aplícalas con el kit de `despliegue/n8n/`.
2. Despliega el portal detrás de **Caddy con TLS** con el kit de `despliegue/servidor/`.
3. Fija las variables `PEGASO_*` (ver `../CONFIGURACION/variables.env.ejemplo`).
4. Crea la **cuenta inicial** del analista (la contraseña la pones tú; mínimo 12 caracteres).

> El segundo factor **TOTP** es opcional (`PEGASO_PORTAL_TOTP`). Este prototipo se desplegó con el
> TOTP desactivado. El portal es de **solo lectura/triaje**: no bloquea tráfico.
