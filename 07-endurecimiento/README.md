# 07 · Endurecimiento del entorno

Medidas de seguridad que se aplican una vez el sistema funciona.

## Contenido

| Ruta | Qué es |
|---|---|
| `seguridad/imagen-n8n/` | fijar la imagen de n8n a una versión concreta (no usar `latest` en producción) |
| `seguridad/ollama-cortafuegos/` | cerrar el modelo local (Ollama) tras el cortafuegos, accesible solo desde `N8N-DB` |

## Pasos

1. Fija la imagen de n8n con el kit de `seguridad/imagen-n8n/` (reemplaza el `:latest` del
   `compose.yaml` por una etiqueta de versión).
2. Aplica el cortafuegos de Ollama con el kit de `seguridad/ollama-cortafuegos/`.

> Estas medidas se desplegaron y validaron en el prototipo. Revísalas contra la política de tu
> organización antes de usarlas en producción.
