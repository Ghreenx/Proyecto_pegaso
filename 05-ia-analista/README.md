# 05 · IA que explica (lenguaje del analista)

La IA **redacta una explicación** del episodio en lenguaje de analista. **No decide la prioridad**
(eso lo hacen las reglas) y **toda evaluación pasa por revisión humana**. El enrutado va por coste:

| Prioridad | Modelo | Nota |
|---|---|---|
| **P2, P3, P4** | **Groq** (nube), `openai/gpt-oss-120b` | principal; si falla, no valida o se agota el cupo → respaldo local |
| **P1, P0** | **modelo local** (Ollama), `qwen3:4b-instruct` | carril bajo, acotado a lo reciente (7 días) |

## Dónde está el código (vive con n8n, paso 1)

| Ruta | Qué es |
|---|---|
| `../01-base-datos-y-n8n/n8n-workflows/ia-v05/` y `ia-v06/` | los flujos de IA, los *prompts* y los validadores |
| `../01-base-datos-y-n8n/n8n-kits-despliegue/ia-v05/` y `ia-v06/` | kits para importar y probar los flujos |

## Pasos

1. Instala **Ollama** con el modelo `qwen3:4b-instruct` en `MODELO-LOCAL` (para P1/P0).
2. Crea en n8n la credencial **Header Auth** con la clave de **Groq** (no va en archivos; se cifra con
   `N8N_ENCRYPTION_KEY`). Groq se usa para P2+.
3. Importa y activa los flujos de IA (v0.6) desde las rutas de arriba.

> Si Groq falla, se queda sin cupo o su respuesta no pasa la validación, el trabajo pasa **solo** al
> modelo local y queda anotado el motivo. La explicación de la IA siempre queda *pendiente de revisión
> humana* hasta que un analista la valida.
