# Guía: IA v0.6 con Groq y respaldo local (Fase 5)

Objetivo: que los episodios P2 o superiores los analice **Groq** (`openai/gpt-oss-120b`) con un análisis más completo y escrito para el analista. Si Groq falla, se queda sin cuota o su respuesta no pasa la validación, ese trabajo lo analiza el **modelo local**, igual que ahora, y queda anotado el motivo. Diseño y decisiones de Leonardo (2026-10-16): `docs/fase5/lenguaje-analista-e-ia.md`.

**Desde 2026-10-27** (`docs/fase5/ia-prioridades-bajas-diseno.md`): los episodios **P1 y P0**, que antes no se analizaban, ahora reciben explicación del **modelo local directamente** (sin Groq, para reservar el cupo de la nube), con un tope de 20 por ejecución. Esto cambió **dos** workflows: el **encolado** (`PEGASO - Encolar IA v0.6`), que ahora encola también P1/P0, y el **analizador** (`v0.6`), que bifurca por prioridad (P2+ a Groq; P1/P0 al modelo local). Por eso hay que volver a importar los **dos** (Paso 2 y Paso 2b).

| Pieza | Dónde | Qué es |
|---|---|---|
| "PEGASO - Analizar cola IA - v0.6" | n8n (nuevo) | Toma los trabajos de la misma cola que la v0.5. Groq con salida JSON de esquema estricto, validador v0.6 y respaldo con el camino de la v0.5 |
| Credencial "Groq API" | n8n | Header Auth con tu clave. Va solo en n8n: **nunca** en Git ni en el chat |
| Portal | Servidor del portal | Muestra el formato nuevo, quién analizó y, si actuó el respaldo, por qué |

**Desde 2026-11-01** (`docs/fase5/razonamiento-casos-diseno.md`): la IA reutiliza casos pasados (razonamiento basado en casos). El contexto sube a `pegaso-ai-0.6` con `similar_cases`, el análisis gana el campo `casos_citados` y el validador rechaza citas a casos ajenos. **Requiere aplicar antes las migraciones 024 y 025** (CBR en la base y portal), con psql en el servidor n8n, igual que las anteriores: `024_case_based_reasoning.sql` y `025_portal_cbr.sql` (reversión: `024_rollback.sql`, `025_rollback.sql`). Las tablas y vistas del CBR son **aditivas**; no se borra nada.

Los análisis se guardan como siempre, con el modelo usado en la validación. La prioridad la siguen decidiendo las reglas v1: la IA solo la explica, y siempre requiere revisión humana. Todas las horas que muestran los scripts son de **Ecuador**.

## Paso 0: Groq (navegador, en console.groq.com)

1. **Settings → Data Controls**: activa **Zero Data Retention**. Así Groq no guarda nada de lo que envía PEGASO.
2. **Settings → Limits**: anota los límites de `openai/gpt-oss-120b` (peticiones y tokens por minuto y por día).
3. **API Keys → Create API Key** (por ejemplo, "pegaso-n8n"). Cópiala en un lugar seguro: Groq la muestra una sola vez. **No la pegues en el chat.**

## Paso 1: servidor n8n (solo lee; no cambia nada)

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-ia-v06.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-ia-v06 && tar xzf /tmp/pegaso-kit-ia-v06.tgz -C /tmp/pegaso-kit-ia-v06
```
```bash
bash /tmp/pegaso-kit-ia-v06/preparar_v06.sh
```

Hace tres cosas:
1. Prueba los nodos nuevos con el Node.js de n8n.
2. Comprueba que n8n llega a Groq: sin clave debe responder 401, que significa que se llega.
3. Mide la cola: trabajos por día, tamaño de los contextos y tokens estimados por análisis. Compáralos con los límites del paso 0.

Debe terminar con `RESULTADO: LISTO PARA IMPORTAR LA v0.6`.

## Paso 2: n8n en el navegador (http://N8N-DB:5678)

1. **Credencial.** *Credentials → Add credential → Header Auth*:
   - nombre: **Groq API**;
   - *Name*: `Authorization`;
   - *Value*: `Bearer ` seguido de tu clave, con un espacio después de `Bearer`.

   Guarda.
2. **Importar.** Crea un workflow nuevo, menú `⋯` → *Import from File…* → `Descargas\pegaso-analizar-cola-ia-v0-6.json`.
3. Abre el nodo **Consultar Groq** y, en *Credential for Header Auth*, elige **Groq API**. Guarda el workflow. **No lo publiques todavía.**

## Paso 2b: volver a importar el encolado (P1/P0)

El encolado cambió para encolar también P1/P0 (tope 20 por ejecución). Importa el nuevo `pegaso-encolar-ia-v0-6.json` (está en el repo, en `n8n/workflows/ia-v05/`): menú `⋯` → *Import from File…*. n8n reemplaza el existente con el mismo nombre; **publícalo** (sustituye al encolado anterior). Los nodos de base siguen usando la credencial **Postgres account** (pegaso_app) y **PEGASO prioridad** (pegaso_priority), como antes; revisa que estén elegidas tras importar.

## Paso 3: servidor n8n, antes de publicar (solo lee)

```bash
bash /tmp/pegaso-kit-ia-v06/verificar_v06.sh antes
```

Comprueba que lo importado es **exactamente** lo probado (14 huellas sha256), que las consultas usan la credencial de `pegaso_app` y que "Consultar Groq" tiene la credencial y la dirección de Groq. Debe terminar con `RESULTADO: LISTO PARA PUBLICAR`.

## Paso 4: n8n en el navegador, cambio de analizador

1. **Despublica, sin borrar**, "PEGASO - Analizar cola IA - **v0.5**". Se conserva para volver atrás.
2. **Publica** "PEGASO - Analizar cola IA - **v0.6**".
3. Confirma que el **encolado** reimportado en el Paso 2b quedó **publicado** (es el que llena la cola, ahora también con P1/P0).

## Paso 5: servidor n8n, unos 15 minutos después (solo lee)

```bash
bash /tmp/pegaso-kit-ia-v06/verificar_v06.sh despues
```

Muestra:
- lo publicado comparado con lo probado;
- cuántos análisis hizo Groq y cuántos el modelo local, con el **motivo** del respaldo;
- los tokens usados;
- los errores;
- el resumen de los últimos análisis de Groq.

Resultados al PC (PowerShell):
```bash
scp pegaso@N8N-DB:/tmp/pegaso-preparar-v06.tgz pegaso@N8N-DB:/tmp/pegaso-verificar-v06-antes.tgz pegaso@N8N-DB:/tmp/pegaso-verificar-v06-despues.tgz $env:USERPROFILE\Downloads\
```

## Paso 6: actualizar el portal (en cualquier momento)

El portal nuevo muestra el formato v0.6 y sigue mostrando bien los análisis anteriores.

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-portal-servidor.tgz pegaso@PORTAL:/tmp/
```

Servidor del portal, como root:
```bash
tar xzf /tmp/pegaso-kit-portal-servidor.tgz -C /tmp/pegaso-kit-portal-servidor
```
```bash
bash /tmp/pegaso-kit-portal-servidor/instalar_portal.sh
```

Pulsa **Enter** para usar la contraseña ya guardada y escribe **APLICAR**. Las cuentas se conservan.

## Límites de Groq

Si se llega a un límite, Groq responde 429 y ese trabajo lo hace el modelo local. No se pierde nada. El paso 5 y el portal muestran cuántos y por qué.

Los episodios con contextos muy grandes pueden pasar de los tokens por minuto del plan gratuito. Esos también van al modelo local.

## Volver atrás

Despublica la v0.6 y vuelve a publicar la v0.5. Los análisis que hizo la v0.6 se quedan en el historial.

## Archivos

| Archivo | Para qué |
|---|---|
| `preparar_v06.sh` / `probar_v06.js` / `medir_volumen.sql` | Paso 1: pruebas de los nodos en n8n, acceso a Groq y medición de la cola |
| `verificar_v06.sh` / `huellas.txt` / `estado_v06.sql` | Pasos 3 y 5: lo importado o publicado es lo probado, credenciales, y estado de las últimas 24 horas |
| `pegaso-analizar-cola-ia-v0-6.json` | Paso 2: el workflow para importar (generado por `n8n/workflows/ia-v06/armar_workflow.py`) |

Pruebas locales:
- `deploy/test/ia-v06/resultados/probar_v06_navegador.txt`: 57 de 57 en los nodos.
- `simular_kit_v06.txt`: 12 de 12 en el kit, con la base de n8n simulada.
- `deploy/test/portal/resultados/test_portal.txt`: 30 de 30 en el portal.

**No probado en local:** una llamada real a Groq con clave. El paso 5 la comprueba, y si fallara, actúa el respaldo.
