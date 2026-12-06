# Guía: cola IA v0.5 (Fase 4)

Objetivo: que la IA analice automáticamente los episodios con prioridad v1 **P2 o superior** (hoy 24, todos P2), con la prioridad que calcularon las reglas y el contexto operativo leído de la base. La IA **explica** la prioridad y no la cambia; la validación rechaza otra prioridad o reglas inventadas. Diseño aprobado por Leonardo el 2026-10-16: `docs/fase4/ia-diagnostico-y-diseno.md`.

| Pieza | Dónde | Qué es |
|---|---|---|
| Migración 011 | PostgreSQL (n8n) | Estado `superseded` y 3 columnas opcionales en `pegaso_ai_jobs`; usuario `pegaso_priority` (solo leer y guardar evaluaciones de prioridad); lectura de `analyst_conclusions` para `pegaso_app` |
| "PEGASO - Encolar IA v0.6" | n8n (nuevo) | Cada 5 min guarda la evaluación de prioridad v1 y encola un trabajo por evaluación P2+ |
| "PEGASO - Analizar cola IA - v0.5" | n8n (nuevo) | El analizador v0.4 con la cola ordenada por prioridad, el prompt y la validación nuevos y los reintentos |
| Cierre de la cola v0.4 | PostgreSQL | Los 2 533 pendientes v0.4 pasan a `superseded` con su motivo. **No se borra nada** |

Todas las horas que muestran los scripts son de **Ecuador**.

## Paso 1 — PC y servidor n8n: migración 011

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-ia-v05.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-ia-v05 && tar xzf /tmp/pegaso-kit-ia-v05.tgz -C /tmp/pegaso-kit-ia-v05
```
```bash
bash /tmp/pegaso-kit-ia-v05/aplicar_011.sh
```

1. Prueba los nodos de código con el Node.js del contenedor de n8n.
2. Hace un respaldo completo.
3. Hace un ensayo que se deshace y enseña qué se encolaría (por prioridad y por reglas).
4. Pide `APLICAR` y aplica 011.
5. **Muestra una vez la contraseña de `pegaso_priority`**: cópiala para el paso 2.

La cola v0.4 sigue funcionando igual hasta el paso 3.

## Paso 2 — n8n en el navegador: credencial, importación y despublicar lo viejo

1. **Credencial.** *Credentials → Add credential → Postgres*:
   - Nombre: `PEGASO prioridad (pegaso_priority)`.
   - Host: `postgres`; Database: `pegaso`; User: `pegaso_priority`; Password: la del paso 1; Port: `5432`; SSL igual que en *Postgres account*.
   - *Save*. Debe decir que la conexión es correcta.
2. **Importar los 2 workflows.** Para cada archivo: crea un workflow nuevo, menú `⋯` → *Import from File…*:
   - `Descargas\pegaso-encolar-ia-v0-6.json` → **PEGASO - Encolar IA v0.6** (5 nodos más una nota);
   - `Descargas\pegaso-analizar-cola-ia-v0-5.json` → **PEGASO - Analizar cola IA - v0.5** (10 nodos más una nota).
3. **Asignar la credencial que falta.** En "Encolar IA v0.6", abre el nodo **Guardar prioridad v1** y elige `PEGASO prioridad (pegaso_priority)`. **No** uses *Postgres account*. Los demás nodos Postgres ya traen *Postgres account*: déjalos así y **no cambies el SQL ni el código**.
4. Guarda los dos (`Ctrl+S`). **Todavía no los publiques.**
5. *(Recomendado: primero encolar sin analizar.)* En "Encolar IA v0.6" pulsa **Execute workflow**. El nodo **Resumen de cola** debe decir unos 24 candidatos y 24 encolados. Esos trabajos esperan: nadie los analiza todavía.
6. **Despublica, sin borrar**:
   - "PEGASO - Analizar cola IA - v0.4";
   - "PEGASO - Encolar episodios ampliados - v0.5".

## Paso 3 — servidor n8n, como root: cerrar la cola v0.4

```bash
bash /tmp/pegaso-kit-ia-v05/activar_v05.sh
```

1. Comprueba que los workflows importados son **exactamente** los probados (huellas sha256) y tienen sus credenciales.
2. Comprueba que ya no hay nada publicado de la cola v0.4 ni un trabajo v0.4 en curso. Si lo hay, espera 5 minutos y repite.
3. Hace un respaldo y un ensayo del cierre.
4. Pide `APLICAR` y pasa los pendientes v0.4 a `superseded`, con el motivo aprobado.

## Paso 4 — n8n en el navegador: publicar

Publica **PEGASO - Encolar IA v0.6** y **PEGASO - Analizar cola IA - v0.5**.

El analizador toma un trabajo por minuto, P4 primero. Cada análisis tarda alrededor de 1 minuto.

## Paso 5 — servidor n8n, como root: verificar (15 minutos después; no escribe nada)

```bash
bash /tmp/pegaso-kit-ia-v05/verificar_v05.sh
```

Debe terminar en `COLA IA v0.5 VERIFICADA`. Enseña las 3 últimas evaluaciones: léelas. **La IA explica, no decide.**

PowerShell, en el PC, para traer los resultados de los pasos 1, 3 y 5:
```bash
scp pegaso@N8N-DB:/tmp/pegaso-011-resultado.tgz pegaso@N8N-DB:/tmp/pegaso-activar-v05-resultado.tgz pegaso@N8N-DB:/tmp/pegaso-verificar-v05.tgz $env:USERPROFILE\Downloads\
```

## Seguimiento

- Repetir `verificar_v05.sh` cuando quieras: estado de la cola, fallos con su motivo, reintentos programados y últimas evaluaciones.
- Rechazos de la validación: quedan `failed` con su motivo y **no se reintentan**; requieren revisión humana.
- Fallos de Ollama (caído, timeout o conexión cortada): se reintentan 2 veces, cada 30 minutos.

## Volver atrás

- Despublicar los 2 workflows nuevos y volver a publicar los 2 viejos. Los pendientes v0.4 cerrados siguen en el historial como `superseded`.
- Revertir 011 (`011_rollback.sql`): se niega si ya hay trabajos v0.5, porque son historial.

## Archivos

| Archivo | Uso |
|---|---|
| `aplicar_011.sh` / `checks_011.sql` | Paso 1: comprobaciones, respaldo, ensayo con datos reales, `APLICAR`, 011, pruebas y contraseña de `pegaso_priority` |
| `activar_v05.sh` / `cerrar_v04.sql` | Paso 3: workflows idénticos a los probados, cola v0.4 sin publicar, respaldo, ensayo, `APLICAR` y cierre |
| `verificar_v05.sh` / `estado_cola.sql` | Paso 5 y seguimiento (solo lectura) |
| `workflows.sh` / `huellas.txt` | Comprobación de los workflows en la base de n8n contra el sha256 de lo probado |
| `probar_validador.js` | Prueba de los nodos de código (48 comprobaciones), sin red ni base. La genera `deploy/test/ia-v05/armar_probar_validador.py` |
| `armar_kit.py` | Arma `pegaso-kit-ia-v05.tgz` |

Pruebas locales (`deploy/test/ia-v05/`):
- `test_011.py`: 29/29;
- `probar_validador.js` en el navegador: 48/48;
- `simular_kit_v05.py`: 27/27. Cubre cancelar, aplicar, repetir, credencial equivocada, trabajo en curso, cierre, verificación y una consulta alterada.
