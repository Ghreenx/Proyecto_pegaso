# Guía: prueba de modelos locales (Fase 5)

Objetivo: saber, con casos reales de PEGASO, si `qwen3.5:4b` o `granite4.1:3b` analizan mejor que `qwen3:4b-instruct`, el modelo de hoy. **No se cambia nada en producción:** el script solo lee la base, no toca la cola ni los workflows, y al final deja Ollama como estaba. Diseño y regla de decisión: `docs/fase5/prueba-modelos-locales.md`.

| Pieza | Dónde | Qué es |
|---|---|---|
| `pegaso-kit-probar-modelos.tgz` | Servidor n8n | `probar_modelos.sh`, `probar_modelos.js` (nodo de contexto, cuerpo de Ollama y validador v0.5 de producción, sin cambios) y `muestra.sql` |
| `armar_hoja_ciega.py` | PC | Convierte los resultados en la hoja de puntuación a ciegas |

Duración: **alrededor de una hora** (30 casos × 3 modelos × ~0,7 min), más las cargas de cada modelo. Todas las horas que muestra el script son de **Ecuador**.

## Paso 0: VM de Ollama (por SSH)

Comprueba que está el modelo de hoy:
```bash
ollama list
```

Baja los dos candidatos, de unos 3,3 GB y 2,1 GB. Si `ollama pull` dice que hace falta una versión más nueva de Ollama, actualízalo primero.
```bash
ollama pull qwen3.5:4b
```
```bash
ollama pull granite4.1:3b
```

La VM tiene que aceptar conexiones del servidor n8n (N8N-DB) en el puerto 11434: es por donde va la prueba.

## Paso 1: copiar el kit (PowerShell, en el PC)

```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-probar-modelos.tgz pegaso@N8N-DB:/tmp/
```

## Paso 2: ejecutar la prueba (servidor n8n, como root; solo lee)

```bash
mkdir -p /tmp/pegaso-kit-probar-modelos && tar xzf /tmp/pegaso-kit-probar-modelos.tgz -C /tmp/pegaso-kit-probar-modelos
```

Cambia `IP_DE_LA_VM` por la dirección de la VM de Ollama:
```bash
bash /tmp/pegaso-kit-probar-modelos/probar_modelos.sh http://IP_DE_LA_VM:11434
```

- Si la dirección es la del **Ollama de producción** (RED-INT-C.14), el script avisa y pide escribir `PROBAR`. Durante la prueba la cola de PEGASO espera su turno.
- **Antes de usar producción, pausa la cola:** en n8n, despublica (sin borrar) "PEGASO - Analizar cola IA - v0.6" y espera a que termine el trabajo en curso. Vuelve a publicarlo al acabar la prueba: los trabajos esperan en la cola y siguen después. Durante la pausa tampoco se analiza con Groq. La primera vez, con 295 trabajos en cola, Ollama se cayó por falta de memoria (`resultados/2026-10-27-primera/`). Si la cola se está procesando, el script lo avisa.
- **Ábrela dentro de `tmux`** (`tmux new -s modelos`). Así, si se cae la VPN, la prueba sigue sola, y al volver a entrar la recuperas con `tmux attach -t modelos`.
- Sin tmux, si se corta la sesión o pulsas Ctrl+C, el script **detiene también la prueba dentro del contenedor de n8n**, para que no quede cargando modelos en Ollama sin nadie mirando. Hay que empezar de nuevo.
- Si ya hay una prueba corriendo en el contenedor, por ejemplo una suelta de una sesión cortada, el script no lanza otra y te dice el `kill` para detenerla.
- Si falta un candidato, avisa y sigue con los demás. Si falta el modelo de hoy, no compara.

Debe terminar con `RESULTADO: PRUEBA TERMINADA`. Antes muestra una tabla por modelo y la **decisión automática** de cada candidato: `PASA la parte automática` o `NO PASA`, con el motivo.

## Paso 3: resultados y hoja ciega (PowerShell, en el PC)

```bash
scp pegaso@N8N-DB:/tmp/pegaso-probar-modelos.tgz $env:USERPROFILE\Downloads\
```

Desde la carpeta del repositorio:
```bash
python deploy\n8n\probar-modelos\armar_hoja_ciega.py $env:USERPROFILE\Downloads\pegaso-probar-modelos.tgz
```

Deja en Descargas:
- `hoja_ciega.html`: ábrela con doble clic. Tiene la base y los candidatos que pasaron la parte automática, como A, B y C, sin decir cuál es cuál. Si ningún candidato pasó, el script lo dice y no hace falta puntuar: se queda el modelo de hoy.
- `clave.json`: **no la abras** hasta terminar de puntuar.

En la hoja:
1. Puntúa cada análisis de 1 a 5 en exactitud, claridad y utilidad, y elige el que prefieres. Se guarda solo en el navegador.
2. Al terminar, pulsa **Descargar puntuaciones** (respaldo para la tesis).
3. Pulsa **Ver resultados** y elige `clave.json`. La página muestra las medias por modelo y si el candidato queda igual o mejor que la base.
4. Pulsa **Descargar resultado (JSON)**.

## Paso 4: decidir

Se cambia de modelo **solo si** un candidato pasó la parte automática **y** queda igual o mejor que la base en las tres medias. Pásame `resumen.txt` (dentro del `.tgz`) y `resultado_ciego.json` y lo dejamos documentado.

Cambiar el modelo en producción es **otro paso**, con su propio kit: el nombre del modelo está en el cuerpo de Ollama, en el encolado y en "Tomar un trabajo".

## Archivos

| Archivo | Para qué |
|---|---|
| `probar_modelos.sh` | Paso 2: comprueba el acceso, toma la muestra y lanza la prueba en el contenedor de n8n |
| `probar_modelos.js` | Generado por `deploy/test/probar-modelos/armar_probar_modelos.py` con el código de producción incrustado |
| `muestra.sql` | El último contexto congelado de hasta 30 episodios ya analizados (solo lectura) |
| `armar_hoja_ciega.py` | Paso 3, en el PC |
| `armar_kit.py` | Arma `pegaso-kit-probar-modelos.tgz` |

Opcional en el paso 2: `MODELOS="qwen3:4b-instruct qwen3.5:4b"` (el primero es la base) y `LIMITE=30` como variables de entorno antes de `bash`.

Pruebas locales: `deploy/test/probar-modelos/resultados/simular_probar_modelos.txt`, 47 de 47. Es el kit completo con Docker y Ollama simulados: los validadores reales, los casos con avisos, cortados, que "piensan", con error, con una caída de Ollama o con el modelo muerto (`HTTP 500 ... unexpected EOF`), la regla de decisión, la confirmación de producción, el aviso de cola activa, la sesión cortada, dos pruebas a la vez y la hoja ciega.

Probado de verdad el 2026-10-27 (`resultados/2026-10-27-primera/`): `muestra.sql`, el acceso a Ollama y la base, que dio 15 de 15 aceptados. Ollama se cayó por OOM a mitad de la prueba. Después de eso el kit espera a que Ollama vuelva y descarga cada modelo al terminar con él. La ejecución completa es del 2026-10-28 (`resultados/2026-10-28-completa/`): ningún candidato pasó y **se queda `qwen3:4b-instruct`**.
