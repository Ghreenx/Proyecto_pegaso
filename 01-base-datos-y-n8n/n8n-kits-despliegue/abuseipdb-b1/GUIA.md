# Guía: B1, el reparto del cupo de AbuseIPDB (Destination Discovery v3)

Objetivo: que las 1 000 consultas diarias de AbuseIPDB se repartan **durante todo el día**, y no solo de 19:00 a 22:30, que una parte quede **reservada** para los eventos candidatos y que la demanda ocupe **una fila por IP y día**, en lugar de una por flujo. Diseño aprobado: `docs/fase5/abuseipdb-motivo-y-cupo.md` §3.3 (B1).

| Pieza | Dónde | Qué hace |
|---|---|---|
| Migración 016 | PostgreSQL (servidor n8n) | Añade la tabla `ti_lookup_queue`. **No cambia datos existentes, n8n ni reglas** |
| «PEGASO - Destination Discovery - **v3**» | n8n (nuevo) | Solo cambian 4 nodos respecto a la v2 publicada; la v2 **no se borra** |

Qué cambia con la v3:

| | Hoy (v2) | Con la v3 |
|---|---|---|
| Ritmo | Las 1 000 consultas se gastan en unas 3 h 30 min desde las 19:00 | Como máximo **10 consultas cada 15 minutos** (unas 40 por hora), todo el día |
| Reserva | Discovery puede gastar todo el cupo | Discovery, como máximo **950 al día**: **50 quedan para los candidatos** (Ingest Candidate, sin cambios) |
| Aplazados | Una fila por flujo en `ti_lookup_attempts`, de 50 000 a 110 000 al día (unos 50–120 MB) | **Una fila por IP y día** en `ti_lookup_queue`, con cuántas veces se pidió, por qué no se consultó (cupo agotado, reserva o ritmo) y hasta 20 equipos internos |
| Caché | 24 h con puntuación mayor que 0; 7 días con 0 | 0 en la lista blanca de AbuseIPDB o CDN: **30 días**; 0: 7 días; 1–24: **72 h**; 25 o más: 24 h |

No cambian: el umbral de 25, `verbose` y el motivo, el portal, las reglas ni la IA. Con menos consultas por hora habrá algunas IP más sin consultar en las horas de mucho tráfico, pero habrá consultas a cualquier hora, y lo que no se consulta queda anotado en la cola. B2 decidirá qué se consulta primero.

Todas las horas que muestran los scripts son de **Ecuador**. Orden: pasos 1 → 2 → 3 → 4 → 5.

## Paso 1: migración 016 (servidor n8n)

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-abuseipdb-b1.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-abuseipdb-b1 && tar xzf /tmp/pegaso-kit-abuseipdb-b1.tgz -C /tmp/pegaso-kit-abuseipdb-b1
```
```bash
bash /tmp/pegaso-kit-abuseipdb-b1/aplicar_016.sh
```

Hace un respaldo y un ensayo que se deshace. El ensayo incluye una escritura de prueba con la cuenta de n8n. Luego pide **APLICAR** y lo comprueba. Debe terminar con `RESULTADO: 016 APLICADA Y VERIFICADA`.

## Paso 2: importar la v3 en n8n (navegador, http://N8N-DB:5678)

1. *Workflows* → *Create workflow* → menú `⋯` → *Import from File…* → `Descargas\pegaso-destination-discovery-v3.json`.
2. Comprueba que el título es **PEGASO - Destination Discovery - v3** y guarda (`Ctrl+S`). **No la publiques todavía.**

## Paso 3: comprobar ANTES de publicar (servidor n8n, solo lee)

**Este paso va antes del 4.** Si lo haces después de publicar, los resultados no sirven.
```bash
bash /tmp/pegaso-kit-abuseipdb-b1/verificar_discovery_v3.sh antes
```

Debe terminar con `RESULTADO ANTES: LISTO PARA PUBLICAR`. Si dice `NO PUBLICAR`, para y envía el resultado.

## Paso 4: cambiar de Discovery (navegador)

1. Abre «PEGASO - Destination Discovery - **v2**» y **despublícala, sin borrarla**.
2. Enseguida, abre «PEGASO - Destination Discovery - **v3**» y **publícala**.

## Paso 5: comprobar DESPUÉS (servidor n8n, solo lee)

Al menos 30 minutos después de publicar:
```bash
bash /tmp/pegaso-kit-abuseipdb-b1/verificar_discovery_v3.sh despues
```

- `PUBLICACIÓN VERIFICADA`: todo esto se cumple:
  - ningún aplazado nuevo en `ti_lookup_attempts`;
  - la demanda está en la cola;
  - como mucho unas 10 consultas cada 15 minutos;
  - 950 consultas al día como máximo;
  - la caché va según la respuesta;
  - ningún evento por debajo de 25.
- `FALTAN DATOS`: todavía no hubo consultas ni aplazamientos de la v3. Repite más tarde.
- `PROBLEMA(S)`: envía el resultado.

Si cambias a media jornada, lo que la v2 ya gastó ese día cuenta para el cupo, pero no como fallo de la v3. El ritmo, la reserva y la caché solo se ven bien en un día de cupo completo: repite este paso después de las 19:00 (cuando se renueva el cupo) o al día siguiente.

Resultados al PC, uno por uno (PowerShell):
```bash
scp pegaso@N8N-DB:/tmp/pegaso-016-aplicar-resultado.tgz $env:USERPROFILE\Downloads\
```
```bash
scp pegaso@N8N-DB:/tmp/pegaso-verificar-discovery-v3-antes.tgz $env:USERPROFILE\Downloads\
```
```bash
scp pegaso@N8N-DB:/tmp/pegaso-verificar-discovery-v3-despues.tgz $env:USERPROFILE\Downloads\
```

## Volver atrás

- **Discovery:** despublica la v3 y vuelve a publicar la v2.
- **016:** solo se puede quitar con la cola **vacía**, porque es el registro de la demanda. Normalmente no hace falta: con la v2 publicada, la tabla se queda sin uso.
  ```bash
  bash /tmp/pegaso-kit-abuseipdb-b1/aplicar_016.sh revertir
  ```

## Pruebas locales (`deploy/test/abuseipdb/resultados/`)

- `test_016.txt` (23/23): la migración, la reserva y el ritmo de «Check AbuseIPDB Availability» y la cola de «Store AbuseIPDB TI», con su SQL tal cual.
- `probar_b1_navegador.txt` (26/26): «Normalize» y «Defer». La caché según la respuesta; todo lo demás, igual que en la v2. El paso 3 lo repite con el Node.js de n8n.
- `simular_kit_b1.txt` (21/21): `aplicar_016.sh` y `verificar_discovery_v3.sh`. Las huellas calculadas en SQL coinciden con las de Python, y detecta una v2 cambiada, aplazados en `ti_lookup_attempts`, una caché distinta y el ritmo superado. En un cambio a media jornada, lo que la v2 gastó antes de publicar la v3 no cuenta como fallo de la reserva; lo que la v3 consulte después, sí.

**No probado en local:** el reparto real durante un día entero. El paso 5 lo mide; conviene repetirlo al día siguiente.
