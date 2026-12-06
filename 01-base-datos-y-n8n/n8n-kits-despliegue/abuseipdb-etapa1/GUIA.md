# Guía: AbuseIPDB, etapa 1 (motivo de los reportes y umbral 25)

Objetivo: que el analista vea **por qué** está reportada una IP en AbuseIPDB (categorías como «escaneo de puertos» o «fuerza bruta», y los últimos comentarios) y que PEGASO deje de crear eventos de «mala reputación» por un 1 %. Diseño y decisiones de Leonardo (2026-10-16): `docs/fase5/abuseipdb-motivo-y-cupo.md`.

| Pieza | Dónde | Qué hace |
|---|---|---|
| Migración 014 | PostgreSQL (servidor n8n) | Solo reemplaza la vista `portal.evento_ti` y le añade columnas al final. **No toca tablas, datos, n8n ni reglas** |
| Portal | Servidor del portal | Confianza de abuso por tramos («reportes aislados · 1 %», «reportada por abuso», «mala reputación»), reportes, usuarios, uso, ISP, **motivos** y comentarios |
| «PEGASO - Destination Discovery - **v2**» | n8n (nuevo) | Pide `verbose` a AbuseIPDB (mismo cupo), guarda el resumen por categorías y **no crea evento si la confianza es menor que 25**. El Discovery actual **no se borra** |

Qué verá el analista:
- **En cuanto actualices el portal:** en los eventos que ya existen, el tramo («reportes aislados · 1 %» en vez de «mala reputación») y los datos que ya se guardaban (reportes, usuarios que reportan, último reporte, uso, ISP, lista blanca).
- **Cuando la v2 consulte una IP:** los motivos y los últimos comentarios. Las IP ya consultadas se vuelven a consultar al vencer su caché: 24 h con puntuación mayor que 0 y 7 días con 0.
- **Desde la v2:** entre 5 000 y 7 000 eventos de reputación menos al día (los de 1 a 24).

Todas las horas que muestran los scripts son de **Ecuador**. Orden: pasos 1 → 2 → 3 → 4 → 5 → 6.

## Paso 1: migración 014 (servidor n8n)

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-abuseipdb-etapa1.tgz pegaso@N8N-DB:/tmp/
```

Servidor n8n, como root:
```bash
mkdir -p /tmp/pegaso-kit-abuseipdb-etapa1 && tar xzf /tmp/pegaso-kit-abuseipdb-etapa1.tgz -C /tmp/pegaso-kit-abuseipdb-etapa1
```
```bash
bash /tmp/pegaso-kit-abuseipdb-etapa1/aplicar_014.sh
```

Hace un respaldo completo, ensaya la 014 dentro de una transacción que se deshace (lee **todos** los registros de AbuseIPDB guardados para comprobar que ninguno rompe la vista), pide escribir **APLICAR**, la aplica y repite las comprobaciones. Debe terminar con `RESULTADO: 014 APLICADA Y VERIFICADA`.

## Paso 2: actualizar el portal (servidor del portal)

PowerShell, en el PC:
```bash
scp $env:USERPROFILE\Downloads\pegaso-kit-portal-servidor.tgz pegaso@PORTAL:/tmp/
```

Servidor del portal, como root:
```bash
mkdir -p /tmp/pegaso-kit-portal-servidor && tar xzf /tmp/pegaso-kit-portal-servidor.tgz -C /tmp/pegaso-kit-portal-servidor
```
```bash
bash /tmp/pegaso-kit-portal-servidor/instalar_portal.sh
```

Pulsa **Enter** para usar la contraseña ya guardada y escribe **APLICAR**. Las cuentas se conservan.

Comprueba en el portal un evento de «Destination Discovery»: la línea TI debe decir, por ejemplo, «reportes aislados · 1 % · AbuseIPDB», y debajo de la tabla, «12 reportes de 3 usuarios que reportan…».

## Paso 3: importar la v2 en n8n (navegador, http://N8N-DB:5678)

1. *Workflows* → *Create workflow* → menú `⋯` → *Import from File…* → `Descargas\pegaso-destination-discovery-v2.json`.
2. Comprueba que el título es **PEGASO - Destination Discovery - v2** y guarda (`Ctrl+S`).
3. **No la publiques todavía.** No cambies nada: la credencial «Postgres account» viene ya puesta.

## Paso 4: comprobar antes de publicar (servidor n8n, solo lee)

```bash
bash /tmp/pegaso-kit-abuseipdb-etapa1/verificar_discovery_v2.sh antes
```

Prueba los nodos nuevos con el Node.js de n8n y comprueba que:
- el Discovery publicado sigue siendo el de partida;
- la v2 importada es exactamente la probada (51 huellas);
- usa la misma credencial.

Debe terminar con `RESULTADO ANTES: LISTO PARA PUBLICAR`. Si dice `NO PUBLICAR`, para y envía el resultado.

## Paso 5: cambiar de Discovery (navegador)

Los dos usan el mismo webhook, así que **no pueden estar publicados a la vez**:
1. Abre `http://N8N-DB:5678/workflow/Nb6crWSJnhUQQ4g8` («PEGASO - Destination Discovery») y **despublícalo, sin borrarlo**.
2. Enseguida, abre «PEGASO - Destination Discovery - v2» y **publícalo**.

Durante esos segundos, los envíos del script de Wazuh fallan y se repiten solos al minuto siguiente: no se pierde nada.

## Paso 6: comprobar después (servidor n8n, solo lee)

Al menos 15 minutos después. Mejor después de las **19:00**, cuando AbuseIPDB renueva el cupo diario:
```bash
bash /tmp/pegaso-kit-abuseipdb-etapa1/verificar_discovery_v2.sh despues
```

- `PUBLICACIÓN VERIFICADA`: hay consultas nuevas con motivo, ningún evento por debajo de 25, ninguna respuesta guardada con la lista completa y cada consulta gasta 1 del cupo (`verbose` no gasta más).
- `PUBLICACIÓN CORRECTA; FALTA VER UNA CONSULTA REAL`: todo bien, pero el cupo del día ya se había gastado. Repite después de las 19:00.
- `PROBLEMA(S)`: envía el resultado.

Resultados al PC (PowerShell):
```bash
scp pegaso@N8N-DB:/tmp/pegaso-014-aplicar-resultado.tgz pegaso@N8N-DB:/tmp/pegaso-verificar-discovery-v2-antes.tgz pegaso@N8N-DB:/tmp/pegaso-verificar-discovery-v2-despues.tgz $env:USERPROFILE\Downloads\
```

## Volver atrás

- **Discovery:** despublica la v2 y vuelve a publicar «PEGASO - Destination Discovery». Lo que guardó la v2 se queda: son eventos y consultas normales, con un campo más.
- **014** (servidor n8n; pide APLICAR):
  ```bash
  bash /tmp/pegaso-kit-abuseipdb-etapa1/aplicar_014.sh revertir
  ```
  El portal nuevo sigue funcionando sin la 014: solo deja de mostrar los datos nuevos.

## Qué no cambia

- Las reglas de prioridad, los episodios y la IA. La IA **nunca** recibe los comentarios.
- Ingest Candidate sigue consultando sin `verbose`. En 7 días no hizo ninguna consulta; se cambiará más adelante si hace falta.
- El reparto del cupo (etapa B1: una fila por IP y día, ritmo y caché) va en un paso aparte, con la migración 015.

## Archivos

| Archivo | Para qué |
|---|---|
| `aplicar_014.sh`, `checks_014.sql`, `014_portal_abuseipdb.sql`, `014_rollback.sql` | Paso 1 (y volver atrás) |
| `verificar_discovery_v2.sh`, `huellas.txt`, `huellas_base.txt`, `probar_a7.js` | Pasos 4 y 6 |
| `Descargas\pegaso-destination-discovery-v2.json` | Paso 3 (lo genera `n8n/workflows/abuseipdb-a7/armar_workflow.py`) |
| `Descargas\pegaso-kit-portal-servidor.tgz` | Paso 2 (lo genera `deploy/portal/armar_kits.py`) |

Pruebas locales (`deploy/test/abuseipdb/resultados/`):
- `test_014.txt`: 21 de 21 en la migración, su reversión y los permisos.
- `probar_a7_navegador.txt`: 49 de 49 en los nodos (umbral, `verbose`, limpieza de comentarios y 10 000 reportes).
- `simular_kit_etapa1.txt`: 24 de 24 en los scripts del kit. Las huellas calculadas en SQL coinciden con las de Python, y detecta producción cambiada, v2 tocada, eventos bajo 25 y listas completas.
- `test_portal.txt`: 35 de 35 en el portal, también sin la 014.
- Capturas de la ficha en local: `ficha_evento_96101_local.jpg` y `ficha_evento_96102_local.jpg`.

**No probado en local:** una consulta real a AbuseIPDB con `verbose`. El paso 6 lo comprueba: si AbuseIPDB no devolviera la lista, lo marca como problema y no se guarda nada inventado.
