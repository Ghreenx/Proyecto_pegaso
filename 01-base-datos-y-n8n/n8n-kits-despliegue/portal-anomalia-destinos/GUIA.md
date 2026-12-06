# Kit: destinos y puertos de la anomalía (migración 020)

Hace que el portal muestre **cuáles** destinos y puertos usó el equipo en la ventana de la anomalía, no solo cuántos. El dato lo empieza a guardar la **NDR nueva** en `extensions.behavioral.destinos` y `.puertos`; esta migración solo lo **expone** en la vista.

**Importante:** solo aparece en las anomalías **nuevas** (las anteriores no traen estos campos). Y el despliegue completo toca **cuatro** sitios, en este orden:

1. **Base (esta migración 020)** — servidor n8n:

```bash
bash aplicar_020.sh
```
Debe terminar en `020 APLICADA Y VERIFICADA`. Revertir: `bash aplicar_020.sh revertir`. (Requiere la 019.)

2. **NDR nueva** — servidor del sensor (sensor). Actualiza `/opt/pegaso` a esta versión y vuelve a desplegar la NDR:

```bash
cd /opt/pegaso && git pull && bash deploy/deploy-sensor.sh
```
(Cambian `build_features.py`, `score_iforest.py` y `build_behavioral_evidence.py`, que ahora guardan los destinos y puertos. `deploy-sensor.sh` hace respaldo, prueba la inferencia y reinicia el timer.)

3. **Normalizador** — servidor de Wazuh/pipeline: hay que sustituir `pegaso_normalizer.py` (ahora copia `destinos` y `puertos` a `extensions.behavioral`) y reiniciar `pegaso-pipeline`. Se hace con su kit de normalizador (pendiente de generar; la versión v1.1 valida huellas, así que este cambio necesita su propio kit).

4. **Portal** — servidor del portal: volver a armar e instalar con el kit de siempre (trae la tabla de destinos y la lista de puertos en el evento).

## Qué incluye este kit

| Archivo | Para qué |
|---|---|
| `020_portal_anomalia_destinos.sql` | Añade `destinos` y `puertos` a la vista |
| `020_rollback.sql` | Vuelve la vista a la de 019 |
| `checks_020.sql` | Comprobaciones de solo lectura (se deshacen) |
| `aplicar_020.sh` | Comprobaciones, respaldo, ensayo, `APLICAR` y verificación |

## Cómo comprobarlo

En una anomalía **nueva**, el recuadro «Por qué se marcó como anómala» mostrará una tabla **«Destinos principales»** (destino, zona traducida, nº de conexiones) y una línea **«Puertos usados»**.
