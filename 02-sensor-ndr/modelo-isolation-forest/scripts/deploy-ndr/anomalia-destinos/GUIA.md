# Kit de la NDR: destinos y puertos de la anomalía (Parte 2, sensor)

Actualiza la NDR del **sensor (sensor)** para que guarde, en cada anomalía, **cuáles** destinos (los 10 principales, con zona y nº de conexiones) y **cuáles** puertos. No cambia el modelo (sigue con sus 16 características); solo añade datos informativos. Solo afecta a las anomalías **nuevas**.

## Qué incluye

| Archivo | Para qué |
|---|---|
| `build_features.py`, `score_iforest.py`, `build_behavioral_evidence.py` | La NDR nueva |
| `instalar_ndr.sh` | Respaldo, py_compile, `APLICAR`, sustitución, ejecución y verificación (restaura solo si falla) |

## Cómo se aplica

En el **sensor (sensor)**, como root:

```bash
mkdir -p /tmp/kitndr && tar xzf pegaso-kit-ndr-anomalia.tgz -C /tmp/kitndr && bash /tmp/kitndr/instalar_ndr.sh
```

Hace respaldo de los 3 archivos actuales, los sustituye, ejecuta `pegaso-ndr.service` una vez y comprueba que `features_5m.csv` e `iforest_p5_results.csv` traen las columnas nuevas. Si algo falla, restaura el respaldo solo. Debe terminar en `NDR ACTUALIZADA`.

## Orden del despliegue de la Parte 2

1. Migración 020 (servidor n8n). 2. **Esta NDR (sensor)**. 3. Normalizador (servidor Wazuh). 4. Portal. El dato solo se verá en anomalías nuevas.
